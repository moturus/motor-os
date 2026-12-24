//! VirtIO Queue.
#[cfg(any(feature = "test-support", debug_assertions))]
pub(crate) mod tests;
use super::virtio_device::VirtioDevice;
use super::{le16, le32, le64};
use crate::pci::PciBar;
use crate::virtio_device::mapper;

use moto_sdk::async_runtime::AsFuture;
use moto_sdk::iobuf::VirtioIoBuf;
use moto_sys::SysHandle;
use moto_sys::syscalls::RaiiHandle;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{ErrorKind, Result};
use std::marker::PhantomData;
use std::rc::Rc;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const VIRTQ_USED_F_NO_NOTIFY: u16 = 1;
const MAX_SPLIT_QUEUE_SIZE: u16 = 1 << 15;

/// virtio-blk request status, written by the device into the chain's last
/// descriptor. 1 is IOERR and 2 is UNSUPP; both mean the buffers were not
/// filled.
pub(crate) const VIRTIO_BLK_S_OK: u8 = 0;

fn mfence() {
    // SAFETY: there's nothing unsafe about mfence on x64.
    unsafe {
        core::arch::x86_64::_mm_mfence();
    }

    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[repr(C, align(8))]
struct VirtqDesc {
    addr: le64,
    len: le32,
    flags: le16,
    next: le16,
}

const _: () = assert!(core::mem::size_of::<VirtqDesc>() == 16);

// Updated by the driver (here, in this file).
struct VirtqAvail {
    flags: &'static mut le16,
    next_available_idx: *mut le16, // "idx" in VirtIO spec.
    ring: &'static mut [le16],
    used_event: *mut le16,
}

unsafe impl Send for VirtqAvail {}

#[derive(Clone, Copy)]
pub struct UserData {
    pub phys_addr: u64,
    pub len: u32,
}

impl VirtqAvail {
    fn from_addr(addr: u64, queue_size: u16) -> Self {
        let queue_size = queue_size as u64;
        let flags_addr = addr + 16 * queue_size;
        let idx_addr = flags_addr + 2;
        let ring = unsafe {
            core::slice::from_raw_parts_mut((idx_addr + 2) as *mut le16, queue_size as usize)
        };
        let used_event_addr = flags_addr + 4 + 2 * queue_size;

        unsafe {
            VirtqAvail {
                flags: &mut *(flags_addr as *mut le16),
                next_available_idx: idx_addr as *mut le16,
                ring,
                used_event: used_event_addr as *mut le16,
            }
        }
    }
}

#[repr(C)]
struct VirtqUsedElem {
    id: le32,  // le32,
    len: le32, // le32,
}

// Updated by the "device" (the VMM).
struct VirtqUsed {
    flags: *const le16,
    idx: *const le16,
    ring: &'static mut [VirtqUsedElem],
    avail_event: *const le16,
}

unsafe impl Send for VirtqUsed {}

impl VirtqUsed {
    fn from_addr(addr: u64, queue_size: u16) -> Self {
        let queue_size = queue_size as u64;

        // VirtqUsed must be 4-byte aligned.
        let flags_addr = super::align_up(addr + 16 * queue_size + 6 + 2 * queue_size, 4);
        let idx_addr = flags_addr + 2;
        let ring = unsafe {
            core::slice::from_raw_parts_mut(
                (idx_addr + 2) as *mut VirtqUsedElem,
                queue_size as usize,
            )
        };
        let avail_event_addr = flags_addr + 4 + 8 * queue_size;

        VirtqUsed {
            flags: flags_addr as *const le16,
            idx: idx_addr as *const le16,
            ring,
            avail_event: avail_event_addr as *const le16,
        }
    }
}

struct HeaderBuffer {
    buf: VirtioIoBuf,
    consumed: u32,
    in_use_by_device: bool,
    in_use_by_completion: bool,
}

impl HeaderBuffer {
    fn new(device_kind: crate::VirtioDeviceKind) -> Result<Self> {
        let size = match device_kind {
            crate::VirtioDeviceKind::Vsock => 64,
            _ => 16,
        };
        Ok(Self {
            buf: VirtioIoBuf::new_from_size_align(size).ok_or(ErrorKind::OutOfMemory)?,
            consumed: 0,
            in_use_by_device: false,
            in_use_by_completion: false,
        })
    }

    fn assert_layout<T>(&self) {
        assert_header_layout::<T>(self.buf.capacity(), self.buf.raw_ptr() as usize);
    }
}

fn assert_header_layout<T>(capacity: usize, address: usize) {
    assert!(
        core::mem::size_of::<T>() <= capacity,
        "virtio header buffer too small"
    );
    assert!(
        address.is_multiple_of(core::mem::align_of::<T>()),
        "virtio header buffer is misaligned"
    );
}

pub(crate) struct VqAlloc {
    num_to_alloc: u16,
    virtqueue: Rc<RefCell<Virtqueue>>,
}

/// A one-shot view of completions in device used-ring order.
///
/// Capture this cursor on an idle queue before publishing RX buffers. The
/// owner must retain all undelivered completions, then synchronously resolve
/// and handle each returned head before polling again or reposting its buffer.
/// That bounded-pool discipline prevents overwrite of an unread ring slot;
/// this cursor does not own or release descriptor chains itself.
pub(crate) struct OrderedCompletions {
    virtqueue: Rc<RefCell<Virtqueue>>,
    next_used_idx: u16,
}

impl VqAlloc {
    pub(crate) fn new(virtqueue: Rc<RefCell<Virtqueue>>, num_to_alloc: u16) -> Self {
        Self {
            num_to_alloc,
            virtqueue,
        }
    }
}

impl Future for VqAlloc {
    type Output = u16;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let mut virtq = self.virtqueue.borrow_mut();
        if let Some(chain_head) = virtq.alloc_descriptor_chain(self.num_to_alloc) {
            return std::task::Poll::Ready(chain_head);
        }

        // Opportunistic reclamation must keep interrupts armed while the
        // main reclaimer is asleep.
        if virtq.reclaim_used_and_rearm() != 0
            && let Some(chain_head) = virtq.alloc_descriptor_chain(self.num_to_alloc)
        {
            return std::task::Poll::Ready(chain_head);
        }

        virtq.alloc_waiters.push_back(cx.local_waker().clone());
        std::task::Poll::Pending
    }
}

/// Bounded count of available-ring entries published since the last doorbell.
///
/// Clamping the window to `queue_size` (<= 2^15) covers every entry that can
/// still be unconsumed in the split ring while preventing `u16` wraparound
/// after 65,536 un-kicked publishes from aliasing the window length to zero.
struct KickWindow {
    published_since_kick: u16,
    max_window: u16,
}

impl KickWindow {
    fn new(queue_size: u16) -> Self {
        assert!(queue_size > 0 && queue_size <= MAX_SPLIT_QUEUE_SIZE);
        Self {
            published_since_kick: 0,
            max_window: queue_size,
        }
    }

    fn record_publish(&mut self) {
        if self.published_since_kick < self.max_window {
            self.published_since_kick += 1;
        }
    }

    fn has_pending(&self) -> bool {
        self.published_since_kick != 0
    }

    fn needs_event(&self, event_idx: u16, new_idx: u16) -> bool {
        new_idx.wrapping_sub(event_idx).wrapping_sub(1) < self.published_since_kick
    }

    fn record_kick(&mut self) {
        self.published_since_kick = 0;
    }
}

pub(super) struct Virtqueue {
    pub virt_addr: u64,
    pub queue_size: u16,
    pub queue_num: u16,
    pub queue_notify_off: u16, // This is the cfg value.

    device_kind: crate::VirtioDeviceKind,

    descriptors: &'static mut [VirtqDesc],
    available_ring: VirtqAvail,
    used_ring: VirtqUsed,

    free_head_idx: u16,
    next_used_idx: u16,

    wait_handle: RaiiHandle,
    tasks_started: bool,

    // Most (all?) requests placed into virtqueues have descriptors pointing to
    // a header and a status. These are internal to VirtIO machinery; as our virtqueues
    // operate asynchronously, these buffers (the header and the status) cannot live
    // on stack; so we either need to allocate/deallocate them on each request, ask
    // the user to provide the memory to us with each request, or pre-allocate them
    // here. We preallocate them here.
    header_buffers: Vec<HeaderBuffer>,

    // These are actual parameters to use in `fn notify()`.
    notify_bar: *const PciBar,
    notify_offset: u64,

    queue_size_mask: u16, // queue_size - 1

    kick_window: KickWindow,

    alloc_waiters: VecDeque<std::task::LocalWaker>,

    // For each slot we may have a waker.
    completion_waiters: Vec<Option<std::task::LocalWaker>>,

    ordered_consumer_claimed: bool,
    ordered_waiter: Option<std::task::LocalWaker>,

    virtio_f_event_idx_negotiated: bool,
}

impl Virtqueue {
    pub(super) fn allocate_virtqueue(
        dev: &VirtioDevice,
        queue_num: u16,
        queue_size: u16,
    ) -> Result<Rc<RefCell<Self>>> {
        assert!(queue_size > 0);
        // We don't do wrapping_add(), we `& queue_size_mask`.
        assert!(queue_size < u16::MAX);

        if !queue_size.is_power_of_two() {
            log::error!(
                "VirtQueue size for device {:?} is not a power of two: 0x{:x}",
                dev.pci_device.id,
                queue_size
            );
            return Err(ErrorKind::InvalidInput.into());
        }

        // VirtIO 1.1 spec says that both split and packed virtqueues have at most 2^15 items.
        if queue_size > MAX_SPLIT_QUEUE_SIZE {
            log::error!(
                "VirtQueue size for device {:?} is too large: 0x{:x}",
                dev.pci_device.id,
                queue_size
            );
            return Err(ErrorKind::InvalidInput.into());
        }

        let queue_sz = queue_size as u64;

        // See VirtIO 1.1 spec, #2.6.
        let mem_sz: u64 = (18 * queue_sz) + 4;
        let mem_sz = super::align_up(mem_sz, 4);
        let mem_sz = mem_sz + 8 * queue_sz * 4;

        let virt_addr = super::mapper().alloc_contiguous_pages(mem_sz)?;

        let descriptors = unsafe {
            core::slice::from_raw_parts_mut(virt_addr as *mut VirtqDesc, queue_size as usize)
        };

        for idx in 0..(queue_size - 1) {
            descriptors[idx as usize].next = idx + 1;
        }
        descriptors[queue_size as usize - 1].next = 0;

        let available_ring = VirtqAvail::from_addr(virt_addr, queue_size);
        let used_ring = VirtqUsed::from_addr(virt_addr, queue_size);

        let mut header_buffers = Vec::with_capacity(queue_sz as usize);
        for _ in 0..queue_sz {
            header_buffers.push(HeaderBuffer::new(dev.kind())?);
        }

        let mut completion_waiters = Vec::with_capacity(queue_size as usize);
        completion_waiters.resize(queue_size as usize, None);

        log::debug!("New virtqueue sz: {queue_size}");

        let self_ = Rc::new(RefCell::new(Virtqueue {
            virt_addr,
            device_kind: dev.kind(),
            queue_size,
            queue_num,
            queue_notify_off: 0,
            descriptors,
            available_ring,
            used_ring,
            free_head_idx: 0,
            next_used_idx: 0,
            wait_handle: RaiiHandle::from(SysHandle::NONE),
            tasks_started: false,
            kick_window: KickWindow::new(queue_size),
            header_buffers,
            notify_bar: core::ptr::null(),
            notify_offset: 0,
            queue_size_mask: queue_size - 1,
            alloc_waiters: VecDeque::new(),
            completion_waiters,
            ordered_consumer_claimed: false,
            ordered_waiter: None,

            virtio_f_event_idx_negotiated: false,
        }));

        Ok(self_)
    }

    /// Start a complete device's queue tasks. A returned error leaves every
    /// queue unstarted; validation precedes all task ownership.
    pub(crate) fn start_tasks(queues: &[Rc<RefCell<Self>>]) -> Result<()> {
        for queue in queues {
            let queue = queue.borrow();
            if queue.wait_handle.syshandle() == SysHandle::NONE || queue.tasks_started {
                return Err(ErrorKind::InvalidInput.into());
            }
        }
        for queue in queues {
            queue.borrow_mut().tasks_started = true;
        }
        for queue in queues {
            let reclaim_queue = queue.clone();
            moto_sdk::async_runtime::LocalRuntime::spawn(async move {
                Self::reclaim_task(reclaim_queue).await;
            });
            #[cfg(debug_assertions)]
            Self::spawn_monitoring_task(queue.clone());
        }
        Ok(())
    }

    #[cfg(debug_assertions)]
    fn spawn_monitoring_task(this: Rc<RefCell<Self>>) {
        moto_sdk::async_runtime::LocalRuntime::spawn(async move {
            log::warn!("VirtQ monitoring thread started");
            let mut errors = 0;
            let mut prev_used = 0;
            loop {
                if errors == 0 {
                    moto_sdk::async_runtime::sleep(std::time::Duration::from_secs(1)).await;
                } else {
                    moto_sdk::async_runtime::sleep(std::time::Duration::from_millis(10)).await;
                }
                let vq = this.borrow();

                let driver_used_idx = vq.next_used_idx;
                if prev_used != driver_used_idx {
                    prev_used = driver_used_idx;
                    errors = 0;
                    continue;
                }

                let alloc_waiters = vq.alloc_waiters.len();
                let ordered_waiters = usize::from(vq.ordered_waiter.is_some());
                let mut completion_waiters = 0;
                let mut cw_idx = 0;
                for (idx, cw) in vq.completion_waiters.iter().enumerate() {
                    if cw.is_some() {
                        completion_waiters += 1;
                        cw_idx = idx;
                    }
                }

                let has_used = vq.has_new_used();
                if has_used && (alloc_waiters + completion_waiters + ordered_waiters > 0) {
                    errors += 1;
                    let device_used_idx = unsafe { vq.used_ring.idx.read_volatile() };

                    log::error!(
                        "vq {:?}:{}: aw: {alloc_waiters} cw: {completion_waiters} ow: {ordered_waiters} driver used: 0x{driver_used_idx:x} device used: 0x{device_used_idx:x} idx: 0x{cw_idx:x}",
                        vq.device_kind,
                        vq.queue_num
                    );

                    if errors == 2 {
                        drop(vq);
                        let mut vq = this.borrow_mut();
                        let reclaimed = vq.reclaim_used_and_rearm();

                        for waiter in vq.completion_waiters.iter() {
                            if let Some(waiter) = waiter {
                                log::error!(
                                    "waking a stalled completion waiter on {:?}; reclaimed: {reclaimed}",
                                    vq.device_kind
                                );
                                waiter.wake_by_ref();
                            }
                        }
                        errors = 0;
                    }
                } else {
                    errors = 0;
                }
            }
        });
    }

    async fn reclaim_task(this: Rc<RefCell<Self>>) {
        let mut irq = this.borrow().wait_handle.syshandle().as_future();

        loop {
            this.borrow_mut().reclaim_used_and_rearm();
            (&mut irq).await.unwrap();
            irq.rearm();
        }
    }

    pub fn queue_size(&self) -> u16 {
        self.queue_size
    }

    pub fn set_wait_handle(&mut self, handle: SysHandle) {
        self.wait_handle = RaiiHandle::from(handle);
    }

    pub fn set_f_event_idx_negotiated(&mut self) {
        self.virtio_f_event_idx_negotiated = true;
    }

    pub(crate) fn ordered_completions(this: Rc<RefCell<Self>>) -> OrderedCompletions {
        let next_used_idx = {
            let mut virtq = this.borrow_mut();
            assert!(
                !virtq.ordered_consumer_claimed,
                "ordered completion consumer already claimed"
            );
            mfence();
            let device_used_idx = unsafe { virtq.used_ring.idx.read_volatile() };
            assert_eq!(
                device_used_idx, virtq.next_used_idx,
                "ordered completion consumer requires no pending used entries"
            );
            assert!(
                virtq
                    .header_buffers
                    .iter()
                    .all(|header| !header.in_use_by_device && !header.in_use_by_completion),
                "ordered completion consumer requires an idle queue"
            );
            virtq.ordered_consumer_claimed = true;
            virtq.next_used_idx
        };
        OrderedCompletions {
            virtqueue: this,
            next_used_idx,
        }
    }

    fn notify_device_if_needed(&mut self, new_idx: u16) {
        debug_assert!(self.kick_window.has_pending());
        mfence();
        // Safety: safe by construction.
        unsafe {
            let needs_kick = if self.virtio_f_event_idx_negotiated {
                // VirtIO 1.1 §2.6.10 and Appendix A, virtq_need_event. The
                // device can re-arm for an earlier entry after suppressing a kick.
                let event_idx = self.used_ring.avail_event.read_volatile();
                self.kick_window.needs_event(event_idx, new_idx)
            } else {
                self.used_ring.flags.read_volatile() & VIRTQ_USED_F_NO_NOTIFY == 0
            };
            if needs_kick {
                (*self.notify_bar).write_u16(self.notify_offset, self.queue_num);
                self.kick_window.record_kick();
                mfence();
            }
        }
    }

    fn disable_irq(&mut self) {
        unsafe {
            if self.virtio_f_event_idx_negotiated {
                // NOOP: it's the way.
            } else {
                mfence();
                (self.available_ring.flags as *mut u16).write_volatile(1);
                mfence();
            }
        }
    }

    fn enable_irq(&mut self) {
        mfence();
        unsafe {
            if self.virtio_f_event_idx_negotiated {
                self.available_ring
                    .used_event
                    .write_volatile(self.next_used_idx);
            } else {
                (self.available_ring.flags as *mut u16).write_volatile(0);
            }
        }
        mfence();
    }

    pub fn set_notify_params(&mut self, notify_bar: *const PciBar, notify_offset: u64) {
        self.notify_bar = notify_bar;
        self.notify_offset = notify_offset;
    }

    fn update_and_increment_available_idx<const NOTIFY: bool>(&mut self, head: u16) {
        // Note: we can unconditionally add/increment available_idx
        //       because we successfully allocated (available) descriptors.
        mfence();
        let new_idx = unsafe {
            let idx = self.available_ring.next_available_idx.read_volatile();
            self.available_ring
                .ring
                .as_mut_ptr()
                .add((idx & self.queue_size_mask) as usize)
                .write_volatile(head);
            mfence();

            // Note: we must wrap around at u16::MAX, not at queue_size, otherwise
            // both CHV and Qemu misbehave.
            let next_idx = idx.wrapping_add(1);
            self.available_ring
                .next_available_idx
                .write_volatile(next_idx);
            next_idx
        };
        self.kick_window.record_publish();
        if NOTIFY {
            self.notify_device_if_needed(new_idx);
        } else {
            // Order the available index before a later DRIVER_OK write.
            mfence();
        }
    }

    /// Notify after a bounded batch was published with notifications deferred.
    /// The caller must invoke this only after setting DRIVER_OK.
    pub(crate) fn kick_deferred(&mut self) {
        if self.kick_window.has_pending() {
            let new_idx = unsafe { self.available_ring.next_available_idx.read_volatile() };
            self.notify_device_if_needed(new_idx);
        }
    }

    pub fn alloc_descriptor_chain(&mut self, chain_len: u16) -> Option<u16> {
        debug_assert!(chain_len <= self.queue_size);
        let chain_start = self.free_head_idx;

        let mut curr = chain_start;
        let mut marked = 0_u16;
        for idx in 0..chain_len {
            debug_assert!(curr < self.queue_size);

            let header_buffer = &mut self.header_buffers[curr as usize];
            if header_buffer.in_use_by_device || header_buffer.in_use_by_completion {
                break;
            }
            header_buffer.in_use_by_device = true;
            marked += 1;

            let descriptor = self.get_descriptor_mut(curr);

            if idx == (chain_len - 1) {
                descriptor.flags = 0; // Clear VIRTQ_DESC_F_NEXT, if any.
                self.free_head_idx = descriptor.next;

                return Some(chain_start);
            }
            descriptor.flags = VIRTQ_DESC_F_NEXT;

            // A freed chain whose tail was the exhausted free head links to
            // itself; the ownership marks above stop the walk there.
            curr = descriptor.next;
        }

        // Allocation failed: clear "in_use" on exactly the `marked`
        // descriptors above. The blocking descriptor and everything past it
        // belong to in-flight chains (the free list wraps into them when it
        // runs out) and must not be touched: unmarking them would make their
        // completions report as done while the device still owns the memory.
        curr = chain_start;
        for _ in 0..marked {
            self.header_buffers[curr as usize].in_use_by_device = false;
            curr = self.get_descriptor_mut(curr).next;
        }

        None
    }

    fn free_descriptor_chain(&mut self, chain_head: u16) {
        let mut curr = chain_head;
        let free_head_idx = self.free_head_idx;

        // Note: if all descriptors have been allocated, and this one is the first
        // one, curr will be equal to free_head_idx.
        // debug_assert_ne!(curr, free_head_idx);

        loop {
            debug_assert!(!self.header_buffers[curr as usize].in_use_by_device);
            debug_assert!(!self.header_buffers[curr as usize].in_use_by_completion);

            let descriptor = self.get_descriptor_mut(curr);
            if descriptor.flags & VIRTQ_DESC_F_NEXT == 0 {
                descriptor.next = free_head_idx;
                break;
            }
            curr = descriptor.next;
        }

        self.free_head_idx = chain_head;

        // Wake a couple of waiters (this deallocation may free more descriptors
        // than the first waiter may consume).
        if let Some(waker) = self.alloc_waiters.pop_front() {
            waker.wake();
            if let Some(waker) = self.alloc_waiters.pop_front() {
                waker.wake();
            }
        }
    }

    /// Get a buffer to use with descriptor at idx; return the buffer and the next idx.
    pub fn get_buffer<T>(&mut self, idx: u16) -> (&'static mut T, u64, u16) {
        debug_assert!(idx < self.queue_size);
        let next = self.get_descriptor_mut(idx).next;
        self.header_buffers[idx as usize].assert_layout::<T>();
        // Safety: the type's size and alignment were checked above.
        unsafe {
            let pbuf = &mut self.header_buffers[idx as usize].buf;
            let addr = pbuf.raw_ptr_mut() as usize;
            (
                (addr as *mut T).as_mut().unwrap(),
                pbuf.phys_addr() as u64,
                next,
            )
        }
    }

    /// The index of the descriptor following `idx` in its chain.
    pub(crate) fn next_idx(&self, idx: u16) -> u16 {
        self.get_descriptor(idx).next
    }

    fn get_descriptor_mut(&mut self, idx: u16) -> &mut VirtqDesc {
        debug_assert!(idx < self.queue_size);

        &mut self.descriptors[idx as usize]
    }

    fn get_descriptor(&self, idx: u16) -> &VirtqDesc {
        debug_assert!(idx < self.queue_size);

        &self.descriptors[idx as usize]
    }

    pub(crate) fn add_buffs<T>(
        this: Rc<RefCell<Self>>,
        data: &[UserData],
        outgoing: u16,
        incoming: u16,
        chain_head: u16,
        bytes: T,
    ) -> VqCompletion<T> {
        Self::add_buffs_with_notification::<T, true>(
            this, data, outgoing, incoming, chain_head, bytes,
        )
    }

    pub(crate) fn add_buffs_deferred<T>(
        this: Rc<RefCell<Self>>,
        data: &[UserData],
        outgoing: u16,
        incoming: u16,
        chain_head: u16,
        bytes: T,
    ) -> VqCompletion<T> {
        Self::add_buffs_with_notification::<T, false>(
            this, data, outgoing, incoming, chain_head, bytes,
        )
    }

    fn add_buffs_with_notification<T, const NOTIFY: bool>(
        this: Rc<RefCell<Self>>,
        data: &[UserData],
        outgoing: u16,
        incoming: u16,
        chain_head: u16,
        bytes: T,
    ) -> VqCompletion<T> {
        assert_ne!(outgoing + incoming, 0);
        assert_eq!(outgoing + incoming, data.len() as u16);

        let mut curr = chain_head;
        let mut this_mut = this.borrow_mut();

        let elements = outgoing + incoming;
        for el_idx in 0..elements {
            debug_assert!(this_mut.header_buffers[curr as usize].in_use_by_device);
            this_mut.header_buffers[curr as usize].in_use_by_completion = true;

            let descriptor = this_mut.get_descriptor_mut(curr);
            let el = data.get(el_idx as usize).unwrap();
            descriptor.addr = el.phys_addr;
            descriptor.len = el.len;

            let mut flags: u16 = 0;
            if el_idx < (elements - 1) {
                flags |= VIRTQ_DESC_F_NEXT;
            }
            if el_idx >= outgoing {
                flags |= VIRTQ_DESC_F_WRITE;
            }
            descriptor.flags = flags;
            curr = descriptor.next;
        }

        // Note: we can unconditionally add/increment available_idx
        //       because we successfully allocated (available) descriptors.
        this_mut.update_and_increment_available_idx::<NOTIFY>(chain_head);
        core::mem::drop(this_mut);

        VqCompletion {
            chain_head,
            virtqueue: this,
            data: Some(bytes),
            expect_blk_status: false,
        }
    }

    fn has_new_used(&self) -> bool {
        mfence();
        self.next_used_idx != unsafe { self.used_ring.idx.read_volatile() }
    }

    fn reclaim_used(&mut self) -> Option<u16> {
        // See section 2.7.14 in Virtio PDF v 1.3.
        mfence();
        // SAFETY: safe by construction.
        if self.next_used_idx == unsafe { self.used_ring.idx.read_volatile() } {
            return None;
        }

        let head = self.next_used_idx & self.queue_size_mask;
        let elem = &self.used_ring.ring[head as usize];

        let raw_chain_head = elem.id;
        assert!(
            raw_chain_head < u32::from(self.queue_size),
            "virtio used descriptor ID out of range"
        );
        let chain_head = raw_chain_head as u16;
        self.header_buffers[chain_head as usize].consumed = elem.len;

        let mut curr = chain_head;
        let mut chain_in_use = true;
        loop {
            self.header_buffers[curr as usize].in_use_by_device = false;
            if curr == chain_head {
                chain_in_use = self.header_buffers[curr as usize].in_use_by_completion;
            } else {
                debug_assert_eq!(
                    chain_in_use,
                    self.header_buffers[curr as usize].in_use_by_completion
                );
            }

            let descriptor = self.get_descriptor_mut(curr);
            if (descriptor.flags & VIRTQ_DESC_F_NEXT) != 0 {
                curr = descriptor.next;
            } else {
                break;
            }
        }

        if !chain_in_use {
            self.free_descriptor_chain(chain_head);
        }

        self.next_used_idx = self.next_used_idx.wrapping_add(1);
        if let Some(waker) = self.ordered_waiter.take() {
            waker.wake();
        }
        if let Some(waker) = self.completion_waiters[chain_head as usize].take() {
            waker.wake();
        }
        Some(chain_head)
    }

    /// Drain complete chains and leave interrupts armed at the stable cursor.
    /// Every reclamation path must update EVENT_IDX before returning, including
    /// opportunistic callers outside the main reclaimer task.
    fn reclaim_used_and_rearm(&mut self) -> usize {
        let mut reclaimed = 0;
        loop {
            self.disable_irq();
            while self.reclaim_used().is_some() {
                reclaimed += 1;
            }
            self.enable_irq();
            if !self.has_new_used() {
                return reclaimed;
            }
        }
    }

    fn get_result(&self, chain_head: u16) -> u32 {
        let consumed = self.header_buffers[chain_head as usize].consumed;
        let _ = self.last_descriptor(chain_head);
        consumed
    }

    /// The last descriptor of `chain_head`'s chain.
    fn last_descriptor(&self, chain_head: u16) -> u16 {
        let mut curr = chain_head;
        loop {
            let header_buffer = &self.header_buffers[curr as usize];
            debug_assert!(!header_buffer.in_use_by_device);
            debug_assert!(header_buffer.in_use_by_completion);

            let descriptor = self.get_descriptor(curr);
            if descriptor.flags & VIRTQ_DESC_F_NEXT != 0 {
                curr = descriptor.next;
                continue;
            }

            return curr;
        }
    }

    /// The device-written status byte, which block requests carry in their
    /// last (device-writable) descriptor. Only meaningful for chains built
    /// with such a descriptor; see `VqCompletion::expect_blk_status`.
    fn get_blk_status(&self, chain_head: u16) -> u8 {
        let last = self.last_descriptor(chain_head);
        // SAFETY: the header buffer is 16-byte aligned, at least 8 bytes
        // long, and the device no longer owns it (asserted above).
        let status = unsafe {
            (self.header_buffers[last as usize].buf.raw_ptr() as *const u64).read_volatile()
        };
        status as u8
    }
}

impl OrderedCompletions {
    pub(crate) fn poll_next(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<u16> {
        let mut virtq = self.virtqueue.borrow_mut();
        mfence();
        let device_used_idx = unsafe { virtq.used_ring.idx.read_volatile() };
        let reclaimed_lag = virtq.next_used_idx.wrapping_sub(self.next_used_idx);
        let device_lag = device_used_idx.wrapping_sub(self.next_used_idx);
        assert!(
            reclaimed_lag <= virtq.queue_size,
            "ordered completion cursor exceeded by reclaimer"
        );
        assert!(
            device_lag <= virtq.queue_size,
            "ordered completion cursor exceeded by device"
        );
        assert!(
            reclaimed_lag <= device_lag,
            "ordered completion reclaimer passed device"
        );

        if reclaimed_lag == 0 {
            match &mut virtq.ordered_waiter {
                Some(waker) => waker.clone_from(cx.local_waker()),
                None => virtq.ordered_waiter = Some(cx.local_waker().clone()),
            }
            return std::task::Poll::Pending;
        }

        let slot = self.next_used_idx & virtq.queue_size_mask;
        let raw_head =
            unsafe { core::ptr::addr_of!(virtq.used_ring.ring[slot as usize].id).read_volatile() };
        assert!(
            raw_head < u32::from(virtq.queue_size),
            "virtio used descriptor ID out of range"
        );
        let head = raw_head as u16;
        let header = &virtq.header_buffers[head as usize];
        assert!(
            !header.in_use_by_device && header.in_use_by_completion,
            "ordered completion is not retained by its owner"
        );
        self.next_used_idx = self.next_used_idx.wrapping_add(1);
        virtq.ordered_waiter = None;
        std::task::Poll::Ready(head)
    }
}

impl Drop for OrderedCompletions {
    fn drop(&mut self) {
        self.virtqueue.borrow_mut().ordered_waiter = None;
    }
}

impl Drop for Virtqueue {
    fn drop(&mut self) {
        log::error!("Virtqueue::drop(): not implemented");
    }
}

pub(crate) struct VqCompletion<T> {
    chain_head: u16,
    virtqueue: Rc<RefCell<Virtqueue>>,
    data: Option<T>, // Option because we need to take it out.
    /// Whether the chain ends in a virtio-blk status descriptor that
    /// `do_poll` must check. Net chains have no such descriptor.
    expect_blk_status: bool,
}

impl<T> VqCompletion<T> {
    pub(crate) fn chain_head(&self) -> u16 {
        self.chain_head
    }

    /// A copy of the chain head's header buffer, i.e. of whatever the device
    /// wrote into the first descriptor. Only meaningful once the completion
    /// has resolved; the buffer stays ours until this completion is dropped,
    /// which is what releases the chain. The caller must already have valid
    /// completion ownership.
    pub(crate) fn read_header<H: Copy>(&self) -> H {
        let virtq = self.virtqueue.borrow();
        let header_buffer = &virtq.header_buffers[self.chain_head as usize];
        header_buffer.assert_layout::<H>();
        debug_assert!(!header_buffer.in_use_by_device);
        // SAFETY: size/alignment were checked above, and the device no longer
        // owns the buffer.
        unsafe { (header_buffer.buf.raw_ptr() as *const H).read_volatile() }
    }

    /// Marks this completion's chain as ending in a virtio-blk status
    /// descriptor, so `do_poll` fails the request when the device reports an
    /// error instead of publishing an unfilled buffer as valid data.
    pub(crate) fn expect_blk_status(mut self) -> Self {
        self.expect_blk_status = true;
        self
    }

    pub(crate) fn do_poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<(T, Result<(u32)>)> {
        let mut virtq = self.virtqueue.borrow_mut();

        if !virtq.header_buffers[self.chain_head as usize].in_use_by_device {
            let consumed = virtq.get_result(self.chain_head);
            let status = if self.expect_blk_status {
                virtq.get_blk_status(self.chain_head)
            } else {
                VIRTIO_BLK_S_OK
            };

            // log::debug!("completion done: OK: {consumed}");
            drop(virtq);
            let result = if status == VIRTIO_BLK_S_OK {
                Ok(consumed)
            } else {
                // The device did not fill the buffers; reporting success here
                // would publish whatever they previously held as valid data.
                log::error!("virtio request failed: device status {status}");
                Err(ErrorKind::Other.into())
            };
            return std::task::Poll::Ready((self.data.take().unwrap(), result));
        }

        // Register only while the device owns the chain; reclaim_used() takes
        // the waker when it completes. A re-poll with the same waker is free.
        let waiter = &mut virtq.completion_waiters[self.chain_head as usize];
        match waiter {
            Some(waker) => waker.clone_from(cx.local_waker()),
            None => *waiter = Some(cx.local_waker().clone()),
        }
        std::task::Poll::Pending
    } // fn poll()
}

impl<T> Drop for VqCompletion<T> {
    fn drop(&mut self) {
        let mut virtqueue = self.virtqueue.borrow_mut();
        let device_owned = |queue: &Virtqueue| {
            let mut curr = self.chain_head;
            loop {
                if queue.header_buffers[curr as usize].in_use_by_device {
                    return true;
                }
                let descriptor = queue.get_descriptor(curr);
                if descriptor.flags & VIRTQ_DESC_F_NEXT == 0 {
                    return false;
                }
                curr = descriptor.next;
            }
        };
        if device_owned(&virtqueue) {
            // An unpolled completion may already be on the used ring.
            virtqueue.reclaim_used_and_rearm();
            assert!(
                !device_owned(&virtqueue),
                "virtio completion dropped while the device still owns its DMA buffers"
            );
        }
        let mut curr = self.chain_head;
        let mut chain_in_use = true;
        virtqueue.completion_waiters[self.chain_head as usize] = None;

        loop {
            virtqueue.header_buffers[curr as usize].in_use_by_completion = false;
            if curr == self.chain_head {
                chain_in_use = virtqueue.header_buffers[curr as usize].in_use_by_device;
            } else {
                debug_assert_eq!(
                    chain_in_use,
                    virtqueue.header_buffers[curr as usize].in_use_by_device
                );
            }

            let descriptor = virtqueue.get_descriptor(curr);
            if descriptor.flags & VIRTQ_DESC_F_NEXT != 0 {
                curr = descriptor.next;
                continue;
            } else {
                break;
            }
        }

        if !chain_in_use {
            virtqueue.free_descriptor_chain(self.chain_head);
        }
    }
}

pub struct WriteCompletion<T: Unpin> {
    pub(crate) vq_completion: VqCompletion<T>,
}

impl<T: Unpin> Future for WriteCompletion<T> {
    type Output = (T, Result<()>);

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.as_mut()
            .vq_completion
            .do_poll(cx)
            .map(|(val, res)| (val, res.map(|_| ())))
    }
}

pub struct ReadCompletion<T: AsMut<VirtioIoBuf> + Unpin> {
    pub(crate) vq_completion: VqCompletion<T>,
    pub(crate) size_adjustor: fn(u32) -> u32,
}

impl<T: AsMut<VirtioIoBuf> + Unpin> Future for ReadCompletion<T> {
    type Output = (T, Result<()>);

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.as_mut()
            .vq_completion
            .do_poll(cx)
            .map(|(mut val, res)| {
                if let Ok(sz) = res {
                    if sz != 4097 {
                        log::debug!("ReadCompletion done: {sz}");
                    }
                    val.as_mut().set_len((self.size_adjustor)(sz) as usize);
                }

                (val, res.map(|_| ()))
            })
    }
}
