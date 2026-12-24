//! A generalized asyncrhonous I/O channel.
//!
//! Inspired by io_uring, but necessarily different because it is used
//! for communication between two userspace processes instead of
//! between the kernel and a userspace process.
//!
//! Also simpler than io_uring. More specifically, SQE and CQE have the same layout.
//!
//! Async: ServerConnection uses local wakers, ClientConnection uses cross-thread wakers.
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::{fmt::Debug, sync::atomic::*};

use crate::async_runtime::{AsFuture, SysHandleFuture};
use alloc::sync::Arc;
use alloc::vec::Vec;
use moto_rt::Result;
use moto_rt::mutex::Mutex;
use moto_sys::*;

// Although client+server can use any value in QueueEntry::command, it is recommended
// that they respect the ranges below.

// Command values in [1..CMD_RESERVED_MAX_CORE] are reserved for core commands,
// such as CMD_NOOP and CMD_CANCEL.
pub const CMD_RESERVED_MAX_CORE: u16 = 0x100;

// Command values in [CMD_RESERVED_MIN_LOCAL..CMD_RESERVED_MAX_LOCAL] are reserved for
// local commands, i.e. those that are not supposed to trigger an IPC.
pub const CMD_RESERVED_MIN_LOCAL: u16 = CMD_RESERVED_MAX_CORE; // 0x100
pub const CMD_RESERVED_MAX_LOCAL: u16 = CMD_RESERVED_MIN_LOCAL + 0x1000; // 0x1100 = 4352

// Free to use above that.
pub const CMD_RESERVED_MAX: u16 = CMD_RESERVED_MAX_LOCAL; // 0x1100

// A noop command that triggers an immediate completion. Used for testing throughput/latency.
pub const CMD_NOOP_OK: u16 = 1;

// If this flag is set, the "server" will put its current timestamp (tsc) into
// payload::args_64()[2].
pub const FLAG_CMD_NOOP_OK_TIMESTAMP: u32 = 1;

pub const PAGE_SIZE: usize = 4096;

#[repr(C, align(4096))]
pub struct Page {
    bytes: [u8; PAGE_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union Payload {
    shared_pages: [u16; 12],
    args_8: [u8; 24],
    args_16: [u16; 12],
    args_32: [u32; 6],
    args_64: [u64; 3],
}

const _PAYLOAD_SIZE: () = assert!(core::mem::size_of::<Payload>() == 24);

impl Payload {
    pub fn new_zeroed() -> Self {
        Self { args_64: [0; 3] }
    }

    pub fn shared_pages_mut(&mut self) -> &mut [u16; 12] {
        unsafe { &mut self.shared_pages }
    }

    pub fn shared_pages(&self) -> &[u16; 12] {
        unsafe { &self.shared_pages }
    }

    pub fn args_8_mut(&mut self) -> &mut [u8; 24] {
        unsafe { &mut self.args_8 }
    }

    pub fn args_16_mut(&mut self) -> &mut [u16; 12] {
        unsafe { &mut self.args_16 }
    }

    pub fn args_32_mut(&mut self) -> &mut [u32; 6] {
        unsafe { &mut self.args_32 }
    }

    pub fn args_64_mut(&mut self) -> &mut [u64; 3] {
        unsafe { &mut self.args_64 }
    }

    pub fn set_arg_128(&mut self, val: u128) {
        self.args_64_mut()[0] = (val >> 64) as u64;
        self.args_64_mut()[1] = (val & (u64::MAX as u128)) as u64;
    }

    pub fn args_8(&self) -> &[u8; 24] {
        unsafe { &self.args_8 }
    }

    pub fn args_16(&self) -> &[u16; 12] {
        unsafe { &self.args_16 }
    }

    pub fn args_32(&self) -> &[u32; 6] {
        unsafe { &self.args_32 }
    }

    pub fn args_64(&self) -> &[u64; 3] {
        unsafe { &self.args_64 }
    }

    pub fn arg_128(&self) -> u128 {
        (self.args_64()[0] as u128) << 64 | (self.args_64()[1] as u128)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Msg {
    pub id: u64,           // IN. See user_data in io_uring.pdf. Used by client-side executor.
    pub handle: u64,       // IN/OUT. Like Windows handle, or Unix fd.
    pub wake_handle: u64,  // IN (used by client-side executor to notify upon completion).
    pub command: u16,      // IN.
    pub status: ErrorCode, // OUT.
    pub flags: u32,        // IN/OUT.
    pub payload: Payload,  // IN/OUT.
}

const _MSG_SIZE: () = assert!(core::mem::size_of::<Msg>() == 56);

// Cache-line aligned, cache-line sized.
#[repr(C, align(64))]
struct MsgSlot {
    pub stamp: AtomicU64, // IN/OUT: same as stamp in crossbeam ArrayQueue, or sequence_ in Dmitry Vyukov's mpmc.
    pub msg: core::cell::UnsafeCell<Msg>,
}

// Safety: we carefully control acess to slots via stamps. See send/recv below.
unsafe impl Sync for MsgSlot {}

const _SLOT_SIZE: () = assert!(core::mem::size_of::<MsgSlot>() == 64);

impl Debug for Msg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Msg").field("id", &self.id).finish()
    }
}

impl Default for Msg {
    fn default() -> Self {
        Msg::new()
    }
}

impl Msg {
    pub fn new() -> Self {
        let mut result: Self = unsafe { core::mem::MaybeUninit::zeroed().assume_init() };
        result.status = moto_rt::Error::NotReady.into();
        result
    }

    pub fn clear(&mut self) {
        *self = Self::new();
    }

    pub fn status(&self) -> Result<()> {
        if self.status == moto_rt::Error::Ok.into() {
            Ok(())
        } else {
            Err(self.status.into())
        }
    }

    pub fn set_long_handle(&mut self, handle: u128) {
        self.handle = (handle >> 64) as u64;
        self.wake_handle = (handle & (u64::MAX as u128)) as u64;
    }

    pub fn get_long_handle(&self) -> u128 {
        (self.handle as u128) << 64 | (self.wake_handle as u128)
    }
}

pub const QUEUE_SIZE: u64 = 64;
const QUEUE_MASK: u64 = QUEUE_SIZE - 1;
pub const CHANNEL_PAGE_COUNT: usize = 64;
const _: () = assert!(CHANNEL_PAGE_COUNT <= u64::BITS as usize);

/// What a channel operation detected about the peer's misbehavior. Reported to
/// the installed [`ChannelErrorHandler`]; the enum leaves room for other error
/// sites to route through the same handler later.
#[derive(Clone, Copy, Debug)]
pub enum ChannelError {
    /// A page was freed that was not in use -- a double free. On a server
    /// channel a client causes this by naming an already-recovered (still
    /// server-held) page in a second message, so its second recovery frees a
    /// page the server already freed. `server_page` distinguishes a client
    /// page (peer misbehavior) from a server page (a local bug).
    FreeingUnusedPage { page_idx: u16, server_page: bool },
}

/// A hook a server installs to be notified when a channel operation detects
/// peer misbehavior, instead of the library panicking -- so it can drop the
/// offending client (`remote`, the connection's peer handle) and keep serving.
/// See [`set_error_handler`].
pub type ChannelErrorHandler = fn(remote: SysHandle, error: ChannelError);

// Process-global, matching the THREAD_EXIT_HOOK idiom in moto-io's channel
// runtime: a single server process (sys-io) installs it once. 0 == unset,
// which keeps the historical panic -- correct for a client-side double free (a
// local bug) and for tests/clients that install no handler.
static ERROR_HANDLER: AtomicUsize = AtomicUsize::new(0);

/// Install the process-wide channel error handler (see [`ChannelErrorHandler`]).
/// Last writer wins; typically called once at server startup.
pub fn set_error_handler(handler: ChannelErrorHandler) {
    ERROR_HANDLER.store(handler as usize, Ordering::Release);
}

fn error_handler() -> Option<ChannelErrorHandler> {
    match ERROR_HANDLER.load(Ordering::Acquire) {
        0 => None,
        // Safety: only a ChannelErrorHandler fn pointer is ever stored here,
        // by set_error_handler.
        addr => Some(unsafe { core::mem::transmute::<usize, ChannelErrorHandler>(addr) }),
    }
}

#[derive(Clone, Copy, Debug)]
enum EndpointType {
    Client,
    Server,
}

impl EndpointType {
    fn peer(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }

    fn subchannel(self, mask: u64) -> SubChannel {
        match self {
            Self::Client => SubChannel::Client(mask),
            Self::Server => SubChannel::Server(mask),
        }
    }

    fn page_flag(self) -> u16 {
        match self {
            Self::Client => 0,
            Self::Server => 1 << 15,
        }
    }

    fn decode_page(self, index: u16) -> Result<RawIoPage> {
        // Strip the expected flag. A pool mismatch leaves the high bit set.
        let page_idx = index ^ self.page_flag();
        if usize::from(page_idx) >= CHANNEL_PAGE_COUNT {
            return Err(moto_rt::Error::InvalidArgument);
        }
        Ok(RawIoPage {
            page_idx,
            s_type: self,
        })
    }
}

#[derive(Clone, Copy, Debug)]
enum SubChannel {
    Client(u64),
    Server(u64),
}

impl From<SubChannel> for EndpointType {
    fn from(val: SubChannel) -> EndpointType {
        match val {
            SubChannel::Client(_) => EndpointType::Client,
            SubChannel::Server(_) => EndpointType::Server,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct RawIoPage {
    page_idx: u16,
    s_type: EndpointType,
}

#[repr(u64)]
enum WaitType {
    #[allow(unused)]
    NoWait = 0,
    WaitingToSend = 1,
    WaitingToRecv = 2,
}

#[repr(C, align(4096))]
struct RawChannel {
    // First 4 cache lines.
    client_queue_head: AtomicU64,
    _pad1: [u64; 7],
    client_queue_tail: AtomicU64,
    _pad2: [u64; 7],
    server_queue_head: AtomicU64,
    _pad3: [u64; 7],
    server_queue_tail: AtomicU64,
    _pad4: [u64; 7],

    // Next 8 cache lines.
    client_pages_in_use: AtomicU64,
    _pad5: [u64; 7],
    server_pages_in_use: AtomicU64,
    _pad6: [u64; 7],

    client_waits: AtomicU64,
    _pad7: [u64; 7],
    server_waits: AtomicU64,
    _pad8: [u64; 7],
    client_page_waits: AtomicU64,
    _pad9: [u64; 7],
    server_page_waits: AtomicU64,

    // Pad to PAGE_SIZE
    _pad10: [u8; 3512],

    // offset: 4096 = 1 page; client=>server queue.
    client_queue: [MsgSlot; QUEUE_SIZE as usize], // 4096 bytes = 8 blocks

    // offset: 8192 = 2 pages; server=>client queue.
    server_queue: [MsgSlot; QUEUE_SIZE as usize], // 4096 bytes = 8 blocks

    client_pages: [Page; CHANNEL_PAGE_COUNT],
    server_pages: [Page; CHANNEL_PAGE_COUNT],
}

const _RAW_CHANNEL_SIZE: () = assert!(core::mem::size_of::<RawChannel>() == ((128 + 3) * 4096));

impl RawChannel {
    fn is_empty(&self) -> bool {
        self.client_queue_head.load(Ordering::Acquire)
            == self.client_queue_tail.load(Ordering::Acquire)
            && self.server_queue_head.load(Ordering::Acquire)
                == self.server_queue_tail.load(Ordering::Acquire)
            && self.client_pages_in_use.load(Ordering::Relaxed) == 0
            && self.server_pages_in_use.load(Ordering::Relaxed) == 0
    }

    fn assert_empty(&self) {
        if !self.is_empty() {
            self.dump_state();
        }
        assert_eq!(
            self.client_queue_head.load(Ordering::Acquire),
            self.client_queue_tail.load(Ordering::Acquire)
        );
        assert_eq!(
            self.server_queue_head.load(Ordering::Acquire),
            self.server_queue_tail.load(Ordering::Acquire)
        );
        assert_eq!(0, self.client_pages_in_use.load(Ordering::Relaxed));
        assert_eq!(0, self.server_pages_in_use.load(Ordering::Relaxed));
    }

    #[allow(clippy::mut_from_ref)]
    fn page_bytes(&self, raw_page: RawIoPage) -> Result<&mut [u8]> {
        if raw_page.page_idx >= (CHANNEL_PAGE_COUNT as u16) {
            return Err(moto_rt::Error::InvalidArgument);
        }

        unsafe {
            let addr = match raw_page.s_type {
                EndpointType::Server => {
                    &self.server_pages[raw_page.page_idx as usize] as *const _ as usize
                }
                EndpointType::Client => {
                    &self.client_pages[raw_page.page_idx as usize] as *const _ as usize
                }
            };
            Ok(core::slice::from_raw_parts_mut(addr as *mut u8, PAGE_SIZE))
        }
    }

    fn may_alloc_page(&self, subchannel: SubChannel) -> bool {
        let (bitmap_ref, subchannel_mask) = match subchannel {
            SubChannel::Client(mask) => (&self.client_pages_in_use, mask),
            SubChannel::Server(mask) => (&self.server_pages_in_use, mask),
        };

        let bitmap = bitmap_ref.load(Ordering::Relaxed);
        let ones = (bitmap | !subchannel_mask).trailing_ones();
        ones != 64
    }

    fn alloc_page(&self, subchannel: SubChannel) -> Result<RawIoPage> {
        let (bitmap_ref, subchannel_mask) = match subchannel {
            SubChannel::Client(mask) => (&self.client_pages_in_use, mask),
            SubChannel::Server(mask) => (&self.server_pages_in_use, mask),
        };

        loop {
            let bitmap = bitmap_ref.load(Ordering::Relaxed);
            let ones = (bitmap | !subchannel_mask).trailing_ones();
            if ones == 64 {
                // Nothing left.
                return Err(moto_rt::Error::NotReady);
            }

            let bit = 1u64 << ones;
            debug_assert_eq!(0, bitmap & bit);
            debug_assert_ne!(0, subchannel_mask & bit);
            // We cannot use fetch_xor here, because if a concurent xor succeeds, we may clear it,
            // and another concurrent xor will succeed again, leading to double alloc.
            if bitmap_ref
                .compare_exchange_weak(bitmap, bitmap | bit, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                // Contention. Mitigated via subchannels.
                continue;
            }

            return Ok(RawIoPage {
                page_idx: ones as u16,
                s_type: subchannel.into(),
            });
        }
    }

    fn alloc_pages(&self, subchannel: SubChannel, count: usize) -> Result<Vec<RawIoPage>> {
        let (bitmap_ref, subchannel_mask) = match subchannel {
            SubChannel::Client(mask) => (&self.client_pages_in_use, mask),
            SubChannel::Server(mask) => (&self.server_pages_in_use, mask),
        };
        if count > subchannel_mask.count_ones() as usize {
            return Err(moto_rt::Error::InvalidArgument);
        }

        loop {
            let bitmap = bitmap_ref.load(Ordering::Relaxed);
            let mut available = !bitmap & subchannel_mask;
            if available.count_ones() < count as u32 {
                return Err(moto_rt::Error::NotReady);
            }

            let mut selected = 0_u64;
            for _ in 0..count {
                let bit = 1_u64 << available.trailing_zeros();
                selected |= bit;
                available &= !bit;
            }
            if bitmap_ref
                .compare_exchange_weak(
                    bitmap,
                    bitmap | selected,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                return Ok((0..64)
                    .filter(|idx| selected & (1_u64 << idx) != 0)
                    .map(|idx| RawIoPage {
                        page_idx: idx,
                        s_type: subchannel.into(),
                    })
                    .collect());
            }
        }
    }

    fn free_page(&self, raw_page: RawIoPage) -> Result<()> {
        if (raw_page.page_idx as usize) >= CHANNEL_PAGE_COUNT {
            return Err(moto_rt::Error::InvalidArgument);
        }

        let bitmap = match raw_page.s_type {
            EndpointType::Client => &self.client_pages_in_use,
            EndpointType::Server => &self.server_pages_in_use,
        };

        let bit = 1u64 << raw_page.page_idx;
        // A second release must leave the slot free even if the handler returns.
        if (bitmap.fetch_and(!bit, Ordering::AcqRel) & bit) == 0 {
            // The page was not in use: a double free. Report it rather than
            // panicking here, where the offending connection is unknown --
            // IoPage::drop routes it to the installed error handler or panics.
            Err(moto_rt::Error::AlreadyInUse)
        } else {
            Ok(())
        }
    }

    // Is a message waiting in the given queue? A peek: a stored message
    // stamps its slot with tail + 1.
    fn has_msg(&self, endpoint: EndpointType) -> bool {
        let (queue_tail, queue) = match endpoint {
            EndpointType::Client => (&self.server_queue_tail, &self.server_queue),
            EndpointType::Server => (&self.client_queue_tail, &self.client_queue),
        };
        let pos = queue_tail.load(Ordering::Relaxed);
        queue[(pos & QUEUE_MASK) as usize]
            .stamp
            .load(Ordering::Acquire)
            == pos + 1
    }

    fn client_queue_full(&self) -> bool {
        let pos = self.client_queue_head.load(Ordering::Relaxed);
        let slot = &self.client_queue[(pos & QUEUE_MASK) as usize];
        let stamp = slot.stamp.load(Ordering::Acquire);

        stamp < pos
    }

    fn server_queue_full(&self) -> bool {
        let pos = self.server_queue_head.load(Ordering::Relaxed);
        let slot = &self.server_queue[(pos & QUEUE_MASK) as usize];
        let stamp = slot.stamp.load(Ordering::Acquire);

        stamp < pos
    }

    fn dump_state(&self) {
        log::info!(
            "RawChannel: sqh: {} sqt: {} cqh: {} cqt: {} client pages: 0x{:x} server pages: 0x{:x}",
            self.client_queue_head.load(Ordering::Relaxed),
            self.client_queue_tail.load(Ordering::Relaxed),
            self.server_queue_head.load(Ordering::Relaxed),
            self.server_queue_tail.load(Ordering::Relaxed),
            self.client_pages_in_use.load(Ordering::Relaxed),
            self.server_pages_in_use.load(Ordering::Relaxed),
        );
    }

    fn set_server_waiting(&self, wait_type: WaitType) {
        self.server_waits
            .fetch_or(wait_type as u64, Ordering::AcqRel);
        // Complete the wait publication before retrying the queue. This
        // pairs with is_server_waiting() after the peer publishes progress.
        //
        // NOTE: we cannot drop this fence and make fetch_or above stronger,
        // this will lead to a lost wakeup.
        fence(Ordering::SeqCst);
    }

    fn is_server_waiting(&self, wait_type: WaitType) -> bool {
        // The queue publication must become visible before we decide that
        // the peer does not need a wake.
        fence(Ordering::SeqCst);

        // NOTE: we cannot drop this fence above and make load below stronger,
        // this will lead to a lost wakeup.
        (self.server_waits.load(Ordering::Acquire) & (wait_type as u64)) != 0
    }

    fn set_server_page_wait(&self, subchannel_mask: u64) {
        self.server_page_waits
            .fetch_or(subchannel_mask, Ordering::AcqRel);
        // Pair remote page-wait publication with the allocation retry, just
        // like set_server_waiting() does for queue progress.
        fence(Ordering::SeqCst);
    }

    fn is_server_page_waiting(&self, page_mask: u64) -> bool {
        fence(Ordering::SeqCst);
        self.server_page_waits.load(Ordering::Acquire) & page_mask != 0
    }

    fn clear_server_page_wait(&self, subchannel_mask: u64) {
        self.server_page_waits
            .fetch_and(!subchannel_mask, Ordering::AcqRel);
    }

    fn clear_server_wait(&self, wait_type: WaitType) {
        self.server_waits
            .fetch_and(!(wait_type as u64), Ordering::AcqRel);
    }

    fn set_client_waiting(&self, wait_type: WaitType) {
        self.client_waits
            .fetch_or(wait_type as u64, Ordering::AcqRel);
        // See set_server_waiting().
        fence(Ordering::SeqCst);
    }

    fn is_client_waiting(&self, wait_type: WaitType) -> bool {
        // See is_server_waiting().
        fence(Ordering::SeqCst);
        (self.client_waits.load(Ordering::Acquire) & (wait_type as u64)) != 0
    }

    fn set_client_page_wait(&self, subchannel_mask: u64) {
        self.client_page_waits
            .fetch_or(subchannel_mask, Ordering::AcqRel);
        // See set_server_page_wait().
        fence(Ordering::SeqCst);
    }

    fn is_client_page_waiting(&self, page_mask: u64) -> bool {
        fence(Ordering::SeqCst);
        self.client_page_waits.load(Ordering::Acquire) & page_mask != 0
    }

    fn clear_client_page_wait(&self, subchannel_mask: u64) {
        self.client_page_waits
            .fetch_and(!subchannel_mask, Ordering::AcqRel);
    }

    fn clear_client_wait(&self, wait_type: WaitType) {
        self.client_waits
            .fetch_and(!(wait_type as u64), Ordering::AcqRel);
    }

    fn should_wake_receiver(&self, sender: EndpointType) -> bool {
        let waits = match sender {
            EndpointType::Client => &self.server_waits,
            EndpointType::Server => &self.client_waits,
        };
        let bit = WaitType::WaitingToRecv as u64;
        // Pair queue publication with the receiver's set-and-recheck ordering.
        fence(Ordering::SeqCst);
        if waits.load(Ordering::Acquire) & bit == 0 {
            return false;
        }
        // On one CPU the receiver cannot drain the burst while this sender runs.
        // Let one sender wake it after it publishes a new wait.
        if moto_sys::num_cpus() == 1 {
            return waits.fetch_and(!bit, Ordering::AcqRel) & bit != 0;
        }
        true
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct PageWaiterId(u64);

struct PageWaiter {
    id: PageWaiterId,
    waker: Waker,
}

struct PageWaitersInner {
    next_id: u64,
    waiters: Vec<PageWaiter>,
}

struct PageWaiters {
    // Bit zero publishes whether `inner.waiters` may be non-empty. The other
    // bits form a generation that advances on every local page free.
    state: AtomicU64,
    inner: Mutex<PageWaitersInner>,
}

impl PageWaiters {
    const WAITERS_PRESENT: u64 = 1;
    const GENERATION_STEP: u64 = 2;
    const GENERATION_MASK: u64 = !Self::WAITERS_PRESENT;

    const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            inner: Mutex::new(PageWaitersInner {
                next_id: 0,
                waiters: Vec::new(),
            }),
        }
    }

    fn generation(&self) -> u64 {
        self.state.load(Ordering::Acquire) & Self::GENERATION_MASK
    }

    fn remove_waiter(inner: &mut PageWaitersInner, id: PageWaiterId) -> bool {
        let Some(index) = inner.waiters.iter().position(|waiter| waiter.id == id) else {
            return false;
        };
        inner.waiters.swap_remove(index);
        true
    }

    fn register(&self, id: &mut Option<PageWaiterId>, generation: u64, waker: &Waker) -> bool {
        let mut inner = self.inner.lock();
        let registered = if let Some(id) = *id {
            if let Some(waiter) = inner.waiters.iter_mut().find(|waiter| waiter.id == id) {
                if !waiter.waker.will_wake(waker) {
                    waiter.waker.clone_from(waker);
                }
                true
            } else {
                false
            }
        } else {
            false
        };

        if !registered {
            let new_id = PageWaiterId(inner.next_id);
            inner.next_id = inner
                .next_id
                .checked_add(1)
                .expect("page waiter identity exhausted");
            inner.waiters.push(PageWaiter {
                id: new_id,
                waker: waker.clone(),
            });
            *id = Some(new_id);
        }

        // One RMW both publishes this waiter and observes the generation. A
        // concurrent notifier must either see the bit or advance the generation.
        let state = self.state.fetch_or(Self::WAITERS_PRESENT, Ordering::AcqRel);
        if state & Self::GENERATION_MASK == generation {
            return true;
        }

        let id = id.take().unwrap();
        assert!(Self::remove_waiter(&mut inner, id));
        if inner.waiters.is_empty() {
            self.state
                .fetch_and(!Self::WAITERS_PRESENT, Ordering::Release);
        }
        false
    }

    fn unregister(&self, id: &mut Option<PageWaiterId>) {
        let Some(id) = id.take() else {
            return;
        };
        let mut inner = self.inner.lock();
        if Self::remove_waiter(&mut inner, id) && inner.waiters.is_empty() {
            self.state
                .fetch_and(!Self::WAITERS_PRESENT, Ordering::Release);
        }
    }

    fn notify_all(&self) {
        let state = self
            .state
            .fetch_add(Self::GENERATION_STEP, Ordering::AcqRel);
        assert_ne!(
            state & Self::GENERATION_MASK,
            Self::GENERATION_MASK,
            "page wait generation exhausted"
        );
        if state & Self::WAITERS_PRESENT == 0 {
            return;
        }

        let mut waiters = {
            let mut inner = self.inner.lock();
            let waiters = core::mem::take(&mut inner.waiters);
            self.state
                .fetch_and(!Self::WAITERS_PRESENT, Ordering::Release);
            waiters
        };
        for waiter in waiters.drain(..) {
            waiter.waker.wake();
        }

        let mut inner = self.inner.lock();
        if waiters.capacity() > inner.waiters.capacity() {
            waiters.append(&mut inner.waiters);
            core::mem::swap(&mut inner.waiters, &mut waiters);
        }
    }

    fn wait(&self, generation: u64, remote_handle: SysHandle) -> PageWaitFuture<'_> {
        PageWaitFuture {
            waiters: self,
            generation,
            waiter_id: None,
            remote: remote_handle.as_future(),
        }
    }
}

struct PageWaitFuture<'a> {
    waiters: &'a PageWaiters,
    generation: u64,
    waiter_id: Option<PageWaiterId>,
    remote: SysHandleFuture,
}

impl Drop for PageWaitFuture<'_> {
    fn drop(&mut self) {
        self.waiters.unregister(&mut self.waiter_id);
    }
}

impl Future for PageWaitFuture<'_> {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Poll::Ready(result) = Pin::new(&mut this.remote).poll(cx) {
            this.waiters.unregister(&mut this.waiter_id);
            return Poll::Ready(result);
        }
        if !this
            .waiters
            .register(&mut this.waiter_id, this.generation, cx.waker())
        {
            this.waiters.unregister(&mut this.waiter_id);
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

enum PageWake {
    None,
    Local(Arc<PageWaiters>),
    Remote(SysHandle),
}

pub struct IoPage {
    raw_page: RawIoPage,
    raw_channel: &'static RawChannel,
    wake: PageWake,
}

#[cfg(debug_assertions)]
impl Debug for IoPage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let bitmap = match self.raw_page.s_type {
            EndpointType::Client => self.raw_channel.client_pages_in_use.load(Ordering::Acquire),
            EndpointType::Server => self.raw_channel.server_pages_in_use.load(Ordering::Acquire),
        };

        f.write_fmt(format_args!(
            "IoPage : {:?} channel 0x{:x} pages in use: 0x{bitmap:x}",
            self.raw_page, self.raw_channel as *const _ as usize
        ))
    }
}

impl Drop for IoPage {
    fn drop(&mut self) {
        if self.raw_page.page_idx != u16::MAX {
            if self.raw_channel.free_page(self.raw_page).is_err() {
                // free_page fails one way for a live page: the page was not in
                // use -- a double free. On a server this means the peer named
                // an already-recovered page, so hand it to the installed
                // handler (which drops that client) instead of crashing. With
                // no handler (client side, tests) it is a local bug -- panic,
                // as the library always has.
                let error = ChannelError::FreeingUnusedPage {
                    page_idx: self.raw_page.page_idx,
                    server_page: matches!(self.raw_page.s_type, EndpointType::Server),
                };
                let remote_handle = match &self.wake {
                    PageWake::Remote(handle) => *handle,
                    _ => SysHandle::NONE,
                };
                match error_handler() {
                    Some(handler) => handler(remote_handle, error),
                    None => panic!("io_channel: freeing unused page 0x{:x?}", self.raw_page),
                }
                return;
            }
            match &self.wake {
                PageWake::None => {}
                PageWake::Local(waiters) => waiters.notify_all(),
                PageWake::Remote(remote_handle) if *remote_handle != SysHandle::NONE => {
                    assert!(self.raw_page.page_idx < 64);
                    let page_mask = 1_u64 << (self.raw_page.page_idx as u64);

                    match self.raw_page.s_type {
                        EndpointType::Client => {
                            if self.raw_channel.is_client_page_waiting(page_mask) {
                                let _ = moto_sys::SysCpu::wake(*remote_handle);
                            }
                        }
                        EndpointType::Server => {
                            if self.raw_channel.is_server_page_waiting(page_mask) {
                                let _ = moto_sys::SysCpu::wake(*remote_handle);
                            }
                        }
                    }
                }
                PageWake::Remote(_) => {}
            }
        }
    }
}

impl IoPage {
    fn new(raw_page: RawIoPage, raw_channel: &'static RawChannel, wake: PageWake) -> Self {
        Self {
            raw_page,
            raw_channel,
            wake,
        }
    }

    pub fn bytes(&self) -> &[u8] {
        self.raw_channel.page_bytes(self.raw_page).unwrap()
    }

    pub fn bytes_mut(&self) -> &mut [u8] {
        self.raw_channel.page_bytes(self.raw_page).unwrap()
    }

    /// Transfer a page into a message. The peer must recover it exactly once
    /// with `get_remote_page`. For a single page, use `send_with_owned_page`
    /// to reclaim it if the message is never published.
    pub fn into_u16(mut val: Self) -> u16 {
        let res = val.raw_page.page_idx | val.raw_page.s_type.page_flag();
        val.raw_page.page_idx = u16::MAX;
        res
    }
}

pub struct ClientConnection {
    raw_channel: AtomicPtr<RawChannel>,
    server_handle: SysHandle,
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        self.clear();
    }
}

impl ClientConnection {
    pub fn connect(url: &str) -> Result<Self> {
        let addr = SysMem::map(
            SysHandle::SELF,
            SysMem::F_READABLE | SysMem::F_WRITABLE,
            u64::MAX,
            u64::MAX,
            4096,
            (core::mem::size_of::<RawChannel>() >> 12) as u64,
        )?;

        // Safety: safe because we just allocated the memory.
        let raw_channel: &'static mut RawChannel =
            unsafe { (addr as *mut RawChannel).as_mut().unwrap() };

        for idx in 0..(QUEUE_SIZE) {
            raw_channel.client_queue[idx as usize]
                .stamp
                .store(idx, Ordering::Relaxed);
            raw_channel.server_queue[idx as usize]
                .stamp
                .store(idx, Ordering::Relaxed);
        }

        let full_url = alloc::format!(
            "shared:url={};address={};page_type=small;page_num={}",
            moto_sys::url_encode(url),
            addr,
            64
        );

        let server_handle = SysObj::get(SysHandle::SELF, SysObj::F_WAKE_PEER, &full_url)
            .inspect_err(|_| SysMem::free(addr).unwrap())?;

        let self_ = Self {
            raw_channel: AtomicPtr::new(addr as usize as *mut RawChannel),
            server_handle,
        };

        Ok(self_)
    }

    pub fn server_handle(&self) -> SysHandle {
        self.server_handle
    }

    pub fn wake_server(&self) -> Result<()> {
        moto_sys::SysCpu::wake(self.server_handle).map_err(|err| err.into())
    }

    fn clear(&mut self) {
        let addr = self.raw_channel.load(Ordering::Acquire) as usize;
        SysMem::free(addr as u64).unwrap();
        self.raw_channel
            .store(core::ptr::null_mut(), Ordering::Release);
        SysObj::put(self.server_handle).unwrap();
        self.server_handle = SysHandle::NONE;
    }

    // See enqueue() in mpmc.cc.
    pub fn send(&self, msg: Msg) -> Result<()> {
        let raw_channel = self.raw_channel();
        raw_channel.clear_client_wait(WaitType::WaitingToSend);

        let mut slot: &MsgSlot;
        let mut pos = raw_channel.client_queue_head.load(Ordering::Relaxed);
        let mut first_attempt = true;

        let mut loop_count = 0_u32;
        loop {
            loop_count += 1;
            assert!(loop_count < 1_000_000_000, "busy looping");
            slot = &raw_channel.client_queue[(pos & QUEUE_MASK) as usize];
            let stamp = slot.stamp.load(Ordering::Acquire);

            match stamp.cmp(&pos) {
                core::cmp::Ordering::Equal => {
                    match raw_channel.client_queue_head.compare_exchange_weak(
                        pos,
                        pos + 1,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(head) => pos = head, // continue
                    }
                }
                // The queue is full.
                core::cmp::Ordering::Less => {
                    if first_attempt {
                        raw_channel.set_client_waiting(WaitType::WaitingToSend);
                        first_attempt = false;
                    } else {
                        return Err(moto_rt::Error::NotReady);
                    }
                }
                // We lost the race - continue.
                core::cmp::Ordering::Greater => {
                    pos = raw_channel.client_queue_head.load(Ordering::Relaxed)
                }
            }
        }

        if !first_attempt {
            raw_channel.clear_client_wait(WaitType::WaitingToSend);
        }
        // Safety: the loop above guarantees that this thread accesses
        // the slot exclusively.
        unsafe { *slot.msg.get() = msg };
        slot.stamp.store(pos + 1, Ordering::Release);
        if raw_channel.is_server_waiting(WaitType::WaitingToRecv) {
            let _ = moto_sys::SysCpu::wake(self.server_handle);
        }
        Ok(())
    }

    /// Send once with the live, unpublished client page encoded in `msg`.
    /// On failure (including `NotReady`) the page is released. Do not retry
    /// the message with that index.
    pub fn send_with_owned_page(&self, msg: Msg, page_idx: u16) -> Result<()> {
        let page = self.get_local_page(page_idx)?;
        self.send(msg)?;
        IoPage::into_u16(page);
        Ok(())
    }

    // See dequeue() in mpmc.cc.
    pub fn recv(&self) -> Result<Msg> {
        let raw_channel = self.raw_channel();
        raw_channel.clear_client_wait(WaitType::WaitingToRecv);

        let mut slot: &MsgSlot;
        let mut pos = raw_channel.server_queue_tail.load(Ordering::Relaxed);

        let mut first_attempt = true;
        loop {
            slot = &raw_channel.server_queue[(pos & QUEUE_MASK) as usize];
            let stamp = slot.stamp.load(Ordering::Acquire);

            match stamp.cmp(&(pos + 1)) {
                core::cmp::Ordering::Equal => {
                    match raw_channel.server_queue_tail.compare_exchange_weak(
                        pos,
                        pos + 1,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(tail) => pos = tail, // continue
                    }
                }
                core::cmp::Ordering::Less => {
                    if first_attempt {
                        raw_channel.set_client_waiting(WaitType::WaitingToRecv);
                        first_attempt = false;
                    } else {
                        return Err(moto_rt::Error::NotReady); // The queue is empty.
                    }
                }
                core::cmp::Ordering::Greater => {
                    // We lost the race - continue.
                    pos = raw_channel.server_queue_tail.load(Ordering::Relaxed)
                }
            }
        }

        if !first_attempt {
            raw_channel.clear_client_wait(WaitType::WaitingToRecv);
        }
        // Safety: the loop above ensures that only this thread access the slot.
        let msg = unsafe { *slot.msg.get() };
        slot.stamp.store(pos + QUEUE_SIZE, Ordering::Release);
        if raw_channel.is_server_waiting(WaitType::WaitingToSend) {
            let _ = moto_sys::SysCpu::wake(self.server_handle);
        }
        Ok(msg)
    }

    pub fn alloc_page(&self, subchannel_mask: u64) -> Result<IoPage> {
        let channel = self.raw_channel();
        let subchannel = SubChannel::Client(subchannel_mask);
        let page = channel.alloc_page(subchannel).or_else(|_| {
            // Recheck after registering so a concurrent free cannot be missed.
            channel.set_client_page_wait(subchannel_mask);
            channel.alloc_page(subchannel)
        })?;
        channel.clear_client_page_wait(subchannel_mask);
        Ok(IoPage::new(page, channel, PageWake::None))
    }

    pub fn may_alloc_page(&self, subchannel_mask: u64) -> bool {
        self.raw_channel()
            .may_alloc_page(SubChannel::Client(subchannel_mask))
    }

    /// Recover only a page supplied by the server, never one from the client pool.
    pub fn get_remote_page(&self, index: u16) -> Result<IoPage> {
        Ok(IoPage::new(
            EndpointType::Server.decode_page(index)?,
            self.raw_channel(),
            PageWake::Remote(self.server_handle()),
        ))
    }

    pub(crate) fn get_local_page(&self, index: u16) -> Result<IoPage> {
        Ok(IoPage::new(
            EndpointType::Client.decode_page(index)?,
            self.raw_channel(),
            PageWake::None,
        ))
    }

    fn raw_channel(&self) -> &'static RawChannel {
        #[cfg(debug_assertions)]
        unsafe {
            let ptr = self.raw_channel.load(Ordering::Relaxed);
            ptr.as_ref().unwrap()
        }

        #[cfg(not(debug_assertions))]
        unsafe {
            let ptr = self.raw_channel.load(Ordering::Relaxed);
            ptr.as_ref().unwrap_unchecked()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.raw_channel().is_empty()
    }

    /// True if a message from the server is waiting in the incoming ring.
    pub fn has_incoming(&self) -> bool {
        self.raw_channel().has_msg(EndpointType::Client)
    }

    pub fn assert_empty(&self) {
        self.raw_channel().assert_empty()
    }

    pub fn dump_state(&self) {
        self.raw_channel().dump_state()
    }

    pub fn client_queue_full(&self) -> bool {
        self.raw_channel().client_queue_full()
    }

    pub fn server_queue_full(&self) -> bool {
        self.raw_channel().server_queue_full()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ServerStatus {
    Created,
    Connected,
    Error(moto_rt::Error),
}

pub struct ServerConnection {
    raw_channel: *mut RawChannel,
    wait_handle: SysHandle,
    status: ServerStatus,
}

unsafe impl Send for ServerConnection {}

impl Drop for ServerConnection {
    fn drop(&mut self) {
        if !self.raw_channel.is_null() {
            self.clear();
        }
    }
}

impl ServerConnection {
    pub fn create(url: &str) -> Result<Self> {
        let addr = SysMem::map(
            SysHandle::SELF,
            0, // not mapped
            u64::MAX,
            u64::MAX,
            4096,
            (core::mem::size_of::<RawChannel>() >> 12) as u64,
        )?;
        let full_url = alloc::format!(
            "shared:url={};address={};page_type=small;page_num={}",
            moto_sys::url_encode(url),
            addr,
            64
        );

        let wait_handle = SysObj::create(SysHandle::SELF, 0, &full_url)
            .inspect_err(|_| SysMem::free(addr).unwrap())?;

        Ok(Self {
            raw_channel: addr as usize as *mut RawChannel,
            wait_handle,
            status: ServerStatus::Created,
        })
    }

    pub fn status(&self) -> ServerStatus {
        self.status
    }

    // See dequeue() in mpmc.cc.
    pub fn recv(&self) -> Result<Msg> {
        let raw_channel = self.raw_channel()?;

        let mut slot: &MsgSlot;
        let mut pos = raw_channel.client_queue_tail.load(Ordering::Relaxed);
        loop {
            slot = &raw_channel.client_queue[(pos & QUEUE_MASK) as usize];
            let stamp = slot.stamp.load(Ordering::Acquire);

            pos = match stamp.cmp(&(pos + 1)) {
                core::cmp::Ordering::Equal => {
                    match raw_channel.client_queue_tail.compare_exchange_weak(
                        pos,
                        pos + 1,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(tail) => tail, // continue
                    }
                }
                core::cmp::Ordering::Less => return Err(moto_rt::Error::NotReady), // The queue is empty.
                core::cmp::Ordering::Greater => {
                    // We lost the race - continue.
                    raw_channel.client_queue_tail.load(Ordering::Relaxed)
                }
            }
        }

        // Safety: the loop above ensures that only this thread access the slot.
        let msg = unsafe { *slot.msg.get() };
        slot.stamp.store(pos + QUEUE_SIZE, Ordering::Release);
        Ok(msg)
    }

    // See enqueue() in mpmc.cc.
    pub fn send(&self, msg: Msg) -> Result<()> {
        let raw_channel = self.raw_channel()?;

        let mut slot: &MsgSlot;
        let mut pos = raw_channel.server_queue_head.load(Ordering::Relaxed);

        loop {
            slot = &raw_channel.server_queue[(pos & QUEUE_MASK) as usize];
            let stamp = slot.stamp.load(Ordering::Acquire);

            pos = match stamp.cmp(&pos) {
                core::cmp::Ordering::Equal => {
                    match raw_channel.server_queue_head.compare_exchange_weak(
                        pos,
                        pos + 1,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(head) => head, // continue
                    }
                }
                core::cmp::Ordering::Less => return Err(moto_rt::Error::NotReady), // The queue is full.
                // We lost the race - continue.
                core::cmp::Ordering::Greater => {
                    raw_channel.server_queue_head.load(Ordering::Relaxed)
                }
            };
        }

        // Safety: the loop above guarantees that this thread accesses
        // the slot exclusively.
        unsafe { *slot.msg.get() = msg };
        slot.stamp.store(pos + 1, Ordering::Release);
        Ok(())
    }

    /// Send once with the live, unpublished server page encoded in `msg`.
    /// On failure (including `NotReady`) the page is released. Do not retry
    /// the message with that index.
    pub fn send_with_owned_page(&self, msg: Msg, page_idx: u16) -> Result<()> {
        let page = IoPage::new(
            EndpointType::Server.decode_page(page_idx)?,
            self.raw_channel()?,
            PageWake::None,
        );
        self.send(msg)?;
        IoPage::into_u16(page);
        Ok(())
    }

    pub fn wait_handle(&self) -> SysHandle {
        self.wait_handle
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn client_waiting_to_recv_for_test(&self) -> bool {
        self.raw_channel()
            .unwrap()
            .is_client_waiting(WaitType::WaitingToRecv)
    }

    pub fn wake_client(&self) -> Result<()> {
        moto_sys::SysCpu::wake(self.wait_handle).map_err(|err| err.into())
    }

    pub fn accept(&mut self) -> Result<()> {
        assert_eq!(self.status, ServerStatus::Created);

        if !moto_sys::SysObj::is_connected(self.wait_handle)? {
            return Err(moto_rt::Error::NotConnected);
        };

        compiler_fence(Ordering::Acquire);
        fence(Ordering::Acquire);

        // Safety: safe because we checked is_connected above.
        unsafe {
            if (*self.raw_channel)
                .server_queue_head
                .load(Ordering::Relaxed)
                != 0
                || (*self.raw_channel)
                    .server_queue_tail
                    .load(Ordering::Relaxed)
                    != 0
            {
                self.status = ServerStatus::Error(moto_rt::Error::BadHandle);
                self.clear();
                return Err(moto_rt::Error::BadHandle);
            }
        }

        self.status = ServerStatus::Connected;
        Ok(())
    }

    fn clear(&mut self) {
        assert!(!self.raw_channel.is_null());
        SysMem::free(self.raw_channel as usize as u64).unwrap();
        self.raw_channel = core::ptr::null_mut();
        SysObj::put(self.wait_handle).unwrap();
        self.wait_handle = SysHandle::NONE;
    }

    pub fn alloc_page(&self, subchannel_mask: u64) -> Result<IoPage> {
        let channel = self.raw_channel()?;
        let page = channel.alloc_page(SubChannel::Server(subchannel_mask))?;
        Ok(IoPage::new(page, channel, PageWake::None))
    }

    pub fn may_alloc_page(&self, subchannel_mask: u64) -> bool {
        self.raw_channel()
            .is_ok_and(|channel| channel.may_alloc_page(SubChannel::Server(subchannel_mask)))
    }

    /// Recover only a page supplied by the client, never one from the server pool.
    pub fn get_remote_page(&self, index: u16) -> Result<IoPage> {
        Ok(IoPage::new(
            EndpointType::Client.decode_page(index)?,
            self.raw_channel()?,
            PageWake::Remote(self.wait_handle()),
        ))
    }

    fn raw_channel(&self) -> Result<&'static RawChannel> {
        if self.status != ServerStatus::Connected {
            return Err(moto_rt::Error::InvalidArgument);
        }
        // Safety: accept verified the mapping. A failed accept can leave
        // the pointer null, and a new listener is still unmapped.
        Ok(unsafe { &*self.raw_channel })
    }

    pub fn dump_state(&self) {
        if let Ok(channel) = self.raw_channel() {
            channel.dump_state()
        }
    }

    pub fn client_queue_full(&self) -> bool {
        self.raw_channel().is_ok_and(RawChannel::client_queue_full)
    }

    pub fn server_queue_full(&self) -> bool {
        self.raw_channel().is_ok_and(RawChannel::server_queue_full)
    }
}

struct IoChannelImpl {
    raw_channel: AtomicPtr<RawChannel>,
    remote_handle: SysHandle,
    endpoint_type: EndpointType,
    page_waiters: Arc<PageWaiters>,
    remote_page_waiters: Mutex<[u32; CHANNEL_PAGE_COUNT]>,
    send_waiters: Mutex<u32>,
}

impl Drop for IoChannelImpl {
    fn drop(&mut self) {
        let addr = self.raw_channel.load(Ordering::Acquire) as usize;
        SysMem::free(addr as u64).unwrap();
        SysObj::put(self.remote_handle).unwrap();
    }
}

impl IoChannelImpl {
    fn get_remote_page(&self, index: u16) -> Result<IoPage> {
        let page = self.endpoint_type.peer().decode_page(index)?;
        Ok(self.remote_page(page))
    }

    fn local_page(&self, page: RawIoPage) -> IoPage {
        IoPage::new(
            page,
            self.raw_channel(),
            PageWake::Local(self.page_waiters.clone()),
        )
    }

    fn remote_page(&self, page: RawIoPage) -> IoPage {
        IoPage::new(
            page,
            self.raw_channel(),
            PageWake::Remote(self.remote_handle),
        )
    }

    #[inline]
    fn raw_channel(&self) -> &'static RawChannel {
        unsafe {
            let ptr = self.raw_channel.load(Ordering::Relaxed);
            ptr.as_ref().unwrap()
        }
    }
}

#[derive(Clone)]
pub struct Sender {
    inner: Arc<IoChannelImpl>,
}

struct PageWaitRegistration<'a> {
    sender: &'a Sender,
    subchannel_mask: u64,
}

impl<'a> PageWaitRegistration<'a> {
    fn new(sender: &'a Sender, subchannel_mask: u64) -> Self {
        sender.register_page_wait(subchannel_mask);
        Self {
            sender,
            subchannel_mask,
        }
    }
}

impl Drop for PageWaitRegistration<'_> {
    fn drop(&mut self) {
        self.sender.unregister_page_wait(self.subchannel_mask);
    }
}

struct SendWaitRegistration<'a> {
    sender: &'a Sender,
}

impl<'a> SendWaitRegistration<'a> {
    fn new(sender: &'a Sender) -> Self {
        sender.register_send_wait();
        Self { sender }
    }
}

impl Drop for SendWaitRegistration<'_> {
    fn drop(&mut self) {
        self.sender.unregister_send_wait();
    }
}

// Note: having multiple senders in different threads is fishy: not
// tested and maybe suboptimal (they will have to wait on the same remote handle).
impl !Sync for Sender {}

impl Sender {
    #[inline]
    fn raw_channel(&self) -> &'static RawChannel {
        self.inner.raw_channel()
    }

    fn set_page_wait(&self, subchannel_mask: u64) {
        match self.inner.endpoint_type {
            EndpointType::Client => self.raw_channel().set_client_page_wait(subchannel_mask),
            EndpointType::Server => self.raw_channel().set_server_page_wait(subchannel_mask),
        }
    }

    fn clear_page_wait(&self, subchannel_mask: u64) {
        match self.inner.endpoint_type {
            EndpointType::Client => self.raw_channel().clear_client_page_wait(subchannel_mask),
            EndpointType::Server => self.raw_channel().clear_server_page_wait(subchannel_mask),
        }
    }

    fn register_page_wait(&self, subchannel_mask: u64) {
        let mut counts = self.inner.remote_page_waiters.lock();
        let mut publish_mask = 0;
        for (page_idx, count) in counts.iter_mut().enumerate() {
            let page_mask = 1_u64 << page_idx;
            if subchannel_mask & page_mask == 0 {
                continue;
            }
            if *count == 0 {
                publish_mask |= page_mask;
            }
            *count = count.checked_add(1).expect("too many page waiters");
        }
        if publish_mask != 0 {
            self.set_page_wait(publish_mask);
        }
    }

    fn unregister_page_wait(&self, subchannel_mask: u64) {
        let mut counts = self.inner.remote_page_waiters.lock();
        let mut clear_mask = 0;
        for (page_idx, count) in counts.iter_mut().enumerate() {
            let page_mask = 1_u64 << page_idx;
            if subchannel_mask & page_mask == 0 {
                continue;
            }
            assert_ne!(*count, 0, "unregistered page waiter");
            *count -= 1;
            if *count == 0 {
                clear_mask |= page_mask;
            }
        }
        if clear_mask != 0 {
            self.clear_page_wait(clear_mask);
        }
    }

    fn set_send_wait(&self) {
        match self.inner.endpoint_type {
            EndpointType::Client => self
                .raw_channel()
                .set_client_waiting(WaitType::WaitingToSend),
            EndpointType::Server => self
                .raw_channel()
                .set_server_waiting(WaitType::WaitingToSend),
        }
    }

    fn clear_send_wait(&self) {
        match self.inner.endpoint_type {
            EndpointType::Client => self
                .raw_channel()
                .clear_client_wait(WaitType::WaitingToSend),
            EndpointType::Server => self
                .raw_channel()
                .clear_server_wait(WaitType::WaitingToSend),
        }
    }

    fn register_send_wait(&self) {
        let mut count = self.inner.send_waiters.lock();
        let was_zero = *count == 0;
        *count = count.checked_add(1).expect("too many send waiters");
        if was_zero {
            self.set_send_wait();
        } else {
            // Pair with the peer's SeqCst fence before retrying try_enqueue().
            fence(Ordering::SeqCst);
        }
    }

    fn unregister_send_wait(&self) {
        let mut count = self.inner.send_waiters.lock();
        assert_ne!(*count, 0, "unregistered send waiter");
        *count -= 1;
        if *count == 0 {
            self.clear_send_wait();
        }
    }

    pub fn remote_handle(&self) -> SysHandle {
        self.inner.remote_handle
    }

    /// Recover only a page supplied by the peer, never one from our own pool.
    pub fn get_remote_page(&self, index: u16) -> Result<IoPage> {
        self.inner.get_remote_page(index)
    }

    // The caller has bounded the list using the message layout. Even after
    // an error we own every distinct peer page in it, including the suffix.
    fn for_each_remote_page(&self, indices: &[u16], mut take: impl FnMut(IoPage)) -> Result<()> {
        let owner = self.inner.endpoint_type.peer();
        let mut seen = 0_u64;
        let mut result = Ok(());
        for &index in indices {
            match owner.decode_page(index) {
                Ok(page) if seen & (1 << page.page_idx) == 0 => {
                    seen |= 1 << page.page_idx;
                    take(self.inner.remote_page(page));
                }
                _ => result = Err(moto_rt::Error::InvalidArgument),
            }
        }
        result
    }

    pub(crate) fn get_remote_pages(&self, indices: &[u16]) -> Result<Vec<IoPage>> {
        let mut pages = Vec::with_capacity(indices.len());
        self.for_each_remote_page(indices, |page| pages.push(page))?;
        Ok(pages)
    }

    pub(crate) fn release_remote_pages(&self, indices: &[u16]) {
        let _ = self.for_each_remote_page(indices, drop);
    }

    // See enqueue() in mpmc.cc.
    fn try_enqueue(&self, msg: Msg) -> Result<()> {
        let raw_channel = self.raw_channel();

        let (queue_head, queue) = match self.inner.endpoint_type {
            EndpointType::Client => (&raw_channel.client_queue_head, &raw_channel.client_queue),
            EndpointType::Server => (&raw_channel.server_queue_head, &raw_channel.server_queue),
        };

        let mut slot: &MsgSlot;
        let mut pos = queue_head.load(Ordering::Relaxed);
        let mut loop_count = 0_u32;
        loop {
            loop_count += 1;
            assert!(loop_count < 1_000_000_000, "busy looping");
            slot = &queue[(pos & QUEUE_MASK) as usize];
            let stamp = slot.stamp.load(Ordering::Acquire);

            match stamp.cmp(&pos) {
                core::cmp::Ordering::Equal => {
                    match queue_head.compare_exchange_weak(
                        pos,
                        pos + 1,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(head) => pos = head, // continue
                    }
                }
                // The queue is full.
                core::cmp::Ordering::Less => return Err(moto_rt::Error::NotReady),
                // We lost the race - continue.
                core::cmp::Ordering::Greater => pos = queue_head.load(Ordering::Relaxed),
            }
        }

        // Safety: the loop above ensures that this thread has exclusive access to the slot.
        unsafe { *slot.msg.get() = msg };
        slot.stamp.store(pos + 1, Ordering::Release);
        Ok(())
    }

    /// Send a message with the live, unpublished local page encoded in `msg`.
    /// Failure or cancellation before publication releases the page, even
    /// before the first poll. A later wake error leaves the page in the queue.
    pub fn send_with_owned_page(
        &self,
        msg: Msg,
        page_idx: u16,
    ) -> impl core::future::Future<Output = Result<()>> + '_ {
        // Create the guard before returning the future so even an unpolled
        // cancellation wakes local allocators.
        let page = self
            .inner
            .endpoint_type
            .decode_page(page_idx)
            .map(|page| self.inner.local_page(page));
        async move {
            let page = page?;
            self.enqueue(msg).await?;
            // The peer can already consume the page, even if waking it fails.
            IoPage::into_u16(page);
            self.wake_receiver()
        }
    }

    /// Send without waiting for ring space.
    ///
    /// Only `Err(Error::NotReady)` leaves `msg` unpublished; any peer-wake
    /// error occurs after publication. Do not pass an unpublished local page
    /// index converted with [`IoPage::into_u16`] (which would leak on
    /// `NotReady`); use [`Self::send_with_owned_page`] for page-bearing sends.
    pub fn try_send(&self, msg: Msg) -> Result<()> {
        self.try_enqueue(msg)?;
        self.wake_receiver()
    }

    pub async fn send(&self, msg: Msg) -> Result<()> {
        self.enqueue(msg).await?;
        self.wake_receiver()
    }

    fn wake_receiver(&self) -> Result<()> {
        if self
            .raw_channel()
            .should_wake_receiver(self.inner.endpoint_type)
        {
            moto_sys::SysCpu::wake(self.inner.remote_handle)?;
        }
        Ok(())
    }

    async fn enqueue(&self, msg: Msg) -> Result<()> {
        match self.try_enqueue(msg) {
            Err(moto_rt::Error::NotReady) => {}
            result => return result,
        }

        let _registration = SendWaitRegistration::new(self);
        let mut wait = None;
        loop {
            match self.try_enqueue(msg) {
                Err(moto_rt::Error::NotReady) => {
                    SysHandleFuture::for_wait(&mut wait, self.inner.remote_handle).await?;
                }
                result => return result,
            }
        }
    }

    /// True if [`Self::alloc_page`] would succeed without waiting. Racy by
    /// nature (the peer frees pages concurrently); use for stats/heuristics.
    pub fn may_alloc_page(&self, subchannel_mask: u64) -> bool {
        self.raw_channel()
            .may_alloc_page(self.inner.endpoint_type.subchannel(subchannel_mask))
    }

    fn try_alloc_page(&self, subchannel_mask: u64) -> Result<IoPage> {
        let subchannel = self.inner.endpoint_type.subchannel(subchannel_mask);
        Ok(self
            .inner
            .local_page(self.raw_channel().alloc_page(subchannel)?))
    }

    pub async fn alloc_page(&self, subchannel_mask: u64) -> Result<IoPage> {
        match self.try_alloc_page(subchannel_mask) {
            Err(moto_rt::Error::NotReady) => {}
            result => return result,
        }

        let _registration = PageWaitRegistration::new(self, subchannel_mask);
        loop {
            let generation = self.inner.page_waiters.generation();
            match self.try_alloc_page(subchannel_mask) {
                Err(moto_rt::Error::NotReady) => {
                    self.inner
                        .page_waiters
                        .wait(generation, self.inner.remote_handle)
                        .await?
                }
                Err(err) => return Err(err),
                Ok(page) => return Ok(page),
            }
        }
    }

    /// Atomically reserves `count` pages, waiting until all are available.
    pub async fn alloc_pages(&self, count: usize, subchannel_mask: u64) -> Result<Vec<IoPage>> {
        let subchannel = self.inner.endpoint_type.subchannel(subchannel_mask);
        match self.raw_channel().alloc_pages(subchannel, count) {
            Err(moto_rt::Error::NotReady) => {}
            Err(err) => return Err(err),
            Ok(raw_pages) => return Ok(self.wrap_pages(raw_pages)),
        }

        let _registration = PageWaitRegistration::new(self, subchannel_mask);
        loop {
            let generation = self.inner.page_waiters.generation();
            match self.raw_channel().alloc_pages(subchannel, count) {
                Err(moto_rt::Error::NotReady) => {
                    self.inner
                        .page_waiters
                        .wait(generation, self.inner.remote_handle)
                        .await?
                }
                Err(err) => return Err(err),
                Ok(raw_pages) => return Ok(self.wrap_pages(raw_pages)),
            }
        }
    }

    fn wrap_pages(&self, raw_pages: Vec<RawIoPage>) -> Vec<IoPage> {
        raw_pages
            .into_iter()
            .map(|page| self.inner.local_page(page))
            .collect()
    }
}

pub struct Receiver {
    inner: Arc<IoChannelImpl>,
    recv_future: Option<SysHandleFuture>,
    // TSC of the last received message: a recently active channel is
    // registered as a spin source (crate::async_runtime::SpinSource) when the
    // receiver goes Pending.
    last_recv_tsc: u64,
}

/// A channel that received a message this recently is polled by the
/// executor instead of waking it.
const ACTIVE_WINDOW_NS: u64 = 200_000;

fn tsc_now() -> u64 {
    moto_rt::time::Instant::now().as_u64()
}

fn ns_to_tsc(ns: u64) -> u64 {
    moto_sys::KernelStaticPage::get().tsc_in_sec * ns / 1_000_000_000
}

struct RecvSpin {
    inner: Arc<IoChannelImpl>,
}

impl crate::async_runtime::SpinSource for RecvSpin {
    fn ready(&self) -> bool {
        self.inner.raw_channel().has_msg(self.inner.endpoint_type)
    }

    // While the executor polls the queue the peer need not wake us.
    fn begin(&self) {
        match self.inner.endpoint_type {
            EndpointType::Client => self
                .inner
                .raw_channel()
                .clear_client_wait(WaitType::WaitingToRecv),
            EndpointType::Server => self
                .inner
                .raw_channel()
                .clear_server_wait(WaitType::WaitingToRecv),
        }
    }

    // Set the waiting flag again, then recheck (the poll_recv order).
    fn end(&self) -> bool {
        match self.inner.endpoint_type {
            EndpointType::Client => self
                .inner
                .raw_channel()
                .set_client_waiting(WaitType::WaitingToRecv),
            EndpointType::Server => self
                .inner
                .raw_channel()
                .set_server_waiting(WaitType::WaitingToRecv),
        }
        self.ready()
    }
}

impl !Sync for Receiver {}

impl Receiver {
    /// Recover only a page supplied by the peer, never one from our own pool.
    pub fn get_remote_page(&self, index: u16) -> Result<IoPage> {
        self.inner.get_remote_page(index)
    }

    #[inline]
    fn raw_channel(&self) -> &'static RawChannel {
        self.inner.raw_channel()
    }

    // See dequeue() in mpmc.cc.
    fn try_recv(&self) -> Result<Msg> {
        let raw_channel = self.raw_channel();

        let mut slot: &MsgSlot;
        let (queue_tail, queue) = match self.inner.endpoint_type {
            EndpointType::Client => (&raw_channel.server_queue_tail, &raw_channel.server_queue),
            EndpointType::Server => (&raw_channel.client_queue_tail, &raw_channel.client_queue),
        };

        let mut pos = queue_tail.load(Ordering::Relaxed);

        let mut loop_count = 0_u32;
        loop {
            loop_count += 1;
            assert!(loop_count < 1_000_000_000, "busy looping");
            slot = &queue[(pos & QUEUE_MASK) as usize];
            let stamp = slot.stamp.load(Ordering::Acquire);

            match stamp.cmp(&(pos + 1)) {
                core::cmp::Ordering::Equal => {
                    match queue_tail.compare_exchange_weak(
                        pos,
                        pos + 1,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(tail) => pos = tail, // continue
                    }
                }
                core::cmp::Ordering::Less => return Err(moto_rt::Error::NotReady), // The queue is empty.
                core::cmp::Ordering::Greater => {
                    // We lost the race - continue.
                    pos = queue_tail.load(Ordering::Relaxed)
                }
            }
        }

        // Safety: the loop above ensures that only this thread access the slot.
        let msg = unsafe { *slot.msg.get() };
        slot.stamp.store(pos + QUEUE_SIZE, Ordering::Release);
        Ok(msg)
    }

    pub fn poll_recv(&mut self, cx: &mut core::task::Context<'_>) -> core::task::Poll<Result<Msg>> {
        match self.inner.endpoint_type {
            EndpointType::Client => self
                .raw_channel()
                .clear_client_wait(WaitType::WaitingToRecv),
            EndpointType::Server => self
                .raw_channel()
                .clear_server_wait(WaitType::WaitingToRecv),
        }

        let mut wait_flag_set = false;
        let mut wait_error = moto_rt::Error::Ok;
        loop {
            match self.try_recv() {
                Err(moto_rt::Error::NotReady) => {
                    if wait_error != moto_rt::Error::Ok {
                        return core::task::Poll::Ready(Err(wait_error));
                    }
                    if !wait_flag_set {
                        match self.inner.endpoint_type {
                            EndpointType::Client => self
                                .raw_channel()
                                .set_client_waiting(WaitType::WaitingToRecv),
                            EndpointType::Server => self
                                .raw_channel()
                                .set_server_waiting(WaitType::WaitingToRecv),
                        }
                        wait_flag_set = true;
                        continue; // Do one more recv() before waiting.
                    } else {
                        let wait = SysHandleFuture::for_wait(
                            &mut self.recv_future,
                            self.inner.remote_handle,
                        );
                        match wait.do_poll(cx) {
                            core::task::Poll::Ready(Err(err)) => {
                                wait_error = err;
                                continue; // Do one more recv() before returning.
                            }
                            core::task::Poll::Ready(Ok(())) => {}
                            core::task::Poll::Pending => {
                                // Poll a recently active queue when its peer can
                                // run concurrently. On one CPU, park so it can run.
                                if moto_sys::num_cpus() > 1
                                    && tsc_now().wrapping_sub(self.last_recv_tsc)
                                        < ns_to_tsc(ACTIVE_WINDOW_NS)
                                {
                                    crate::async_runtime::register_spin_source(
                                        alloc::boxed::Box::new(RecvSpin {
                                            inner: self.inner.clone(),
                                        }),
                                        cx,
                                        ACTIVE_WINDOW_NS,
                                    );
                                }
                                return core::task::Poll::Pending;
                            }
                        }

                        match self.inner.endpoint_type {
                            EndpointType::Client => self
                                .raw_channel()
                                .clear_client_wait(WaitType::WaitingToRecv),
                            EndpointType::Server => self
                                .raw_channel()
                                .clear_server_wait(WaitType::WaitingToRecv),
                        }
                        wait_flag_set = false;
                    }
                }
                Err(err) => return core::task::Poll::Ready(Err(err)),
                Ok(msg) => {
                    self.last_recv_tsc = tsc_now();
                    if match self.inner.endpoint_type {
                        EndpointType::Client => self
                            .raw_channel()
                            .is_server_waiting(WaitType::WaitingToSend),

                        EndpointType::Server => self
                            .raw_channel()
                            .is_client_waiting(WaitType::WaitingToSend),
                    } {
                        // Ignore errors on recv.
                        let _ = moto_sys::SysCpu::wake(self.inner.remote_handle);
                    }
                    return core::task::Poll::Ready(Ok(msg));
                }
            }
        }
    }

    pub async fn recv(&mut self) -> Result<Msg> {
        core::future::poll_fn(|cx| self.poll_recv(cx)).await
    }
}

pub fn connect(url: &str) -> Result<(Sender, Receiver)> {
    let addr = SysMem::map(
        SysHandle::SELF,
        SysMem::F_READABLE | SysMem::F_WRITABLE,
        u64::MAX,
        u64::MAX,
        4096,
        (core::mem::size_of::<RawChannel>() >> 12) as u64,
    )?;

    // Safety: safe because we just allocated the memory.
    let raw_channel: &'static mut RawChannel =
        unsafe { (addr as *mut RawChannel).as_mut().unwrap() };

    for idx in 0..(QUEUE_SIZE) {
        raw_channel.client_queue[idx as usize]
            .stamp
            .store(idx, Ordering::Relaxed);
        raw_channel.server_queue[idx as usize]
            .stamp
            .store(idx, Ordering::Relaxed);
    }

    let full_url = alloc::format!(
        "shared:url={};address={};page_type=small;page_num={}",
        moto_sys::url_encode(url),
        addr,
        64
    );

    let remote_handle = SysObj::get(SysHandle::SELF, SysObj::F_WAKE_PEER, &full_url)
        .inspect_err(|_| SysMem::free(addr).unwrap())?;

    let raw_channel = AtomicPtr::new(addr as usize as *mut RawChannel);
    let sender = Sender {
        inner: Arc::new(IoChannelImpl {
            raw_channel,
            remote_handle,
            endpoint_type: EndpointType::Client,
            page_waiters: Arc::new(PageWaiters::new()),
            remote_page_waiters: Mutex::new([0; CHANNEL_PAGE_COUNT]),
            send_waiters: Mutex::new(0),
        }),
    };
    let receiver = Receiver {
        inner: sender.inner.clone(),
        recv_future: None,
        last_recv_tsc: 0,
    };

    Ok((sender, receiver))
}

/// Register the URL synchronously. The future reports any registration
/// error or waits for a client. Use [`listen_with_ready`] for startup signaling.
pub fn listen(url: &str) -> impl Future<Output = Result<(Sender, Receiver)>> {
    listen_with_ready(url, || {})
}

/// Like [`listen`], calling `ready` synchronously only if registration succeeds.
/// A client can then connect before the future is first polled.
pub fn listen_with_ready(
    url: &str,
    ready: impl FnOnce(),
) -> impl Future<Output = Result<(Sender, Receiver)>> + 'static {
    let registered = ServerConnection::create(url).inspect(|_| ready());
    async move {
        let mut connection = registered?;
        connection.wait_handle().as_future().await?;
        connection.accept()?;

        let sender = Sender {
            inner: Arc::new(IoChannelImpl {
                raw_channel: AtomicPtr::new(connection.raw_channel),
                remote_handle: connection.wait_handle(),
                endpoint_type: EndpointType::Server,
                page_waiters: Arc::new(PageWaiters::new()),
                remote_page_waiters: Mutex::new([0; CHANNEL_PAGE_COUNT]),
                send_waiters: Mutex::new(0),
            }),
        };
        // Keep the connection's cleanup armed until the channel owns both resources.
        connection.raw_channel = core::ptr::null_mut();
        connection.wait_handle = SysHandle::NONE;

        let receiver = Receiver {
            inner: sender.inner.clone(),
            recv_future: None,
            last_recv_tsc: 0,
        };

        Ok((sender, receiver))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_send_distinguishes_full_ring_from_failed_wake() {
        crate::async_runtime::LocalRuntime::new().block_on(async {
            let listener = listen("sdk_try_send");
            let (client, _rx) = connect("sdk_try_send").unwrap();
            let (server, mut requests) = listener.await.unwrap();
            for _ in 0..QUEUE_SIZE {
                client.try_send(Msg::new()).unwrap();
            }
            assert_eq!(client.try_send(Msg::new()), Err(moto_rt::Error::NotReady));
            assert!(
                !client
                    .raw_channel()
                    .is_client_waiting(WaitType::WaitingToSend)
            );
            for _ in 0..QUEUE_SIZE {
                requests.recv().await.unwrap();
            }
            assert!(!client.raw_channel().has_msg(EndpointType::Server));

            server
                .raw_channel()
                .set_server_waiting(WaitType::WaitingToRecv);
            drop((server, requests));
            assert_eq!(client.try_send(Msg::new()), Err(moto_rt::Error::BadHandle));
            assert!(client.raw_channel().has_msg(EndpointType::Server));
        });
    }

    #[test]
    fn concurrent_and_cancelled_sends_preserve_waiting_to_send() {
        use core::pin::pin;
        use core::task::Poll;

        crate::async_runtime::LocalRuntime::new().block_on(async {
            let listener = listen("sdk_send_wait_refcount");
            let (client, _rx) = connect("sdk_send_wait_refcount").unwrap();
            let (_server, mut requests) = listener.await.unwrap();
            for _ in 0..QUEUE_SIZE {
                client.try_send(Msg::new()).unwrap();
            }

            let client_a = client.clone();
            let client_b = client.clone();
            let mut send_a = Some(alloc::boxed::Box::pin(client_a.send(Msg::new())));
            let mut send_b = Some(alloc::boxed::Box::pin(client_b.send(Msg::new())));
            core::future::poll_fn(|cx| {
                assert!(send_a.as_mut().unwrap().as_mut().poll(cx).is_pending());
                assert!(send_b.as_mut().unwrap().as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert!(
                client
                    .raw_channel()
                    .is_client_waiting(WaitType::WaitingToSend)
            );

            // A fast-path send claiming a newly freed slot must not clear the
            // wait bit owed to tasks still parked on the ring.
            requests.recv().await.unwrap();
            core::future::poll_fn(|cx| {
                assert_eq!(pin!(client.send(Msg::new())).poll(cx), Poll::Ready(Ok(())));
                Poll::Ready(())
            })
            .await;
            assert!(
                client
                    .raw_channel()
                    .is_client_waiting(WaitType::WaitingToSend)
            );

            // Completing one parked waiter keeps the bit set for the second.
            requests.recv().await.unwrap();
            crate::async_runtime::yield_to_io().await;
            core::future::poll_fn(|cx| {
                assert_eq!(
                    send_a.as_mut().unwrap().as_mut().poll(cx),
                    Poll::Ready(Ok(()))
                );
                Poll::Ready(())
            })
            .await;
            drop(send_a.take());
            assert!(
                client
                    .raw_channel()
                    .is_client_waiting(WaitType::WaitingToSend)
            );

            // Cancelling the remaining parked waiter clears the wait bit.
            drop(send_b.take());
            assert!(
                !client
                    .raw_channel()
                    .is_client_waiting(WaitType::WaitingToSend)
            );
        });
    }

    #[test]
    fn cached_receive_wait_follows_the_polling_runtime() {
        use crate::async_runtime::{LocalRuntime, yield_to_io};

        let mut first = LocalRuntime::new();
        let (client, _server, mut requests) = first.block_on(async {
            let listener = listen("sdk_move_receiver");
            let (client, _rx) = connect("sdk_move_receiver").unwrap();
            let (server, mut requests) = listener.await.unwrap();
            core::future::poll_fn(|cx| {
                assert!(requests.poll_recv(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (1, 1));
            (client, server, requests)
        });

        LocalRuntime::new().block_on(async {
            core::future::poll_fn(|cx| {
                assert!(requests.poll_recv(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (1, 1));
            client.send(Msg::new()).await.unwrap();
            yield_to_io().await;
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (0, 1));
            requests.recv().await.unwrap();
        });
        first.block_on(async {
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (0, 0));
        });
    }

    #[test]
    fn cancelled_sends_and_page_waits_reclaim_runtime_waits() {
        use core::pin::pin;
        use core::task::Poll;

        crate::async_runtime::LocalRuntime::new().block_on(async {
            let listener = listen("sdk_cancelled_send_waits");
            let (client, _rx) = connect("sdk_cancelled_send_waits").unwrap();
            let (_server, mut requests) = listener.await.unwrap();
            for _ in 0..QUEUE_SIZE {
                client.try_send(Msg::new()).unwrap();
            }

            // Cancelling the sole blocked send clears WaitingToSend, so freeing
            // a slot sends no peer wake. Neither armed nor disarmed runtime
            // registrations may accumulate across repeated cycles.
            for _ in 0..256 {
                {
                    let mut send = pin!(client.send(Msg::new()));
                    core::future::poll_fn(|cx| {
                        assert!(send.as_mut().poll(cx).is_pending());
                        assert_eq!(
                            crate::async_runtime::LocalRuntime::sys_handle_wait_counts(),
                            (1, 1),
                        );
                        Poll::Ready(())
                    })
                    .await;
                }
                assert!(
                    !client
                        .raw_channel()
                        .is_client_waiting(WaitType::WaitingToSend)
                );
                assert_eq!(
                    crate::async_runtime::LocalRuntime::sys_handle_wait_counts(),
                    (0, 0),
                );
                requests.recv().await.unwrap();
                client.try_send(Msg::new()).unwrap();
            }
            crate::async_runtime::yield_to_io().await;
            assert_eq!(
                crate::async_runtime::LocalRuntime::sys_handle_wait_counts(),
                (0, 0),
            );

            // Exhaust the subchannel's pages so alloc_page arms PageWaitFuture,
            // then verify both cancellation and local page release disarm it.
            let mut pages = Vec::new();
            while client.may_alloc_page(1) {
                pages.push(client.alloc_page(1).await.unwrap());
            }
            {
                let mut alloc = pin!(client.alloc_page(1));
                core::future::poll_fn(|cx| {
                    assert!(alloc.as_mut().poll(cx).is_pending());
                    assert_eq!(
                        crate::async_runtime::LocalRuntime::sys_handle_wait_counts(),
                        (1, 1),
                    );
                    Poll::Ready(())
                })
                .await;
            }
            assert_eq!(
                crate::async_runtime::LocalRuntime::sys_handle_wait_counts(),
                (0, 0),
            );

            let waiter = crate::async_runtime::LocalRuntime::spawn({
                let client = client.clone();
                async move { client.alloc_page(1).await.unwrap() }
            });
            crate::async_runtime::yield_now().await;
            assert_eq!(
                crate::async_runtime::LocalRuntime::sys_handle_wait_counts(),
                (1, 1),
            );
            drop(pages.pop().unwrap());
            let page = waiter.await;
            drop(page);
            assert_eq!(
                crate::async_runtime::LocalRuntime::sys_handle_wait_counts(),
                (0, 0),
            );
        });
    }

    #[test]
    fn wake_error_does_not_reclaim_a_published_page() {
        crate::async_runtime::LocalRuntime::new().block_on(async {
            let listener = listen("sdk_page_wake_error");
            let (client, _rx) = connect("sdk_page_wake_error").unwrap();
            let (server, requests) = listener.await.unwrap();
            server
                .raw_channel()
                .set_server_waiting(WaitType::WaitingToRecv);
            drop((server, requests));

            let index = IoPage::into_u16(client.alloc_page(1).await.unwrap());
            let mut msg = Msg::new();
            msg.payload.shared_pages_mut()[0] = index;
            assert_eq!(
                client.send_with_owned_page(msg, index).await,
                Err(moto_rt::Error::BadHandle)
            );
            assert!(client.raw_channel().has_msg(EndpointType::Server));
            assert!(!client.may_alloc_page(1));
        });
    }

    #[test]
    fn server_requires_accept() {
        fn check_disconnected(server: &ServerConnection) {
            let invalid = moto_rt::Error::InvalidArgument;
            assert_eq!(server.get_remote_page(0).err(), Some(invalid));
            assert_eq!(server.alloc_page(1).err(), Some(invalid));
            assert_eq!(
                server.send_with_owned_page(Msg::new(), 1 << 15),
                Err(invalid)
            );
            assert_eq!(server.send(Msg::new()), Err(invalid));
            assert_eq!(server.recv().err(), Some(invalid));
            assert!(!server.may_alloc_page(1));
            assert!(!server.client_queue_full());
            assert!(!server.server_queue_full());
        }

        let mut server = ServerConnection::create("sdk_server_requires_accept").unwrap();
        check_disconnected(&server);
        let client = ClientConnection::connect("sdk_server_requires_accept").unwrap();
        // Simulate a stale queue so accept discards the mapping.
        client
            .raw_channel()
            .server_queue_head
            .store(1, Ordering::Relaxed);
        assert_eq!(server.accept(), Err(moto_rt::Error::BadHandle));
        check_disconnected(&server);
    }
}
