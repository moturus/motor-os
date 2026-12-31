use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::any::Any;
use core::slice;
use core::sync::atomic::*;

use moto_sys::ErrorCode;
use moto_sys::*;

// ChannelSize: Small: 4K; Mid: 2M.
#[derive(Clone, Copy)]
pub enum ChannelSize {
    Small,
    Mid,
}

impl ChannelSize {
    pub fn size(&self) -> usize {
        match self {
            ChannelSize::Small => sys_mem::PAGE_SIZE_SMALL as usize,
            ChannelSize::Mid => sys_mem::PAGE_SIZE_MID as usize,
        }
    }
}

// Every request must have this at the beginning.
#[repr(C, align(8))]
pub struct RequestHeader {
    seq: AtomicU64, // For internal use by channel. Odd => request; Even => response.
    pub cmd: u16,
    pub ver: u16,
    pub flags: u32,
}

// Every response must have this at the beginning.
#[repr(C, align(8))]
pub struct ResponseHeader {
    seq: AtomicU64,  // For internal use by channel. Odd => request; Even => response.
    pub result: u16, // ErrorCode.
    pub ver: u16,
    _reserved: u32,
}

// Rust's borrow checker inferferes with direct memory access to the shared mem
// while holding references to connections; exposing RawChannel goes around
// this problem.
pub struct RawChannel {
    addr: usize,
    size: usize,
}

impl RawChannel {
    pub fn size(&self) -> usize {
        self.size
    }

    // Validates that this channel does not wrap the address space and that
    // [buf, buf + len * size_of::<T>()) lies within it without overflow, null,
    // or misalignment, satisfying Rust's slice length/size bounds.
    fn validate_range<T: Sized>(&self, buf: *const T, len: usize) -> Result<(), ErrorCode> {
        if self.addr == 0
            || self.size > isize::MAX as usize
            || buf.is_null()
            || !buf.is_aligned()
            || len > isize::MAX as usize
        {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }

        let channel_end = self
            .addr
            .checked_add(self.size)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        let byte_len = core::mem::size_of::<T>()
            .checked_mul(len)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        let start_addr = buf.addr();
        let end_addr = start_addr
            .checked_add(byte_len)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        if start_addr < self.addr || end_addr > channel_end {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }

        Ok(())
    }

    /// # Safety
    ///
    /// Assumes RawChannel is properly initialized and contains T.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn get_mut<T: Sized>(&self) -> &mut T {
        let ptr = self.addr as *mut T;
        assert!(self.validate_range(ptr.cast_const(), 1).is_ok());
        unsafe { &mut *ptr }
    }

    /// # Safety
    ///
    /// Assumes RawChannel is properly initialized and contains T.
    pub unsafe fn get<T: Sized>(&self) -> &T {
        let ptr = self.addr as *const T;
        assert!(self.validate_range(ptr, 1).is_ok());
        unsafe { &*ptr }
    }

    /// # Safety
    ///
    /// Assumes RawChannel is properly initialized and contains T.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn get_at_mut<T: Sized>(
        &self,
        buf: *mut T,
        size: usize,
    ) -> Result<&mut [T], ErrorCode> {
        self.validate_range(buf.cast_const(), size)?;
        Ok(unsafe { core::slice::from_raw_parts_mut(buf, size) })
    }

    /// # Safety
    ///
    /// Assumes RawChannel is properly initialized and contains T.
    pub unsafe fn get_at<T: Sized>(&self, buf: *const T, size: usize) -> Result<&[T], ErrorCode> {
        self.validate_range(buf, size)?;
        Ok(unsafe { core::slice::from_raw_parts(buf, size) })
    }

    /// # Safety
    ///
    /// Assumes RawChannel is properly initialized.
    pub unsafe fn get_bytes(&self, buf: *const u8, size: usize) -> Result<&[u8], ErrorCode> {
        unsafe { self.get_at(buf, size) }
    }

    /// # Safety
    ///
    /// Assumes RawChannel is properly initialized.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn get_bytes_mut(&self, buf: *mut u8, size: usize) -> Result<&mut [u8], ErrorCode> {
        unsafe { self.get_at_mut(buf, size) }
    }

    /// # Safety
    ///
    /// Assumes RawChannel is properly initialized.
    pub unsafe fn put_bytes(&self, src: &[u8], dst: *mut u8) -> Result<(), ErrorCode> {
        let len = src.len();
        self.validate_range(dst.cast_const(), len)?;
        let src_start = src.as_ptr().addr();
        let dst_start = dst.addr();
        let src_end = src_start
            .checked_add(len)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        let dst_end = dst_start
            .checked_add(len)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        if src_start < dst_end && dst_start < src_end {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }

        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, len) };
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ClientConnectionStatus {
    Connected,
    None,
}

pub struct ClientConnection {
    status: ClientConnectionStatus,
    handle: SysHandle,
    smem_addr: u64,
    channel_size: ChannelSize,
    seq: u64,
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        if self.handle != SysHandle::NONE {
            SysObj::put(self.handle).unwrap();
        }

        if self.smem_addr == 0 {
            return;
        }
        match self.channel_size {
            ChannelSize::Small => {
                SysMem::unmap(SysHandle::SELF, 0, u64::MAX, self.smem_addr).unwrap();
            }
            ChannelSize::Mid => {
                SysMem::unmap(SysHandle::SELF, 0, u64::MAX, self.smem_addr).unwrap();
            }
        }
    }
}

impl ClientConnection {
    pub fn new(channel_size: ChannelSize) -> Result<Self, ErrorCode> {
        let addr = match channel_size {
            ChannelSize::Small => SysMem::map(
                SysHandle::SELF,
                SysMem::F_READABLE | SysMem::F_WRITABLE,
                u64::MAX,
                u64::MAX,
                sys_mem::PAGE_SIZE_SMALL,
                1,
            )?,
            ChannelSize::Mid => SysMem::map(
                SysHandle::SELF,
                SysMem::F_READABLE | SysMem::F_WRITABLE,
                u64::MAX,
                u64::MAX,
                sys_mem::PAGE_SIZE_MID,
                1,
            )?,
        };

        let self_ = Self {
            status: ClientConnectionStatus::None,
            handle: SysHandle::NONE,
            smem_addr: addr,
            channel_size,
            seq: 0,
        };

        assert_eq!(
            0,
            self_.resp::<ResponseHeader>().seq.load(Ordering::Acquire)
        );

        Ok(self_)
    }

    pub fn connect(&mut self, url: &str) -> Result<(), ErrorCode> {
        assert_eq!(self.status, ClientConnectionStatus::None);
        assert_eq!(self.handle, SysHandle::NONE);

        self.req::<RequestHeader>().seq.store(0, Ordering::Release);
        assert_eq!(0, self.seq);

        let full_url = alloc::format!(
            "shared:url={};address={};page_type={};page_num=1",
            url_encode(url),
            self.smem_addr,
            match self.channel_size {
                ChannelSize::Small => "small",
                ChannelSize::Mid => "mid",
            }
        );
        self.handle = SysObj::get(SysHandle::SELF, 0, &full_url)?;
        self.status = ClientConnectionStatus::Connected;
        Ok(())
    }

    pub fn disconnect(&mut self) {
        if self.handle != SysHandle::NONE {
            SysObj::put(self.handle).unwrap();
            self.handle = SysHandle::NONE;
            self.status = ClientConnectionStatus::None;

            self.req::<RequestHeader>().seq.store(0, Ordering::Relaxed);
            self.seq = 0;
        }
    }

    pub fn connected(&self) -> bool {
        self.status == ClientConnectionStatus::Connected
    }

    /// Whether an RPC still lacks an observed reply. This remains true after
    /// a timeout, even if the peer later completes the response. Do not modify
    /// request buffers while pending; disconnect before reusing the connection.
    pub fn rpc_pending(&self) -> bool {
        self.seq & 1 != 0
    }

    /// Borrow the connection handle for kernel-authenticated peer queries.
    pub fn handle(&self) -> SysHandle {
        self.handle
    }

    pub fn data(&self) -> &[u8] {
        unsafe {
            slice::from_raw_parts(
                self.smem_addr as usize as *const u8,
                self.channel_size.size(),
            )
        }
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        unsafe {
            slice::from_raw_parts_mut(self.smem_addr as usize as *mut u8, self.channel_size.size())
        }
    }

    pub fn do_rpc(&mut self, timeout: Option<moto_rt::time::Instant>) -> Result<(), ErrorCode> {
        if self.connected() && !self.rpc_pending() {
            fence(core::sync::atomic::Ordering::SeqCst);
            let seq = self
                .req::<RequestHeader>()
                .seq
                .fetch_add(1, Ordering::SeqCst);
            assert_eq!(seq, self.seq);
            assert_eq!(seq & 1, 0);
            self.seq += 1;

            // moto_rt::moto_log!("do_rpc 200 {:?}", self.handle);
            loop {
                let mut handles = [self.handle];
                let res = SysCpu::wait(&mut handles, self.handle, SysHandle::NONE, timeout);

                fence(core::sync::atomic::Ordering::SeqCst);
                if res.is_ok() || res == Err(moto_rt::E_TIMED_OUT) {
                    let seq = self.resp::<ResponseHeader>().seq.load(Ordering::SeqCst);
                    if self.seq + 1 == seq {
                        self.seq += 1;
                        return Ok(());
                    }
                    if res.is_ok() {
                        assert_eq!(self.seq, seq);
                        continue;
                    }
                    return Err(moto_rt::E_TIMED_OUT);
                } else if let Err(moto_rt::E_BAD_HANDLE) = res {
                    assert_eq!(handles[0], self.handle);
                    self.disconnect();
                } else {
                    unreachable!("unexpected IPC wait error: {res:?}");
                }
                return res;
            }
        } else {
            Err(moto_rt::E_INVALID_ARGUMENT)
        }
    }

    pub fn req<T: Sized>(&mut self) -> &mut T {
        assert!(core::mem::size_of::<T>() <= self.channel_size.size());
        unsafe {
            (self.data_mut().as_mut_ptr() as *mut T)
                .as_mut()
                .unwrap_unchecked()
        }
    }

    pub fn resp<T: Sized>(&self) -> &T {
        assert!(core::mem::size_of::<T>() <= self.channel_size.size());
        unsafe {
            (self.data().as_ptr() as *const T)
                .as_ref()
                .unwrap_unchecked()
        }
    }

    pub fn raw_channel(&self) -> RawChannel {
        RawChannel {
            addr: self.smem_addr as usize,
            size: self.channel_size.size(),
        }
    }
}

#[derive(Eq, PartialEq, Debug)]
enum LocalServerConnectionStatus {
    Listening,
    Connected,
    None,
}

pub struct LocalServerConnection {
    status: LocalServerConnectionStatus,
    handle: SysHandle,
    smem_addr: u64,
    channel_size: ChannelSize,
    extension: Box<dyn Any>,
    seq: u64,
}

impl Drop for LocalServerConnection {
    fn drop(&mut self) {
        if self.handle != SysHandle::NONE {
            SysObj::put(self.handle).unwrap();
        }

        if self.smem_addr == 0 {
            return;
        }
        match self.channel_size {
            ChannelSize::Small => {
                SysMem::unmap(SysHandle::SELF, 0, u64::MAX, self.smem_addr).unwrap();
            }
            ChannelSize::Mid => {
                SysMem::unmap(SysHandle::SELF, 0, u64::MAX, self.smem_addr).unwrap();
            }
        }
    }
}

impl LocalServerConnection {
    // Keep one endpoint as the name reservation, but let Drop release this
    // connection's mapping and extension before another listener is allocated.
    fn retire(mut self, reservation: &mut SysHandle) {
        if *reservation == SysHandle::NONE {
            *reservation = core::mem::replace(&mut self.handle, SysHandle::NONE);
        }
    }

    pub fn new(channel_size: ChannelSize) -> Result<Self, ErrorCode> {
        let addr = match channel_size {
            ChannelSize::Small => SysMem::map(
                SysHandle::SELF,
                0, // Not mapped to a physical frame.
                u64::MAX,
                u64::MAX,
                sys_mem::PAGE_SIZE_SMALL,
                1,
            )?,
            ChannelSize::Mid => SysMem::map(
                SysHandle::SELF,
                0, // Not mapped to a physical frame.
                u64::MAX,
                u64::MAX,
                sys_mem::PAGE_SIZE_MID,
                1,
            )?,
        };

        Ok(Self {
            status: LocalServerConnectionStatus::None,
            handle: SysHandle::NONE,
            smem_addr: addr,
            channel_size,
            extension: Box::new(()),
            seq: 0,
        })
    }

    fn start_listening(&mut self, url: &str) -> Result<(), ErrorCode> {
        assert_eq!(self.status, LocalServerConnectionStatus::None);
        assert_eq!(self.handle, SysHandle::NONE);

        let full_url = alloc::format!(
            "shared:url={};address={};page_type={};page_num=1",
            url_encode(url),
            self.smem_addr,
            match self.channel_size {
                ChannelSize::Small => "small",
                ChannelSize::Mid => "mid",
            }
        );
        self.handle = SysObj::create(SysHandle::SELF, 0, &full_url)?;
        self.status = LocalServerConnectionStatus::Listening;

        Ok(())
    }

    pub fn channel_size(&self) -> usize {
        match self.channel_size {
            ChannelSize::Small => sys_mem::PAGE_SIZE_SMALL as usize,
            ChannelSize::Mid => sys_mem::PAGE_SIZE_MID as usize,
        }
    }

    pub fn data(&self) -> &[u8] {
        unsafe {
            slice::from_raw_parts(
                self.smem_addr as usize as *const u8,
                self.channel_size.size(),
            )
        }
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        unsafe {
            slice::from_raw_parts_mut(self.smem_addr as usize as *mut u8, self.channel_size.size())
        }
    }

    pub fn raw_channel(&self) -> RawChannel {
        RawChannel {
            addr: self.smem_addr as usize,
            size: self.channel_size.size(),
        }
    }

    pub fn extension<T: 'static>(&self) -> Option<&T> {
        self.extension.downcast_ref::<T>()
    }

    pub fn extension_mut<T: 'static>(&mut self) -> Option<&mut T> {
        self.extension.downcast_mut::<T>()
    }

    pub fn set_extension<T: Any>(&mut self, ext: Box<T>) {
        self.extension = ext;
    }

    pub fn connected(&self) -> bool {
        self.status == LocalServerConnectionStatus::Connected
    }

    /// Stops serving the connection. Its endpoint stays open until
    /// `LocalServer` retires it.
    pub fn disconnect(&mut self) {
        self.status = LocalServerConnectionStatus::None;
        self.seq = 0;
    }

    pub fn finish_rpc(&mut self) -> Result<(), ErrorCode> {
        self.finish_rpc_deferred()?;
        SysCpu::wake(self.handle).inspect_err(|err| {
            assert_eq!(*err, moto_rt::E_BAD_HANDLE);
            self.disconnect();
        })
    }

    /// Completes the RPC without waking the client: the caller must pass
    /// this connection's handle as `swap_target` to its next
    /// `LocalServer::wait()` (or wake it explicitly), or the client may
    /// block indefinitely. The wait syscall performs the deferred wake,
    /// and a client blocked on the reply is handed this CPU directly
    /// instead of being IPI'd onto another one — one syscall per reply
    /// instead of two, and no cross-CPU round trip. A dead client handle
    /// is reported by that wait like any dead waiter.
    pub fn finish_rpc_deferred(&mut self) -> Result<(), ErrorCode> {
        if self.connected() {
            let expected = self.seq + 1;
            if self
                .resp::<ResponseHeader>()
                .seq
                .compare_exchange(expected, expected + 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                self.disconnect();
                return Err(moto_rt::E_INVALID_ARGUMENT);
            }
            self.seq += 2;
            Ok(())
        } else {
            Err(moto_rt::E_INVALID_ARGUMENT)
        }
    }

    pub fn req<T: Sized>(&self) -> &T {
        assert!(core::mem::size_of::<T>() <= self.channel_size.size());
        unsafe {
            (self.data().as_ptr() as *const T)
                .as_ref()
                .unwrap_unchecked()
        }
    }

    pub fn resp<T: Sized>(&mut self) -> &mut T {
        assert!(core::mem::size_of::<T>() <= self.channel_size.size());
        unsafe {
            (self.data_mut().as_mut_ptr() as *mut T)
                .as_mut()
                .unwrap_unchecked()
        }
    }

    pub fn handle(&self) -> SysHandle {
        self.handle
    }

    pub fn have_req(&self) -> bool {
        // A disconnected connection stays visible until the next wait()
        // retires it; its reset sequence must not make a stale request look new.
        if !self.connected() {
            return false;
        }
        let seq = self.req::<RequestHeader>().seq.load(Ordering::SeqCst);
        // Zero means the client disconnected and reset the header (see
        // ClientConnection::disconnect). Any other value that is not the
        // next sequence number is a client protocol violation; the value is
        // client-controlled, so it is ignored, not asserted on.
        seq == self.seq.wrapping_add(1)
    }
}

/// How often a server retries a listener refill that admission refused.
const REFILL_RETRY: core::time::Duration = core::time::Duration::from_millis(100);

// LocalServer: not Send/Sync.
pub struct LocalServer {
    max_connections: u64,
    max_listeners: u64,
    channel_size: ChannelSize,

    url: String,

    listeners: BTreeMap<SysHandle, LocalServerConnection>,
    active_conns: BTreeMap<SysHandle, LocalServerConnection>,
    // One bare endpoint reserves the name while the listener pool is empty.
    retired: SysHandle,
}

impl Drop for LocalServer {
    fn drop(&mut self) {
        if self.retired != SysHandle::NONE {
            SysObj::put(self.retired).unwrap();
        }
    }
}

impl LocalServer {
    pub fn new(
        url: &str,
        channel_size: ChannelSize,
        max_connections: u64,
        max_listeners: u64,
    ) -> Result<LocalServer, ErrorCode> {
        assert!(max_connections >= max_listeners);

        let mut self_ = Self {
            max_connections,
            max_listeners,
            channel_size,
            url: url.to_owned(),
            listeners: BTreeMap::new(),
            active_conns: BTreeMap::new(),
            retired: SysHandle::NONE,
        };

        for _i in 0..self_.max_listeners {
            self_.add_listener()?;
        }

        Ok(self_)
    }

    fn add_listener(&mut self) -> Result<(), ErrorCode> {
        let mut listener = LocalServerConnection::new(self.channel_size)?;
        listener.start_listening(self.url.as_str())?;
        self.listeners.insert(listener.handle, listener);
        Ok(())
    }

    fn release_retired(&mut self) {
        if self.retired != SysHandle::NONE
            && (!self.listeners.is_empty() || !self.active_conns.is_empty())
        {
            SysObj::put(core::mem::replace(&mut self.retired, SysHandle::NONE)).unwrap();
        }
    }

    /// Returns connection notifications as well as request wakes. A newly
    /// connected peer need not have a request yet; check `have_req()` before
    /// reading it. The next wait replenishes the consumed listeners.
    pub fn wait(
        &mut self,
        swap_target: SysHandle,
        extra_waiters: &[SysHandle],
    ) -> Result<Vec<SysHandle>, Vec<SysHandle>> {
        for (_, conn) in self
            .active_conns
            .extract_if(.., |_, conn| !conn.connected())
        {
            conn.retire(&mut self.retired);
        }
        // Release the retired endpoint now if another endpoint already holds the
        // name: this frees the kernel object and wakes its peer before we allocate.
        self.release_retired();

        // When memory is low, the kernel refuses new listeners. Keep serving
        // the open connections and retry every REFILL_RETRY: a server with no
        // listener left might otherwise never be woken to try again.
        let mut refused = false;
        while self.listeners.len() < (self.max_listeners as usize)
            && (self.listeners.len() + self.active_conns.len() < (self.max_connections as usize))
        {
            match self.add_listener() {
                Ok(()) => {}
                Err(moto_rt::E_OUT_OF_MEMORY) => {
                    refused = true;
                    break;
                }
                Err(err) => panic!("LocalServer '{}': cannot listen: {err}", self.url),
            }
        }
        // A fresh listener may now hold the name in place of the retired endpoint.
        self.release_retired();
        let timeout = refused.then(|| moto_rt::time::Instant::now() + REFILL_RETRY);

        let mut waiters = Vec::with_capacity(
            self.listeners.len() + self.active_conns.len() + extra_waiters.len(),
        );

        for k in self.listeners.keys() {
            waiters.push(*k);
        }
        for k in self.active_conns.keys() {
            waiters.push(*k);
        }

        for k in extra_waiters {
            waiters.push(*k);
        }

        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        let result =
            SysCpu::wait(&mut waiters[..], swap_target, SysHandle::NONE, timeout).or_else(|err| {
                match err {
                    // A timeout can accompany ready handles whose wake counters
                    // the kernel already acknowledged. Deliver those handles too.
                    moto_rt::E_TIMED_OUT => Ok(()),
                    _ => Err(err),
                }
            });
        result.map_err(|err| {
            assert_eq!(err, moto_rt::E_BAD_HANDLE);
            let mut bad_handles = Vec::new();
            for waiter in &waiters {
                if *waiter == SysHandle::NONE {
                    break;
                }
                if let Some(conn) = self.active_conns.remove(waiter) {
                    assert!(conn.connected());
                    conn.retire(&mut self.retired);
                    bad_handles.push(*waiter);
                } else if let Some(listener) = self.listeners.remove(waiter) {
                    // A remote process can connect to the listener and then drop.
                    listener.retire(&mut self.retired);
                } else {
                    bad_handles.push(*waiter);
                }
            }
            self.release_retired();
            bad_handles
        })?;

        let mut wakers = Vec::with_capacity(waiters.len());
        for handle in waiters {
            if handle == SysHandle::NONE {
                break;
            }
            if let Some(mut conn) = self.listeners.remove(&handle) {
                assert_eq!(conn.status, LocalServerConnectionStatus::Listening);
                conn.status = LocalServerConnectionStatus::Connected;
                let prev = self.active_conns.insert(handle, conn);
                assert!(prev.is_none());
            }
            wakers.push(handle);
        }

        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        Ok(wakers)
    }

    pub fn get_connection(&mut self, handle: SysHandle) -> Option<&mut LocalServerConnection> {
        self.active_conns.get_mut(&handle)
    }
}
