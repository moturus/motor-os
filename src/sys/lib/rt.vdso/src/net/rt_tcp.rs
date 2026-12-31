//! The vDSO TCP wrappers: `RtTcpStream` and `RtTcpListener` own the POSIX
//! descriptor state (`SocketDesc`, raw socket options, `PosixFile`, and poll
//! interest synthesis) over `moto_sdk::io::net::tcp::{TcpStream, TcpListener}`.

use super::socket::{self, SocketDesc};
use crate::posix::{PosixFile, PosixKind};
use crate::runtime::EventSourceManaged;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::AtomicU32;
use core::time::Duration;
use moto_rt::RtFd;
use moto_rt::poll::{Interests, Token};
use moto_rt::time::Instant;
use moto_sdk::io::net::tcp::{Shutdown, TcpListener, TcpStream};
use moto_sdk::sys_io::api_net::TcpState;
use moto_sys::ErrorCode;

/// Blocking writes spin then yield before committing to a park so small writes
/// that briefly outrun sys-io's drain avoid a park+wake syscall round-trip.
const TX_WRITE_SPINS: usize = 100;
const TX_WRITE_YIELDS: usize = 100;

/// Connected-TCP descriptor sharing POSIX open-file-description state across `dup`.
pub struct RtTcpStream {
    inner: Arc<TcpStream>,
    desc: SocketDesc,
}

impl RtTcpStream {
    pub fn new(
        inner: Arc<TcpStream>,
        events: Arc<EventSourceManaged>,
        nonblocking: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            desc: SocketDesc::new(events, nonblocking),
        })
    }

    pub fn inner(&self) -> &TcpStream {
        &self.inner
    }

    pub fn read_bufs(&self, bufs: &mut [&mut [u8]], peek: bool) -> Result<usize, ErrorCode> {
        self.desc
            .block_io(true, self.inner.try_read(bufs, peek), || {
                self.inner.read_future(bufs, peek)
            })
    }

    pub fn peek(&self, buf: &mut [u8]) -> Result<usize, ErrorCode> {
        self.read_bufs(&mut [buf], true)
    }

    /// Blocking TCP write with spin/yield hysteresis before parking.
    pub fn write_bufs(&self, bufs: &[&[u8]]) -> Result<usize, ErrorCode> {
        if self.desc.is_nonblocking() {
            return self.inner.try_write(bufs);
        }

        match self.inner.try_write(bufs) {
            Ok(n) => return Ok(n),
            Err(err) if err != moto_rt::E_NOT_READY => return Err(err),
            Err(_) => {}
        }

        let deadline = socket::deadline_from(self.desc.write_timeout());
        for i in 0..(TX_WRITE_SPINS + TX_WRITE_YIELDS) {
            if i < TX_WRITE_SPINS {
                core::hint::spin_loop();
            } else {
                moto_sys::SysCpu::sched_yield();
            }
            if let Some(d) = deadline
                && Instant::now() >= d
            {
                return Err(moto_rt::E_TIMED_OUT);
            }
            if !self.inner.can_write_now() {
                return Err(self.inner.dead_write_error());
            }
            if self.inner.have_write_buffer_space() {
                match self.inner.try_write(bufs) {
                    Ok(n) => return Ok(n),
                    Err(err) if err != moto_rt::E_NOT_READY => return Err(err),
                    Err(_) => {}
                }
            }
        }

        socket::block_on_deadline(self.inner.write_future(bufs), deadline)
    }

    /// # Safety
    ///
    /// `ptr` must be valid for `len` readable bytes holding `option`'s value.
    pub unsafe fn setsockopt(&self, option: u64, ptr: usize, len: usize) -> ErrorCode {
        if let Some(res) = unsafe { self.desc.setsockopt_common(option, ptr, len) } {
            return res;
        }
        match option {
            moto_rt::net::SO_SHUTDOWN => {
                let val = unsafe { socket::read_opt::<u8>(ptr, len) };
                let read = val & moto_rt::net::SHUTDOWN_READ != 0;
                let write = val & moto_rt::net::SHUTDOWN_WRITE != 0;
                let shutdown = match (read, write) {
                    (true, true) => Shutdown::Both,
                    (true, false) => Shutdown::Read,
                    (false, true) => Shutdown::Write,
                    (false, false) => return moto_rt::E_INVALID_ARGUMENT,
                };
                socket::block_set_rpc(self.inner.shutdown_async(shutdown))
            }
            moto_rt::net::SO_NODELAY => match unsafe { socket::read_bool_opt(ptr, len) } {
                Ok(nodelay) => socket::block_set_rpc(self.inner.set_nodelay_async(nodelay)),
                Err(err) => err,
            },
            moto_rt::net::SO_TTL => {
                let ttl = unsafe { socket::read_opt::<u32>(ptr, len) };
                socket::block_set_rpc(self.inner.set_ttl_async(ttl))
            }
            moto_rt::net::SO_LINGER => {
                let millis = unsafe { socket::read_opt::<u64>(ptr, len) };
                let duration = (millis != u64::MAX).then(|| Duration::from_millis(millis));
                socket::block_set_rpc(self.inner.set_linger_async(duration))
            }
            moto_rt::net::SO_RCVBUF | moto_rt::net::SO_SNDBUF => {
                let bytes = unsafe { socket::read_opt::<u64>(ptr, len) };
                let rcv = option == moto_rt::net::SO_RCVBUF;
                socket::block_set_rpc(self.inner.set_buffer_size_async(rcv, bytes))
            }
            _ => moto_rt::E_NOT_IMPLEMENTED,
        }
    }

    /// # Safety
    ///
    /// `ptr` must be valid for `len` writable bytes to receive `option`'s value.
    pub unsafe fn getsockopt(&self, option: u64, ptr: usize, len: usize) -> ErrorCode {
        if let Some(res) = unsafe { self.desc.getsockopt_common(option, ptr, len) } {
            return res;
        }
        match option {
            moto_rt::net::SO_NODELAY => unsafe {
                socket::block_get_opt(ptr, len, async {
                    self.inner.nodelay_async().await.map(u8::from)
                })
            },
            moto_rt::net::SO_TTL => unsafe {
                socket::block_get_opt(ptr, len, self.inner.ttl_async())
            },
            moto_rt::net::SO_LINGER => unsafe {
                socket::block_get_opt(ptr, len, async {
                    self.inner
                        .linger_async()
                        .await
                        .map(|duration| duration.map(|d| d.as_millis() as u64).unwrap_or(u64::MAX))
                })
            },
            moto_rt::net::SO_ERROR => unsafe {
                socket::write_opt(ptr, len, self.inner.take_error())
            },
            moto_rt::net::SO_RCVBUF | moto_rt::net::SO_SNDBUF => unsafe {
                let rcv = option == moto_rt::net::SO_RCVBUF;
                socket::block_get_opt(ptr, len, self.inner.buffer_size_async(rcv))
            },
            _ => moto_rt::E_NOT_IMPLEMENTED,
        }
    }

    fn maybe_raise_events(&self, interests: Interests) {
        let state = self.inner.tcp_state();
        if matches!(
            state,
            TcpState::Listening | TcpState::PendingAccept | TcpState::Connecting
        ) {
            return;
        }

        if (interests & moto_rt::poll::POLL_WRITABLE != 0) && state.can_write() {
            self.inner.maybe_can_write();
        }

        let mut events = 0;
        if (interests & moto_rt::poll::POLL_READABLE != 0)
            && state.can_read()
            && self.inner.has_rx_bytes()
        {
            events |= moto_rt::poll::POLL_READABLE;
        }
        if !state.can_read() {
            events |= moto_rt::poll::POLL_READ_CLOSED | moto_rt::poll::POLL_READABLE;
        }
        if !state.can_write() {
            events |= moto_rt::poll::POLL_WRITE_CLOSED | moto_rt::poll::POLL_WRITABLE;
        }
        if self.inner.pending_error() != moto_rt::E_OK {
            events |= moto_rt::poll::POLL_ERROR;
        }
        if events != 0 {
            self.desc.on_event(events);
        }
    }
}

impl PosixFile for RtTcpStream {
    fn kind(&self) -> PosixKind {
        PosixKind::TcpStream
    }

    fn descriptor_attr(
        &self,
        object_id: core::num::NonZeroU64,
    ) -> Result<moto_rt::fs::FileAttr, ErrorCode> {
        socket::descriptor_attr(object_id)
    }

    fn read(&self, buf: &mut [u8]) -> Result<usize, ErrorCode> {
        self.read_bufs(&mut [buf], false)
    }

    unsafe fn read_vectored(&self, bufs: &mut [&mut [u8]]) -> Result<usize, ErrorCode> {
        self.read_bufs(bufs, false)
    }

    fn write(&self, buf: &[u8]) -> Result<usize, ErrorCode> {
        self.write_bufs(&[buf])
    }

    unsafe fn write_vectored(&self, bufs: &[&[u8]]) -> Result<usize, ErrorCode> {
        self.write_bufs(bufs)
    }

    fn flush(&self) -> Result<(), ErrorCode> {
        Ok(())
    }

    fn close(&self, rt_fd: RtFd) -> Result<(), ErrorCode> {
        self.desc.close(rt_fd)
    }

    fn descriptor_count(&self) -> Option<&AtomicU32> {
        Some(self.desc.descriptor_count())
    }

    /// Close the underlying TCP stream when the last user FD closes so blocked
    /// readers/writers wake immediately and peer teardown does not wait for
    /// background `Arc` references to drop.
    fn on_last_close(&self) {
        self.inner.close();
    }

    fn poll_add(&self, registration: &Arc<crate::runtime::Registration>) -> Result<(), ErrorCode> {
        self.desc
            .poll_add(registration, |i| self.maybe_raise_events(i))
    }

    fn poll_set(
        &self,
        registration: &Arc<crate::runtime::Registration>,
        token: Token,
        interests: Interests,
    ) -> Result<(), ErrorCode> {
        self.desc.poll_set(registration, token, interests, |i| {
            self.maybe_raise_events(i)
        })
    }

    fn poll_del(&self, registration: &Arc<crate::runtime::Registration>) -> Result<(), ErrorCode> {
        self.desc.poll_del(registration)
    }
}

/// Listener readiness observer: forwards edges to `EventSourceManaged` and
/// pokes the accept pump on `READABLE` completions.
pub struct ListenerEvents {
    events: Arc<EventSourceManaged>,
    pump: moto_rt::mutex::Mutex<Weak<crate::net::accept_pump::AcceptPump>>,
}

impl ListenerEvents {
    pub fn new(events: Arc<EventSourceManaged>) -> Arc<Self> {
        Arc::new(Self {
            events,
            pump: moto_rt::mutex::Mutex::new(Weak::new()),
        })
    }

    pub fn set_pump(&self, pump: Weak<crate::net::accept_pump::AcceptPump>) {
        *self.pump.lock() = pump;
    }
}

impl moto_sdk::io::net::readiness::NetEventListener for ListenerEvents {
    fn on_readiness(&self, edges: moto_sdk::io::net::readiness::Readiness) {
        self.events.on_readiness(edges);
        if edges.contains(moto_sdk::io::net::readiness::Readiness::READABLE)
            && let Some(pump) = self.pump.lock().upgrade()
        {
            pump.poke();
        }
    }
}

/// Depth armed on `false -> true` `SO_NONBLOCKING` transition (required by mio).
const DEFAULT_ACCEPT_BACKLOG: u32 = 1024;

/// TCP-listener descriptor owning `O_NONBLOCK`, poll registration, and the
/// background `AcceptPump`.
pub struct RtTcpListener {
    inner: Arc<TcpListener>,
    desc: SocketDesc,
    pump: Arc<crate::net::accept_pump::AcceptPump>,
}

impl Drop for RtTcpListener {
    fn drop(&mut self) {
        self.pump.stop();
    }
}

impl RtTcpListener {
    pub fn new(
        inner: Arc<TcpListener>,
        events: Arc<EventSourceManaged>,
        pump: Arc<crate::net::accept_pump::AcceptPump>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            desc: SocketDesc::new(events, false),
            pump,
        })
    }

    pub fn inner(&self) -> &TcpListener {
        &self.inner
    }

    pub fn pump(&self) -> &crate::net::accept_pump::AcceptPump {
        &self.pump
    }

    pub fn is_nonblocking(&self) -> bool {
        self.desc.is_nonblocking()
    }

    pub fn listen(&self, max_backlog: u32) -> ErrorCode {
        if self.inner.is_closed() {
            return moto_rt::E_NOT_CONNECTED;
        }
        if !self.is_nonblocking() || max_backlog == 0 {
            return moto_rt::E_INVALID_ARGUMENT;
        }
        self.pump.set_backlog(max_backlog);
        moto_rt::E_OK
    }

    /// # Safety
    ///
    /// `ptr` must be valid for `len` readable bytes holding `option`'s value.
    pub unsafe fn setsockopt(&self, option: u64, ptr: usize, len: usize) -> ErrorCode {
        match option {
            moto_rt::net::SO_NONBLOCKING => {
                match unsafe { self.desc.set_nonblocking_opt(ptr, len) } {
                    Ok(turned_on) => {
                        if turned_on {
                            self.pump.set_backlog(DEFAULT_ACCEPT_BACKLOG);
                        }
                        moto_rt::E_OK
                    }
                    Err(err) => err,
                }
            }
            moto_rt::net::SO_TTL => {
                let ttl = unsafe { socket::read_opt::<u32>(ptr, len) };
                socket::block_set_rpc(self.inner.set_ttl_async(ttl))
            }
            moto_rt::net::SO_ONLY_IPV6 => match unsafe { socket::read_bool_opt(ptr, len) } {
                Ok(only_v6) => socket::block_set_rpc(self.inner.set_only_v6_async(only_v6)),
                Err(err) => err,
            },
            moto_rt::net::SO_RCVBUF | moto_rt::net::SO_SNDBUF => {
                let bytes = unsafe { socket::read_opt::<u64>(ptr, len) };
                let rcv = option == moto_rt::net::SO_RCVBUF;
                socket::block_set_rpc(self.inner.set_buffer_size_async(rcv, bytes))
            }
            _ => moto_rt::E_NOT_IMPLEMENTED,
        }
    }

    /// # Safety
    ///
    /// `ptr` must be valid for `len` writable bytes to receive `option`'s value.
    pub unsafe fn getsockopt(&self, option: u64, ptr: usize, len: usize) -> ErrorCode {
        match option {
            moto_rt::net::SO_TTL => unsafe {
                socket::block_get_opt(ptr, len, self.inner.ttl_async())
            },
            moto_rt::net::SO_ERROR => unsafe { socket::write_opt(ptr, len, moto_rt::E_OK) },
            moto_rt::net::SO_ONLY_IPV6 => unsafe {
                socket::block_get_opt(ptr, len, async {
                    self.inner.only_v6_async().await.map(u8::from)
                })
            },
            moto_rt::net::SO_RCVBUF | moto_rt::net::SO_SNDBUF => unsafe {
                let rcv = option == moto_rt::net::SO_RCVBUF;
                socket::block_get_opt(ptr, len, self.inner.buffer_size_async(rcv))
            },
            _ => moto_rt::E_NOT_IMPLEMENTED,
        }
    }

    fn maybe_raise_events(&self, interests: Interests) {
        if (interests & moto_rt::poll::POLL_READABLE != 0) && self.inner.has_async_accepts() {
            self.desc.on_event(moto_rt::poll::POLL_READABLE);
        }
    }
}

impl PosixFile for RtTcpListener {
    fn kind(&self) -> PosixKind {
        PosixKind::TcpListener
    }

    fn descriptor_attr(
        &self,
        object_id: core::num::NonZeroU64,
    ) -> Result<moto_rt::fs::FileAttr, ErrorCode> {
        socket::descriptor_attr(object_id)
    }

    fn close(&self, rt_fd: RtFd) -> Result<(), ErrorCode> {
        self.desc.close(rt_fd)
    }

    fn descriptor_count(&self) -> Option<&AtomicU32> {
        Some(self.desc.descriptor_count())
    }

    /// Stop the accept pump, wake blocked `accept()` callers, and wait for
    /// `sys-io` to release the bound port before `close()` returns so an
    /// immediate re-bind on the same address cannot race with `Drop`.
    fn on_last_close(&self) {
        self.pump.stop();
        if crate::io_runtime::is_current_thread() {
            self.inner.close();
        } else {
            moto_sdk::async_runtime::block_on_sync(self.inner.close_async());
        }
    }

    fn poll_add(&self, registration: &Arc<crate::runtime::Registration>) -> Result<(), ErrorCode> {
        self.desc
            .poll_add(registration, |i| self.maybe_raise_events(i))
    }

    fn poll_set(
        &self,
        registration: &Arc<crate::runtime::Registration>,
        token: Token,
        interests: Interests,
    ) -> Result<(), ErrorCode> {
        self.desc.poll_set(registration, token, interests, |i| {
            self.maybe_raise_events(i)
        })
    }

    fn poll_del(&self, registration: &Arc<crate::runtime::Registration>) -> Result<(), ErrorCode> {
        self.desc.poll_del(registration)
    }
}
