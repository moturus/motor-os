//! The vDSO UDP wrapper: `RtUdpSocket` owns the POSIX descriptor state
//! (`SocketDesc`, `descriptors` last-close tracking, raw socket options,
//! `PosixFile`, and poll interest synthesis) over `moto_sdk::io::net::udp::UdpSocket`.

use super::socket::{self, SocketDesc};
use crate::posix::{PosixFile, PosixKind};
use crate::runtime::EventSourceManaged;
use alloc::sync::Arc;
use core::net::SocketAddr;
use core::sync::atomic::AtomicU32;
use moto_rt::poll::{Interests, Token};
use moto_rt::{ErrorCode, RtFd};
use moto_sdk::io::net::udp::UdpSocket;

/// UDP descriptor sharing POSIX open-file-description state across `dup`.
pub struct RtUdpSocket {
    inner: Arc<UdpSocket>,
    desc: SocketDesc,
    descriptors: AtomicU32,
}

impl RtUdpSocket {
    pub fn new(inner: Arc<UdpSocket>, events: Arc<EventSourceManaged>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            desc: SocketDesc::new(events, false),
            descriptors: AtomicU32::new(0),
        })
    }

    pub fn inner(&self) -> &UdpSocket {
        &self.inner
    }

    pub fn socket_addr(&self) -> Result<SocketAddr, ErrorCode> {
        if !self.inner.is_wildcard_bind() {
            return Ok(*self.inner.local_addr());
        }
        moto_sdk::async_runtime::block_on_sync(self.inner.resolve_local_addr_async())
    }

    pub fn recv_from(&self, buf: &mut [u8], peek: bool) -> Result<(usize, SocketAddr), ErrorCode> {
        self.desc
            .block_io(true, self.inner.try_recv_from(buf, peek), || {
                self.inner.recv_from_future(buf, peek)
            })
    }

    pub fn send_to(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize, ErrorCode> {
        self.desc
            .block_io(false, self.inner.try_send_to(buf, addr), || {
                self.inner.send_to_future(buf, addr)
            })
    }

    /// # Safety
    ///
    /// `ptr` must be valid for `len` readable bytes holding `option`'s value.
    pub unsafe fn setsockopt(&self, option: u64, ptr: usize, len: usize) -> ErrorCode {
        if let Some(res) = unsafe { self.desc.setsockopt_common(option, ptr, len) } {
            return res;
        }
        match option {
            moto_rt::net::SO_TTL => {
                let ttl = unsafe { socket::read_opt::<u32>(ptr, len) };
                socket::block_set_rpc(self.inner.set_ttl_async(ttl))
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
            moto_rt::net::SO_TTL => unsafe {
                socket::block_get_opt(ptr, len, self.inner.ttl_async())
            },
            moto_rt::net::SO_ERROR => unsafe { socket::write_opt(ptr, len, moto_rt::E_OK) },
            _ => moto_rt::E_NOT_IMPLEMENTED,
        }
    }

    fn maybe_raise_events(&self, interests: Interests) {
        let mut events = 0;
        if (interests & moto_rt::poll::POLL_WRITABLE != 0) && !self.inner.tx_queue_full() {
            events |= moto_rt::poll::POLL_WRITABLE;
        }
        if (interests & moto_rt::poll::POLL_READABLE != 0) && self.inner.has_rx_datagram() {
            events |= moto_rt::poll::POLL_READABLE;
        }
        if events != 0 {
            self.desc.on_event(events);
        }
    }
}

impl PosixFile for RtUdpSocket {
    fn kind(&self) -> PosixKind {
        PosixKind::UdpSocket
    }

    fn descriptor_attr(
        &self,
        object_id: core::num::NonZeroU64,
    ) -> Result<moto_rt::fs::FileAttr, ErrorCode> {
        socket::descriptor_attr(object_id)
    }

    fn write(&self, buf: &[u8]) -> Result<usize, ErrorCode> {
        let Some(addr) = self.inner.peer_addr() else {
            return Err(moto_rt::E_NOT_CONNECTED);
        };
        self.send_to(buf, &addr)
    }

    fn read(&self, buf: &mut [u8]) -> Result<usize, ErrorCode> {
        self.recv_from(buf, false).map(|(sz, _)| sz)
    }

    fn close(&self, rt_fd: RtFd) -> Result<(), ErrorCode> {
        self.desc.close(rt_fd)
    }

    fn descriptor_count(&self) -> Option<&AtomicU32> {
        Some(&self.descriptors)
    }

    /// Release the bound UDP address synchronously on last FD close so a
    /// subsequent bind on the same address cannot race `Drop` on `io_runtime`.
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
