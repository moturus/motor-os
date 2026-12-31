//! Shared POSIX socket descriptor state, blocking/timeout runners, poll
//! plumbing, and raw option helpers for `RtTcpStream`, `RtTcpListener`, and
//! `RtUdpSocket`.

use crate::runtime::EventSourceManaged;
use alloc::sync::Arc;
use core::future::Future;
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::time::Duration;
use moto_rt::RtFd;
use moto_rt::poll::{EventBits, Interests, Token};
use moto_rt::time::Instant;
use moto_sys::ErrorCode;

/// Common POSIX open-file-description state shared across socket wrappers.
pub(super) struct SocketDesc {
    events: Arc<EventSourceManaged>,
    descriptors: AtomicU32,
    nonblocking: AtomicBool,
    read_timeout_ns: AtomicU64,
    write_timeout_ns: AtomicU64,
}

impl SocketDesc {
    pub(super) fn new(events: Arc<EventSourceManaged>, nonblocking: bool) -> Self {
        Self {
            events,
            descriptors: AtomicU32::new(0),
            nonblocking: AtomicBool::new(nonblocking),
            read_timeout_ns: AtomicU64::new(u64::MAX),
            write_timeout_ns: AtomicU64::new(u64::MAX),
        }
    }

    pub(super) fn descriptor_count(&self) -> &AtomicU32 {
        &self.descriptors
    }

    pub(super) fn is_nonblocking(&self) -> bool {
        self.nonblocking.load(Ordering::Acquire)
    }

    pub(super) fn read_timeout(&self) -> u64 {
        self.read_timeout_ns.load(Ordering::Relaxed)
    }

    pub(super) fn write_timeout(&self) -> u64 {
        self.write_timeout_ns.load(Ordering::Relaxed)
    }

    /// Update `O_NONBLOCK` from a raw `SO_NONBLOCKING` option buffer. Returns
    /// `Ok(true)` when transitioning from blocking to nonblocking.
    pub(super) unsafe fn set_nonblocking_opt(
        &self,
        ptr: usize,
        len: usize,
    ) -> Result<bool, ErrorCode> {
        let nonblocking = unsafe { read_bool_opt(ptr, len)? };
        let was_nonblocking = self.nonblocking.swap(nonblocking, Ordering::Release);
        Ok(nonblocking && !was_nonblocking)
    }

    /// Handle `SO_NONBLOCKING`, `SO_RCVTIMEO`, and `SO_SNDTIMEO` for data sockets.
    pub(super) unsafe fn setsockopt_common(
        &self,
        option: u64,
        ptr: usize,
        len: usize,
    ) -> Option<ErrorCode> {
        match option {
            moto_rt::net::SO_NONBLOCKING => {
                Some(match unsafe { self.set_nonblocking_opt(ptr, len) } {
                    Ok(_) => moto_rt::E_OK,
                    Err(err) => err,
                })
            }
            moto_rt::net::SO_RCVTIMEO => {
                self.read_timeout_ns
                    .store(unsafe { read_opt::<u64>(ptr, len) }, Ordering::Relaxed);
                Some(moto_rt::E_OK)
            }
            moto_rt::net::SO_SNDTIMEO => {
                self.write_timeout_ns
                    .store(unsafe { read_opt::<u64>(ptr, len) }, Ordering::Relaxed);
                Some(moto_rt::E_OK)
            }
            _ => None,
        }
    }

    /// Handle `SO_RCVTIMEO` and `SO_SNDTIMEO` reads for data sockets.
    pub(super) unsafe fn getsockopt_common(
        &self,
        option: u64,
        ptr: usize,
        len: usize,
    ) -> Option<ErrorCode> {
        match option {
            moto_rt::net::SO_RCVTIMEO => Some(unsafe { write_opt(ptr, len, self.read_timeout()) }),
            moto_rt::net::SO_SNDTIMEO => Some(unsafe { write_opt(ptr, len, self.write_timeout()) }),
            _ => None,
        }
    }

    /// Finish a nonblocking attempt (`try_res`), parking bounded by
    /// `SO_RCVTIMEO` (`is_read == true`) or `SO_SNDTIMEO` (`is_read == false`)
    /// only when `try_res == Err(E_NOT_READY)` on a blocking descriptor.
    pub(super) fn block_io<T, F>(
        &self,
        is_read: bool,
        try_res: Result<T, ErrorCode>,
        make_future: impl FnOnce() -> F,
    ) -> Result<T, ErrorCode>
    where
        F: Future<Output = Result<T, ErrorCode>> + Unpin,
    {
        match try_res {
            Err(moto_rt::E_NOT_READY) => {}
            res => return res,
        }
        if self.is_nonblocking() {
            return Err(moto_rt::E_NOT_READY);
        }
        let timeout = if is_read {
            self.read_timeout()
        } else {
            self.write_timeout()
        };
        block_on_deadline(make_future(), deadline_from(timeout))
    }

    pub(super) fn on_event(&self, events: EventBits) {
        self.events.on_event(events);
    }

    pub(super) fn close(&self, rt_fd: RtFd) -> Result<(), ErrorCode> {
        self.events.on_closed_locally(rt_fd);
        Ok(())
    }

    pub(super) fn poll_add(
        &self,
        registration: &Arc<crate::runtime::Registration>,
        maybe_raise: impl FnOnce(Interests),
    ) -> Result<(), ErrorCode> {
        self.events.add_interests(registration)?;
        let (_, interests) = registration.terms();
        maybe_raise(interests);
        Ok(())
    }

    pub(super) fn poll_set(
        &self,
        registration: &Arc<crate::runtime::Registration>,
        token: Token,
        interests: Interests,
        maybe_raise: impl FnOnce(Interests),
    ) -> Result<(), ErrorCode> {
        self.events.set_interests(registration, token, interests)?;
        maybe_raise(interests);
        Ok(())
    }

    pub(super) fn poll_del(
        &self,
        registration: &Arc<crate::runtime::Registration>,
    ) -> Result<(), ErrorCode> {
        self.events.del_interests(registration)
    }
}

pub(super) fn descriptor_attr(object_id: NonZeroU64) -> Result<moto_rt::fs::FileAttr, ErrorCode> {
    Ok(crate::posix::synthetic_attr(
        moto_rt::fs::FILETYPE_SOCKET,
        object_id,
    ))
}

pub(super) fn deadline_from(timeout_ns: u64) -> Option<Instant> {
    if timeout_ns == u64::MAX {
        None
    } else {
        Some(Instant::now() + Duration::from_nanos(timeout_ns))
    }
}

pub(super) fn block_on_deadline<T, F>(fut: F, deadline: Option<Instant>) -> Result<T, ErrorCode>
where
    F: Future<Output = Result<T, ErrorCode>> + Unpin,
{
    match deadline {
        None => moto_sdk::async_runtime::block_on_sync(fut),
        Some(d) => match moto_sdk::async_runtime::block_on_sync_deadline(fut, d) {
            Ok(res) => res,
            Err(_) => Err(moto_rt::E_TIMED_OUT),
        },
    }
}

pub(super) unsafe fn read_opt<T: Copy>(ptr: usize, len: usize) -> T {
    assert_eq!(len, core::mem::size_of::<T>());
    unsafe { *(ptr as *const T) }
}

pub(super) unsafe fn read_bool_opt(ptr: usize, len: usize) -> Result<bool, ErrorCode> {
    let val = unsafe { read_opt::<u8>(ptr, len) };
    if val > 1 {
        return Err(moto_rt::E_INVALID_ARGUMENT);
    }
    Ok(val == 1)
}

pub(super) unsafe fn write_opt<T: Copy>(ptr: usize, len: usize, val: T) -> ErrorCode {
    assert_eq!(len, core::mem::size_of::<T>());
    unsafe { *(ptr as *mut T) = val };
    moto_rt::E_OK
}

pub(super) fn block_set_rpc<T>(fut: impl Future<Output = Result<T, ErrorCode>>) -> ErrorCode {
    match moto_sdk::async_runtime::block_on_sync(fut) {
        Ok(_) => moto_rt::E_OK,
        Err(err) => err,
    }
}

pub(super) unsafe fn block_get_opt<T: Copy>(
    ptr: usize,
    len: usize,
    fut: impl Future<Output = Result<T, ErrorCode>>,
) -> ErrorCode {
    assert_eq!(len, core::mem::size_of::<T>());
    match moto_sdk::async_runtime::block_on_sync(fut) {
        Ok(val) => unsafe { write_opt(ptr, len, val) },
        Err(err) => err,
    }
}
