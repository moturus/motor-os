//! The vDSO net veneer: C-ABI shims (bind, listen, accept, connect, socket
//! options, peek, UDP datagrams, DNS) over `moto_sdk::io::net`.

use super::rt_tcp::{ListenerEvents, RtTcpListener, RtTcpStream};
use super::rt_udp::RtUdpSocket;
use super::socket;
use crate::posix::{self, PosixFile};
use crate::runtime::EventSourceManaged;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::time::Duration;
use moto_rt::{RtFd, netc};
use moto_sdk::io::net::tcp::TcpStream;
use moto_sys::ErrorCode;

/// Build the poll-registry event source for a socket. Includes `POLL_WRITABLE`
/// on every socket (including listeners, which mio tests register writable).
fn new_event_source() -> Arc<EventSourceManaged> {
    Arc::new(EventSourceManaged::new(
        moto_rt::poll::POLL_READABLE | moto_rt::poll::POLL_WRITABLE,
    ))
}

fn reserve_slot() -> Result<moto_sdk::io::net::Reservation, ErrorCode> {
    moto_sdk::async_runtime::block_on_sync(crate::net::pool::NET_POOL.reserve())
        .map_err(ErrorCode::from)
}

fn downcast<T: 'static>(file: &Arc<dyn PosixFile>) -> Option<&T> {
    (file.as_ref() as &dyn Any).downcast_ref::<T>()
}

fn with_socket<T: 'static, R>(rt_fd: RtFd, bad_handle: R, f: impl FnOnce(&T) -> R) -> R {
    let Some(file) = posix::get_file(rt_fd) else {
        return bad_handle;
    };
    let Some(sock) = downcast::<T>(&file) else {
        return bad_handle;
    };
    f(sock)
}

pub unsafe extern "C" fn dns_lookup(
    host_bytes: *const u8,
    host_bytes_sz: usize,
    port: u16,
    result_addr: *mut usize,
    result_len: *mut usize,
) -> ErrorCode {
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use core::str::FromStr;
    use moto_dns::{AddressFamily, ClientError, Status};

    fn error_code(error: ClientError) -> ErrorCode {
        match error {
            ClientError::InvalidName => moto_rt::E_INVALID_ARGUMENT,
            ClientError::ServiceUnavailable => moto_rt::E_NOT_CONNECTED,
            ClientError::TimedOut => moto_rt::E_TIMED_OUT,
            ClientError::Transport(error) => error,
            ClientError::Protocol(_) => moto_rt::E_INVALID_DATA,
            ClientError::Resolver(status) => match status {
                Status::NotFound => moto_rt::E_NOT_FOUND,
                Status::TemporaryFailure | Status::Busy => moto_rt::E_NOT_READY,
                Status::OutOfMemory => moto_rt::E_OUT_OF_MEMORY,
                Status::TimedOut => moto_rt::E_TIMED_OUT,
                Status::System | Status::ResolverFailure => moto_rt::E_INTERNAL_ERROR,
                Status::Ok | Status::UnsupportedFamily | Status::InvalidRequest => {
                    moto_rt::E_INVALID_DATA
                }
            },
        }
    }

    if result_addr.is_null() || result_len.is_null() {
        return moto_rt::E_INVALID_ARGUMENT;
    }
    unsafe {
        *result_addr = 0;
        *result_len = 0;
    }
    if host_bytes.is_null() || host_bytes_sz == 0 || host_bytes_sz > moto_dns::MAX_NAME_LEN {
        return moto_rt::E_INVALID_ARGUMENT;
    }

    let host_bytes = unsafe { core::slice::from_raw_parts(host_bytes, host_bytes_sz) };
    if host_bytes.contains(&0) {
        return moto_rt::E_INVALID_ARGUMENT;
    }
    let Ok(host) = core::str::from_utf8(host_bytes) else {
        return moto_rt::E_INVALID_ARGUMENT;
    };

    let mut addresses = Vec::<netc::sockaddr>::new();
    if host == "localhost" {
        addresses.push(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).into());
    } else if let Ok(addr_v4) = Ipv4Addr::from_str(host) {
        addresses.push(SocketAddr::V4(SocketAddrV4::new(addr_v4, port)).into());
    } else if let Ok(addr_v6) = Ipv6Addr::from_str(host) {
        addresses.push(SocketAddr::V6(SocketAddrV6::new(addr_v6, port, 0, 0)).into());
    } else {
        let mut client = match moto_dns::Client::connect_with_backoff() {
            Ok(client) => client,
            Err(error) => return error_code(error),
        };
        let lookup = match client.lookup(host, AddressFamily::Any) {
            Ok(lookup) => lookup,
            Err(error) => return error_code(error),
        };
        if lookup.truncated {
            log::warn!(
                "dns_lookup: resolver truncated the result for {}:{} to {} addresses",
                host,
                port,
                lookup.addresses.len()
            );
        }

        addresses.reserve(lookup.addresses.len());
        for address in lookup.addresses {
            let socket_addr = match address.address_family() {
                Ok(AddressFamily::V4) => SocketAddr::new(
                    Ipv4Addr::new(
                        address.bytes[0],
                        address.bytes[1],
                        address.bytes[2],
                        address.bytes[3],
                    )
                    .into(),
                    port,
                ),
                Ok(AddressFamily::V6) => {
                    SocketAddr::new(Ipv6Addr::from(address.bytes).into(), port)
                }
                Ok(AddressFamily::Any) | Err(_) => return moto_rt::E_INVALID_DATA,
            };
            addresses.push(socket_addr.into());
        }
    }

    let allocation_size = core::mem::size_of_val(addresses.as_slice());
    let res_addr = unsafe { crate::rt_alloc::alloc(allocation_size as u64, 16) };
    if res_addr == 0 {
        return moto_rt::E_OUT_OF_MEMORY;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            addresses.as_ptr(),
            res_addr as usize as *mut netc::sockaddr,
            addresses.len(),
        );
        *result_addr = res_addr as usize;
        *result_len = addresses.len();
    }
    moto_rt::E_OK
}

pub extern "C" fn bind(proto: u8, addr: *const netc::sockaddr) -> RtFd {
    match proto {
        moto_rt::net::PROTO_UDP | moto_rt::net::PROTO_UDP_FOR_REMOTE => {
            let addr = unsafe { (*addr).into() };
            let reservation = match reserve_slot() {
                Ok(r) => r,
                Err(err) => return -(err as RtFd),
            };
            let events = new_event_source();
            let bound = if proto == moto_rt::net::PROTO_UDP {
                moto_sdk::async_runtime::block_on_sync(
                    moto_sdk::io::net::udp::UdpSocket::bind_reserved(
                        reservation,
                        &addr,
                        Some(events.clone()),
                    ),
                )
            } else {
                moto_sdk::async_runtime::block_on_sync(
                    moto_sdk::io::net::udp::UdpSocket::bind_for_remote_reserved(
                        reservation,
                        &addr,
                        Some(events.clone()),
                    ),
                )
            };
            match bound {
                Ok(socket) => posix::push_file(RtUdpSocket::new(socket, events)),
                Err(err) => -(err as RtFd),
            }
        }
        moto_rt::net::PROTO_TCP => {
            let addr = unsafe { (*addr).into() };
            let reservation = match reserve_slot() {
                Ok(r) => r,
                Err(err) => return -(err as RtFd),
            };
            let events = new_event_source();
            let observer = ListenerEvents::new(events.clone());
            let listener = match moto_sdk::async_runtime::block_on_sync(
                moto_sdk::io::net::tcp::TcpListener::bind_reserved(
                    reservation,
                    &addr,
                    Some(observer.clone()),
                    None,
                ),
            ) {
                Ok(x) => x,
                Err(err) => return -(err as RtFd),
            };
            let pump = crate::net::accept_pump::AcceptPump::new(
                &crate::net::pool::NET_POOL,
                Arc::downgrade(&listener),
            );
            observer.set_pump(Arc::downgrade(&pump));
            {
                let pump = pump.clone();
                crate::io_runtime::spawn(move || pump.run());
            }
            posix::push_file(RtTcpListener::new(listener, events, pump))
        }
        _ => -(moto_rt::E_NOT_IMPLEMENTED as RtFd),
    }
}

pub extern "C" fn listen(rt_fd: RtFd, max_backlog: u32) -> ErrorCode {
    with_socket::<RtTcpListener, _>(rt_fd, moto_rt::E_BAD_HANDLE, |listener| {
        listener.listen(max_backlog)
    })
}

pub extern "C" fn accept(rt_fd: RtFd, peer_addr: *mut netc::sockaddr) -> RtFd {
    with_socket::<RtTcpListener, _>(rt_fd, -(moto_rt::E_BAD_HANDLE as RtFd), |listener| {
        // Accepted streams inherit O_NONBLOCK from the listener (Motor has no
        // accept4(SOCK_NONBLOCK), so mio relies on flag inheritance).
        let nonblocking = listener.is_nonblocking();
        let accepted = if nonblocking {
            listener.inner().try_accept_observed(&new_event_source)
        } else {
            if listener.inner().is_closed() {
                return -(moto_rt::E_NOT_CONNECTED as RtFd);
            }
            match reserve_slot() {
                Ok(reservation) => listener.inner().post_accept(reservation),
                Err(err) => return -(err as RtFd),
            }
            moto_sdk::async_runtime::block_on_sync(
                listener.inner().accept_observed(&new_event_source),
            )
        };
        listener.pump().poke();
        let (stream, events, addr) = match accepted {
            Ok(x) => x,
            Err(err) => return -(err as RtFd),
        };
        let fd = posix::push_file(RtTcpStream::new(stream, events, nonblocking));
        unsafe { *peer_addr = addr.into() };
        fd
    })
}

pub extern "C" fn tcp_connect(
    addr: *const netc::sockaddr,
    timeout_ns: u64,
    nonblocking: bool,
) -> RtFd {
    let addr = unsafe { (*addr).into() };
    let timeout = (timeout_ns != u64::MAX).then(|| Duration::from_nanos(timeout_ns));
    let reservation = match reserve_slot() {
        Ok(r) => r,
        Err(err) => return -(err as RtFd),
    };
    let events = new_event_source();
    let connected = if nonblocking {
        TcpStream::connect_nonblocking_reserved(reservation, &addr, timeout, Some(events.clone()))
    } else {
        moto_sdk::async_runtime::block_on_sync(TcpStream::connect_reserved(
            reservation,
            &addr,
            timeout,
            Some(events.clone()),
            None,
        ))
    };
    match connected {
        Ok(stream) => posix::push_file(RtTcpStream::new(stream, events, nonblocking)),
        Err(err) => -(err as RtFd),
    }
}

pub unsafe extern "C" fn setsockopt(rt_fd: RtFd, option: u64, ptr: usize, len: usize) -> ErrorCode {
    let Some(file) = posix::get_file(rt_fd) else {
        return moto_rt::E_BAD_HANDLE;
    };

    unsafe {
        if let Some(s) = downcast::<RtTcpStream>(&file) {
            s.setsockopt(option, ptr, len)
        } else if let Some(l) = downcast::<RtTcpListener>(&file) {
            l.setsockopt(option, ptr, len)
        } else if let Some(u) = downcast::<RtUdpSocket>(&file) {
            u.setsockopt(option, ptr, len)
        } else if option == moto_rt::net::SO_NONBLOCKING {
            match socket::read_bool_opt(ptr, len) {
                Ok(nonblocking) => match file.set_nonblocking(nonblocking) {
                    Ok(_) => moto_rt::E_OK,
                    Err(err) => err,
                },
                Err(err) => err,
            }
        } else {
            moto_rt::E_BAD_HANDLE
        }
    }
}

pub unsafe extern "C" fn getsockopt(rt_fd: RtFd, option: u64, ptr: usize, len: usize) -> ErrorCode {
    let Some(file) = posix::get_file(rt_fd) else {
        return moto_rt::E_BAD_HANDLE;
    };

    unsafe {
        if let Some(s) = downcast::<RtTcpStream>(&file) {
            s.getsockopt(option, ptr, len)
        } else if let Some(l) = downcast::<RtTcpListener>(&file) {
            l.getsockopt(option, ptr, len)
        } else if let Some(u) = downcast::<RtUdpSocket>(&file) {
            u.getsockopt(option, ptr, len)
        } else {
            moto_rt::E_BAD_HANDLE
        }
    }
}

pub extern "C" fn peek(rt_fd: i32, buf: *mut u8, buf_sz: usize) -> i64 {
    let Some(file) = posix::get_file(rt_fd) else {
        return -(moto_rt::E_BAD_HANDLE as i64);
    };
    let buf = unsafe { core::slice::from_raw_parts_mut(buf, buf_sz) };

    let res = if let Some(s) = downcast::<RtTcpStream>(&file) {
        s.peek(buf)
    } else if let Some(u) = downcast::<RtUdpSocket>(&file) {
        u.recv_from(buf, true).map(|(sz, _)| sz)
    } else {
        file.peek(buf)
    };
    match res {
        Ok(sz) => sz as i64,
        Err(err) => -(err as i64),
    }
}

pub unsafe extern "C" fn socket_addr(rt_fd: RtFd, addr: *mut netc::sockaddr) -> ErrorCode {
    let Some(file) = posix::get_file(rt_fd) else {
        return moto_rt::E_BAD_HANDLE;
    };
    let sock_addr = if let Some(s) = downcast::<RtTcpStream>(&file) {
        let Some(a) = s.inner().socket_addr() else {
            return moto_rt::E_INVALID_ARGUMENT;
        };
        a
    } else if let Some(u) = downcast::<RtUdpSocket>(&file) {
        match u.socket_addr() {
            Ok(a) => a,
            Err(err) => return err,
        }
    } else if let Some(l) = downcast::<RtTcpListener>(&file) {
        *l.inner().socket_addr()
    } else {
        return moto_rt::E_BAD_HANDLE;
    };
    unsafe { *addr = sock_addr.into() };
    moto_rt::E_OK
}

pub unsafe extern "C" fn peer_addr(rt_fd: RtFd, addr: *mut netc::sockaddr) -> ErrorCode {
    let Some(file) = posix::get_file(rt_fd) else {
        return moto_rt::E_BAD_HANDLE;
    };
    let peer = if let Some(s) = downcast::<RtTcpStream>(&file) {
        match s.inner().peer_addr() {
            Ok(a) => a,
            Err(err) => return err,
        }
    } else if let Some(u) = downcast::<RtUdpSocket>(&file) {
        match u.inner().peer_addr() {
            Some(a) => a,
            None => return moto_rt::E_NOT_CONNECTED,
        }
    } else {
        return moto_rt::E_BAD_HANDLE;
    };
    unsafe { *addr = peer.into() };
    moto_rt::E_OK
}

pub unsafe extern "C" fn udp_recv_from(
    rt_fd: RtFd,
    buf: *mut u8,
    buf_sz: usize,
    addr: *mut netc::sockaddr,
) -> i64 {
    unsafe { udp_recv_or_peek_from(rt_fd, buf, buf_sz, addr, false) }
}

pub unsafe extern "C" fn udp_peek_from(
    rt_fd: RtFd,
    buf: *mut u8,
    buf_sz: usize,
    addr: *mut netc::sockaddr,
) -> i64 {
    unsafe { udp_recv_or_peek_from(rt_fd, buf, buf_sz, addr, true) }
}

unsafe fn udp_recv_or_peek_from(
    rt_fd: RtFd,
    buf: *mut u8,
    buf_sz: usize,
    addr: *mut netc::sockaddr,
    peek: bool,
) -> i64 {
    with_socket::<RtUdpSocket, _>(rt_fd, -(moto_rt::E_BAD_HANDLE as i64), |udp| {
        let buf = unsafe { core::slice::from_raw_parts_mut(buf, buf_sz) };
        match udp.recv_from(buf, peek) {
            Ok((sz, from)) => {
                unsafe { *addr = from.into() };
                sz as i64
            }
            Err(err) => -(err as i64),
        }
    })
}

pub unsafe extern "C" fn udp_send_to(
    rt_fd: RtFd,
    buf: *const u8,
    buf_sz: usize,
    addr: *const netc::sockaddr,
) -> i64 {
    let addr = unsafe { (*addr).into() };
    with_socket::<RtUdpSocket, _>(rt_fd, -(moto_rt::E_BAD_HANDLE as i64), |udp| {
        let buf = unsafe { core::slice::from_raw_parts(buf, buf_sz) };
        match udp.send_to(buf, &addr) {
            Ok(sz) => sz as i64,
            Err(err) => -(err as i64),
        }
    })
}

pub unsafe extern "C" fn udp_connect(rt_fd: RtFd, addr: *const netc::sockaddr) -> ErrorCode {
    let addr = unsafe { (*addr).into() };
    with_socket::<RtUdpSocket, _>(rt_fd, moto_rt::E_BAD_HANDLE, |udp| {
        udp.inner().connect(&addr);
        moto_rt::E_OK
    })
}

pub extern "C" fn udp_multicast_op_v4(
    _rt_fd: RtFd,
    _op: u64,
    _addr: *const netc::in_addr,
    _iface: *const netc::in_addr,
) -> ErrorCode {
    moto_rt::E_NOT_IMPLEMENTED
}

pub extern "C" fn udp_multicast_op_v6(
    _rt_fd: RtFd,
    _op: u64,
    _addr: *const netc::in6_addr,
    _iface: u32,
) -> ErrorCode {
    moto_rt::E_NOT_IMPLEMENTED
}

pub fn vdso_internal_helper(a1: u64, _a2: u64, _a3: u64, _a4: u64, _a5: u64) -> u64 {
    panic!("Unrecognized option {a1}")
}
