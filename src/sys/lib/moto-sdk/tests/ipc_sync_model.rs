//! Exercise the real server with deterministic syscall outcomes.
#![cfg(not(target_os = "motor"))]
extern crate alloc;
extern crate self as moto_rt;
extern crate self as moto_sys;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

pub type ErrorCode = u16;
pub const E_INVALID_ARGUMENT: ErrorCode = 1;
pub const E_BAD_HANDLE: ErrorCode = 2;
pub const E_TIMED_OUT: ErrorCode = 3;
pub const E_OUT_OF_MEMORY: ErrorCode = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SysHandle(u64);
impl SysHandle {
    pub const NONE: Self = Self(0);
    pub const SELF: Self = Self(u64::MAX);
}

pub mod time {
    pub use std::time::Instant;
}
pub mod sys_mem {
    pub const PAGE_SIZE_SMALL: u64 = 4096;
    pub const PAGE_SIZE_MID: u64 = 2097152;
}
pub fn url_encode(url: &str) -> String {
    url.to_owned()
}

#[derive(Default)]
struct Kernel {
    next_handle: u64,
    handles: BTreeSet<SysHandle>,
    mappings: BTreeSet<u64>,
    refuse: bool,
    mapping_limit: Option<usize>,
    map_address: Option<u64>,
    lost_name: bool,
    reply: Option<(Vec<SysHandle>, Result<(), ErrorCode>)>,
    response_seq: Option<(u64, u64)>,
    timeout: Option<time::Instant>,
}
thread_local! {
    static KERNEL: RefCell<Kernel> = RefCell::new(Kernel::default());
}

pub struct SysMem;
impl SysMem {
    pub const F_READABLE: u32 = 1;
    pub const F_WRITABLE: u32 = 2;
    // A real page, so that a test can put a request header in it.
    pub fn map(_: SysHandle, _: u32, _: u64, _: u64, _: u64, _: u64) -> Result<u64, ErrorCode> {
        KERNEL.with_borrow_mut(|kernel| {
            if kernel.refuse || kernel.mapping_limit == Some(kernel.mappings.len()) {
                return Err(E_OUT_OF_MEMORY);
            }
            if let Some(address) = kernel.map_address.take() {
                if address != 0 {
                    assert!(kernel.mappings.insert(address));
                }
                return Ok(address);
            }
            let page: &'static mut [u64; 512] = Box::leak(Box::new([0; 512]));
            let address = page.as_mut_ptr() as u64;
            assert!(kernel.mappings.insert(address));
            Ok(address)
        })
    }
    pub fn unmap(_: SysHandle, _: u32, _: u64, address: u64) -> Result<(), ErrorCode> {
        KERNEL.with_borrow_mut(|kernel| assert!(kernel.mappings.remove(&address)));
        Ok(())
    }
}

pub struct SysObj;
impl SysObj {
    pub fn create(_: SysHandle, _: u32, _: &str) -> Result<SysHandle, ErrorCode> {
        KERNEL.with_borrow_mut(|kernel| {
            kernel.next_handle += 1;
            let handle = SysHandle(kernel.next_handle);
            assert!(kernel.handles.insert(handle));
            Ok(handle)
        })
    }
    pub fn get(parent: SysHandle, flags: u32, url: &str) -> Result<SysHandle, ErrorCode> {
        Self::create(parent, flags, url)
    }
    pub fn put(handle: SysHandle) -> Result<(), ErrorCode> {
        KERNEL.with_borrow_mut(|kernel| {
            assert!(kernel.handles.remove(&handle));
            kernel.lost_name |= kernel.handles.is_empty();
        });
        Ok(())
    }
}

pub struct SysCpu;
impl SysCpu {
    pub fn wait(
        handles: &mut [SysHandle],
        _: SysHandle,
        _: SysHandle,
        timeout: Option<time::Instant>,
    ) -> Result<(), ErrorCode> {
        KERNEL.with_borrow_mut(|kernel| {
            kernel.timeout = timeout;
            let (wakers, result) = kernel.reply.take().expect("missing syscall outcome");
            assert!(wakers.iter().all(|handle| handles.contains(handle)));
            if let Some((address, seq)) = kernel.response_seq.take() {
                // Model a server that completed the shared response before wait returned.
                unsafe { (*(address as *const AtomicU64)).store(seq, Ordering::Release) };
            }
            handles.fill(SysHandle::NONE);
            handles[..wakers.len()].copy_from_slice(&wakers);
            result
        })
    }
    pub fn wake(_: SysHandle) -> Result<(), ErrorCode> {
        Ok(())
    }
}

#[allow(dead_code)]
#[path = "../src/ipc/sync.rs"]
mod sync;
use sync::{ChannelSize, LocalServer};

fn reply(wakers: &[u64], result: Result<(), ErrorCode>) {
    KERNEL.with_borrow_mut(|kernel| {
        assert!(kernel.reply.is_none());
        kernel.reply = Some((wakers.iter().copied().map(SysHandle).collect(), result));
    });
}

#[test]
fn timeout_delivers_active_listener_and_extra_wakes() {
    let mut server = LocalServer::new("test", ChannelSize::Small, 3, 2).unwrap();
    reply(&[1], Ok(()));
    assert_eq!(server.wait(SysHandle::NONE, &[]), Ok(vec![SysHandle(1)]));
    KERNEL.with_borrow_mut(|kernel| kernel.refuse = true);

    // The kernel acknowledges these wakes even when the timer fired too.
    reply(&[1, 2, 99], Err(E_TIMED_OUT));
    assert_eq!(
        server.wait(SysHandle::NONE, &[SysHandle(99)]),
        Ok(vec![SysHandle(1), SysHandle(2), SysHandle(99)])
    );
    assert!(server.get_connection(SysHandle(1)).unwrap().connected());
    assert!(server.get_connection(SysHandle(2)).unwrap().connected());
    assert!(KERNEL.with_borrow(|kernel| kernel.timeout.is_some()));
}

#[test]
fn timeout_without_wakes_returns_empty() {
    let mut server = LocalServer::new("test", ChannelSize::Small, 2, 1).unwrap();
    reply(&[1], Ok(()));
    server.wait(SysHandle::NONE, &[]).unwrap();
    KERNEL.with_borrow_mut(|kernel| kernel.refuse = true);
    reply(&[], Err(E_TIMED_OUT));
    assert_eq!(server.wait(SysHandle::NONE, &[]), Ok(vec![]));
    assert!(server.get_connection(SysHandle(1)).unwrap().connected());
}

#[test]
fn refused_refill_still_reports_closed_connections() {
    let mut server = LocalServer::new("test", ChannelSize::Small, 2, 1).unwrap();
    reply(&[1], Ok(()));
    server.wait(SysHandle::NONE, &[]).unwrap();
    KERNEL.with_borrow_mut(|kernel| kernel.refuse = true);
    reply(&[1], Err(E_BAD_HANDLE));
    assert_eq!(server.wait(SysHandle::NONE, &[]), Err(vec![SysHandle(1)]));
    assert!(server.get_connection(SysHandle(1)).is_none());
}

struct Extension(std::sync::Arc<std::sync::atomic::AtomicUsize>);
impl Drop for Extension {
    fn drop(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

fn disconnected_pair() -> (LocalServer, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let mut server = LocalServer::new("test", ChannelSize::Small, 2, 2).unwrap();
    reply(&[1, 2], Ok(()));
    server.wait(SysHandle::NONE, &[]).unwrap();
    let dropped = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for handle in [SysHandle(1), SysHandle(2)] {
        let connection = server.get_connection(handle).unwrap();
        connection.set_extension(Box::new(Extension(dropped.clone())));
        connection.disconnect();
    }
    (server, dropped)
}

#[test]
fn retired_memory_is_available_to_the_next_refill() {
    let (mut server, dropped) = disconnected_pair();
    // Only retiring the old mappings makes room for replacement listeners.
    KERNEL.with_borrow_mut(|kernel| kernel.mapping_limit = Some(2));
    reply(&[], Ok(()));
    server.wait(SysHandle::NONE, &[]).unwrap();
    assert_eq!(dropped.load(std::sync::atomic::Ordering::Relaxed), 2);
    KERNEL.with_borrow(|kernel| {
        assert_eq!(kernel.handles, BTreeSet::from([SysHandle(3), SysHandle(4)]));
        assert_eq!(kernel.mappings.len(), 2);
        assert!(!kernel.lost_name);
    });
    drop(server);
    KERNEL.with_borrow(|kernel| {
        assert!(kernel.handles.is_empty());
        assert!(kernel.mappings.is_empty());
    });
}

#[test]
fn refused_refills_keep_one_handle_without_retired_memory() {
    let (mut server, dropped) = disconnected_pair();
    KERNEL.with_borrow_mut(|kernel| kernel.refuse = true);
    for _ in 0..3 {
        reply(&[], Err(E_TIMED_OUT));
        assert_eq!(server.wait(SysHandle::NONE, &[]), Ok(vec![]));
        KERNEL.with_borrow(|kernel| {
            assert_eq!(kernel.handles.len(), 1);
            assert!(kernel.mappings.is_empty());
            assert!(!kernel.lost_name);
        });
        assert_eq!(dropped.load(std::sync::atomic::Ordering::Relaxed), 2);
    }
    drop(server);
    assert!(KERNEL.with_borrow(|kernel| kernel.handles.is_empty()));
}

#[test]
fn bad_active_and_listening_peers_release_their_mappings() {
    let mut server = LocalServer::new("test", ChannelSize::Small, 3, 2).unwrap();
    reply(&[1], Ok(()));
    server.wait(SysHandle::NONE, &[]).unwrap();
    KERNEL.with_borrow_mut(|kernel| kernel.refuse = true);
    reply(&[1, 2], Err(E_BAD_HANDLE));
    assert_eq!(server.wait(SysHandle::NONE, &[]), Err(vec![SysHandle(1)]));
    KERNEL.with_borrow(|kernel| {
        assert!(kernel.mappings.is_empty());
        assert_eq!(kernel.handles.len(), 1);
        assert!(!kernel.lost_name);
    });
}

#[test]
fn a_live_endpoint_releases_the_retired_handle_during_refusal() {
    let mut server = LocalServer::new("test", ChannelSize::Small, 2, 2).unwrap();
    reply(&[1], Ok(()));
    server.wait(SysHandle::NONE, &[]).unwrap();
    server.get_connection(SysHandle(1)).unwrap().disconnect();
    KERNEL.with_borrow_mut(|kernel| kernel.refuse = true);
    reply(&[], Err(E_TIMED_OUT));
    server.wait(SysHandle::NONE, &[]).unwrap();
    KERNEL.with_borrow(|kernel| {
        assert_eq!(kernel.handles, BTreeSet::from([SysHandle(2)]));
        assert_eq!(kernel.mappings.len(), 1);
        assert!(!kernel.lost_name);
    });
}

#[test]
fn refused_refill_arms_a_timer_until_memory_recovers() {
    let mut server = LocalServer::new("test", ChannelSize::Small, 2, 1).unwrap();
    reply(&[1], Ok(()));
    server.wait(SysHandle::NONE, &[]).unwrap();
    KERNEL.with_borrow_mut(|kernel| kernel.refuse = true);
    reply(&[], Err(E_TIMED_OUT));
    assert_eq!(server.wait(SysHandle::NONE, &[]), Ok(vec![]));
    KERNEL.with_borrow(|kernel| {
        assert!(
            kernel.timeout.is_some(),
            "refused refill did not arm a timer"
        );
        assert_eq!(kernel.handles, BTreeSet::from([SysHandle(1)]));
    });

    KERNEL.with_borrow_mut(|kernel| kernel.refuse = false);
    // The timer returned us to the caller without an existing client's wake.
    // Its next wait refills the pool, so a new client can then wake handle 2.
    reply(&[2], Ok(()));
    assert_eq!(server.wait(SysHandle::NONE, &[]), Ok(vec![SysHandle(2)]));
    assert!(server.get_connection(SysHandle(2)).unwrap().connected());
    assert!(KERNEL.with_borrow(|kernel| kernel.timeout.is_none()));
}

#[test]
fn a_disconnected_connection_has_no_request() {
    let mut server = LocalServer::new("test", ChannelSize::Small, 2, 1).unwrap();
    reply(&[1], Ok(()));
    server.wait(SysHandle::NONE, &[]).unwrap();
    let connection = server.get_connection(SysHandle(1)).unwrap();
    // The header's sequence number is the page's first word; one is the
    // client's first request.
    connection.data_mut()[..8].copy_from_slice(&1_u64.to_ne_bytes());
    assert!(connection.have_req());
    connection.disconnect();
    // Reset to expect sequence one, the page still says one: not a request.
    assert!(!connection.have_req());
}

#[test]
fn a_changed_request_sequence_disconnects_without_panicking() {
    let mut server = LocalServer::new("test", ChannelSize::Small, 2, 1).unwrap();
    reply(&[1], Ok(()));
    server.wait(SysHandle::NONE, &[]).unwrap();
    let connection = server.get_connection(SysHandle(1)).unwrap();
    connection.data_mut()[..8].copy_from_slice(&1_u64.to_ne_bytes());
    assert!(connection.have_req());

    // The client owns the page and can change it while the server prepares a reply.
    connection.data_mut()[..8].copy_from_slice(&3_u64.to_ne_bytes());
    assert_eq!(connection.finish_rpc(), Err(E_INVALID_ARGUMENT));
    assert!(!connection.connected());

    reply(&[], Ok(()));
    assert_eq!(server.wait(SysHandle::NONE, &[]), Ok(vec![]));
    assert!(server.get_connection(SysHandle(1)).is_none());
}

#[test]
fn completed_response_wins_over_a_simultaneous_timeout() {
    let mut client = sync::ClientConnection::new(ChannelSize::Small).unwrap();
    client.connect("test").unwrap();
    let address = client.data().as_ptr() as u64;
    KERNEL.with_borrow_mut(|kernel| kernel.response_seq = Some((address, 2)));
    reply(&[1], Err(E_TIMED_OUT));

    assert_eq!(client.do_rpc(Some(time::Instant::now())), Ok(()));
    assert_eq!(
        u64::from_ne_bytes(client.data()[..8].try_into().unwrap()),
        2
    );
    // The next RPC can use the sequence slot after a completed reply.
    KERNEL.with_borrow_mut(|kernel| kernel.response_seq = Some((address, 4)));
    reply(&[1], Ok(()));
    assert_eq!(client.do_rpc(None), Ok(()));
    assert!(!client.rpc_pending());
}

#[test]
fn timeout_without_a_completed_response_rejects_reuse() {
    let mut client = sync::ClientConnection::new(ChannelSize::Small).unwrap();
    client.connect("test").unwrap();
    reply(&[], Err(E_TIMED_OUT));

    assert_eq!(client.do_rpc(Some(time::Instant::now())), Err(E_TIMED_OUT));
    assert_eq!(
        u64::from_ne_bytes(client.data()[..8].try_into().unwrap()),
        1
    );
    let before = client.data().to_vec();
    assert!(client.rpc_pending());
    assert_eq!(client.do_rpc(None), Err(E_INVALID_ARGUMENT));
    assert_eq!(client.data(), before);
    assert!(client.rpc_pending());
}

#[test]
fn a_late_response_does_not_allow_reusing_a_timed_out_rpc() {
    let mut client = sync::ClientConnection::new(ChannelSize::Small).unwrap();
    client.connect("test").unwrap();
    client.data_mut()[16..24].copy_from_slice(b"request!");
    reply(&[], Err(E_TIMED_OUT));
    assert_eq!(client.do_rpc(Some(time::Instant::now())), Err(E_TIMED_OUT));

    // Model the server completing the response after do_rpc returned its timeout.
    let address = client.data().as_ptr() as u64;
    unsafe { (*(address as *const AtomicU64)).store(2, Ordering::Release) };
    let before = client.data().to_vec();
    assert!(client.rpc_pending());
    assert_eq!(client.do_rpc(None), Err(E_INVALID_ARGUMENT));
    assert_eq!(client.data(), before);
    assert!(client.rpc_pending());

    // Explicit disconnect resets the local sequence before a fresh connection.
    client.disconnect();
    assert!(!client.rpc_pending());
    client.connect("test").unwrap();
    KERNEL.with_borrow_mut(|kernel| kernel.response_seq = Some((address, 2)));
    reply(&[client.handle().0], Ok(()));
    assert_eq!(client.do_rpc(None), Ok(()));
    assert!(!client.rpc_pending());
}

#[test]
fn raw_channel_validates_bounds_alignment_zst_and_overflow() {
    #[derive(Debug, PartialEq, Eq)]
    #[repr(align(8))]
    struct AlignedZst;

    const INV: ErrorCode = E_INVALID_ARGUMENT;
    let mut client = sync::ClientConnection::new(ChannelSize::Small).unwrap();
    let base = client.data_mut().as_mut_ptr();
    let raw = client.raw_channel();
    let len = raw.size();
    let end = unsafe { base.add(len) };

    unsafe {
        // Valid boundaries, exact end, and zero-length slices at channel end.
        assert_eq!(raw.put_bytes(b"head", base), Ok(()));
        assert_eq!(raw.put_bytes(b"tail", base.add(len - 4)), Ok(()));
        assert_eq!(raw.get_bytes(base, 4), Ok(&b"head"[..]));
        assert_eq!(raw.get_bytes(base.add(len - 4), 4), Ok(&b"tail"[..]));
        assert_eq!(raw.get_bytes(base, len).map(|s| s.len()), Ok(len));
        assert_eq!(raw.get_bytes_mut(base, len).map(|s| s.len()), Ok(len));
        assert_eq!(raw.get_bytes(end, 0), Ok(&[][..]));
        assert_eq!(raw.get_bytes_mut(end, 0), Ok(&mut [][..]));
        assert_eq!(raw.put_bytes(&[], end), Ok(()));

        // Overlapping put_bytes is rejected to preserve src's noalias invariant,
        // while adjacent non-overlapping and empty copies succeed.
        let src_head = raw.get_bytes(base, 4).unwrap();
        assert_eq!(raw.put_bytes(src_head, base), Err(INV));
        assert_eq!(raw.put_bytes(src_head, base.add(3)), Err(INV));
        assert_eq!(raw.put_bytes(&src_head[..0], base), Ok(()));
        assert_eq!(raw.put_bytes(src_head, base.add(4)), Ok(()));
        assert_eq!(raw.get_bytes(base.add(4), 4), Ok(&b"head"[..]));
        assert_eq!(raw.put_bytes(b"next", base.add(4)), Ok(()));
        let src_next = raw.get_bytes(base.add(4), 4).unwrap();
        assert_eq!(raw.put_bytes(src_next, base.add(1)), Err(INV));
        assert_eq!(raw.put_bytes(src_next, base), Ok(()));
        assert_eq!(raw.get_bytes(base, 4), Ok(&b"next"[..]));

        let words = raw.get_at_mut::<u64>(base.cast(), len / 8).unwrap();
        words[len / 8 - 1] = 0x1122_3344_5566_7788;
        assert_eq!(
            raw.get_at::<u64>(base.add(len - 8).cast(), 1),
            Ok(&[0x1122_3344_5566_7788][..])
        );
        assert_eq!(raw.get_at::<u64>(end.cast(), 0), Ok(&[][..]));
        assert_eq!(raw.get_at_mut::<u64>(end.cast(), 0), Ok(&mut [][..]));
        assert_eq!(raw.get_at::<()>(base.cast(), 4).map(|s| s.len()), Ok(4));
        assert_eq!(raw.get_at_mut::<()>(end.cast(), 4).map(|s| s.len()), Ok(4));
        assert_eq!(
            raw.get_at::<AlignedZst>(base.cast(), 2).map(|s| s.len()),
            Ok(2)
        );
        *raw.get_mut::<u64>() = 0xfeed_face;
        assert_eq!(*raw.get::<u64>(), 0xfeed_face);

        // Out-of-bounds, start_addr < base, null, and start_addr + size wraparound.
        let wrap_to_zero = usize::MAX - (base as usize + 16) + 1;
        for (ptr, count) in [
            (base, len + 1),
            (end, 1),
            (base.wrapping_add(len + 1), 0),
            (base.wrapping_sub(8), 0),
            (base.wrapping_sub(8), 1),
            (base.add(16), wrap_to_zero),
            (base, usize::MAX),
            (usize::MAX as *mut u8, 1),
            (core::ptr::null_mut(), 0),
            (core::ptr::null_mut(), 1),
        ] {
            assert_eq!(raw.get_bytes(ptr, count), Err(INV));
            assert_eq!(raw.get_bytes_mut(ptr, count), Err(INV));
        }
        for (src, dst) in [
            (&[1u8][..], end),
            (&[1, 2][..], base.add(len - 1)),
            (&[][..], base.wrapping_add(len + 1)),
            (&[1][..], base.wrapping_sub(8)),
            (&[1][..], usize::MAX as *mut u8),
            (&[][..], core::ptr::null_mut()),
            (&[1][..], core::ptr::null_mut()),
        ] {
            assert_eq!(raw.put_bytes(src, dst), Err(INV));
        }

        // Element multiplication wraparound, > isize::MAX, OOB, null, and misaligned.
        let max_u64 = (usize::MAX & !7) as *mut u64;
        for (ptr, count) in [
            (base.cast::<u64>(), len / 8 + 1),
            (base.add(len - 8).cast(), 2),
            (end.cast(), 1),
            (base.wrapping_sub(8).cast(), 1),
            (base.cast(), (usize::MAX / 8) + 1),
            (base.cast(), (isize::MAX as usize / 8) + 1),
            (max_u64, 1),
            (core::ptr::null_mut(), 0),
            (core::ptr::null_mut(), 1),
            (base.add(4).cast(), 0),
            (base.add(4).cast(), 1),
        ] {
            assert_eq!(raw.get_at::<u64>(ptr, count), Err(INV));
            assert_eq!(raw.get_at_mut::<u64>(ptr, count), Err(INV));
        }
        for (ptr, count) in [
            (base.cast::<u32>(), (usize::MAX / 4) + 1),
            (base.add(2).cast(), 0),
            (base.add(2).cast(), 1),
        ] {
            assert_eq!(raw.get_at::<u32>(ptr, count), Err(INV));
            assert_eq!(raw.get_at_mut::<u32>(ptr, count), Err(INV));
        }

        // ZST length limit, bounds, and alignment checks.
        for (ptr, count) in [
            (base.cast::<()>(), (isize::MAX as usize) + 1),
            (base.cast(), usize::MAX),
            (base.wrapping_add(len + 1).cast(), 0),
            (core::ptr::null_mut(), 0),
        ] {
            assert_eq!(raw.get_at::<()>(ptr, count), Err(INV));
            assert_eq!(raw.get_at_mut::<()>(ptr, count), Err(INV));
        }
        assert_eq!(raw.get_at::<AlignedZst>(base.add(1).cast(), 0), Err(INV));
        assert_eq!(
            raw.get_at_mut::<AlignedZst>(base.add(4).cast(), 1),
            Err(INV)
        );
    }
}

#[test]
fn raw_channel_rejects_null_and_wrapping_channel_base() {
    const INV: ErrorCode = E_INVALID_ARGUMENT;

    KERNEL.with_borrow_mut(|kernel| kernel.map_address = Some(0));
    let null_conn = sync::LocalServerConnection::new(ChannelSize::Small).unwrap();
    let null_raw = null_conn.raw_channel();
    unsafe {
        assert_eq!(null_raw.get_bytes(core::ptr::null(), 0), Err(INV));
        assert_eq!(null_raw.get_bytes_mut(core::ptr::null_mut(), 0), Err(INV));
        assert_eq!(null_raw.get_bytes(16 as *const u8, 1), Err(INV));
        assert_eq!(null_raw.get_at::<u64>(core::ptr::null(), 0), Err(INV));
        assert_eq!(
            null_raw.get_at_mut::<u64>(core::ptr::null_mut(), 0),
            Err(INV)
        );
        assert_eq!(null_raw.put_bytes(&[], core::ptr::null_mut()), Err(INV));
        assert_eq!(null_raw.put_bytes(&[1], 16 as *mut u8), Err(INV));
    }
    assert!(std::panic::catch_unwind(|| unsafe { null_raw.get::<u64>() }).is_err());
    assert!(std::panic::catch_unwind(|| unsafe { null_raw.get_mut::<u64>() }).is_err());

    // Channel base near usize::MAX whose range wraps past the end of address space.
    let top_addr = usize::MAX - 15;
    KERNEL.with_borrow_mut(|kernel| kernel.map_address = Some(top_addr as u64));
    let top_conn = sync::LocalServerConnection::new(ChannelSize::Small).unwrap();
    let top_raw = top_conn.raw_channel();
    let top_base = top_addr as *mut u8;
    unsafe {
        for count in [0usize, 1, 16] {
            assert_eq!(top_raw.get_bytes(top_base, count), Err(INV));
            assert_eq!(top_raw.get_bytes_mut(top_base, count), Err(INV));
        }
        for count in [0usize, 1, 2] {
            assert_eq!(top_raw.get_at::<u64>(top_base.cast(), count), Err(INV));
            assert_eq!(top_raw.get_at_mut::<u64>(top_base.cast(), count), Err(INV));
        }
        assert_eq!(top_raw.put_bytes(&[], top_base), Err(INV));
        assert_eq!(top_raw.put_bytes(&[1], top_base), Err(INV));
        assert_eq!(top_raw.put_bytes(&[0; 16], top_base), Err(INV));
        assert_eq!(top_raw.get_bytes(usize::MAX as *const u8, 1), Err(INV));
        assert_eq!(top_raw.put_bytes(&[1], usize::MAX as *mut u8), Err(INV));
    }
    assert!(std::panic::catch_unwind(|| unsafe { top_raw.get::<u64>() }).is_err());
    assert!(std::panic::catch_unwind(|| unsafe { top_raw.get_mut::<u64>() }).is_err());
}
