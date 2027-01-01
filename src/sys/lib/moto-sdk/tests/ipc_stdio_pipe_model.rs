//! Exercise the real `StdioPipe` against deterministic syscall outcomes and
//! adversarial peer shared-page counter corruption.
#![cfg(not(target_os = "motor"))]
extern crate alloc;
extern crate self as core;
extern crate self as moto_rt;
extern crate self as moto_sys;

use std::cell::{Cell, RefCell, UnsafeCell};
use std::collections::{BTreeMap, BTreeSet};
pub use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

// Schedule a drain/refill between counter observations in the host model.
// All operations use real atomics. Disarm the callback during the pipe I/O it runs.
thread_local! {
    static AFTER_LOAD: Cell<Option<Box<dyn FnMut()>>> = const { Cell::new(None) };
}

pub mod sync {
    pub mod atomic {
        pub use std::sync::atomic::{AtomicU64, Ordering};

        #[repr(transparent)]
        pub struct AtomicUsize(std::sync::atomic::AtomicUsize);

        impl std::ops::Deref for AtomicUsize {
            type Target = std::sync::atomic::AtomicUsize;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl AtomicUsize {
            pub fn load(&self, order: Ordering) -> usize {
                let value = self.0.load(order);
                if let Some(mut action) = crate::AFTER_LOAD.take() {
                    action();
                    crate::AFTER_LOAD.set(Some(action));
                }
                value
            }
        }
    }
}

pub type ErrorCode = u16;
pub const E_OK: ErrorCode = 0;
pub const E_NOT_READY: ErrorCode = 3;
pub const E_INVALID_ARGUMENT: ErrorCode = 7;
pub const E_ALREADY_IN_USE: ErrorCode = 13;
pub const E_BAD_HANDLE: ErrorCode = 17;
pub const E_NOT_CONNECTED: ErrorCode = 19;
pub const E_INVALID_DATA: ErrorCode = 21;

pub mod spinlock {
    pub struct SpinLock<T>(std::sync::Mutex<T>);
    impl<T> SpinLock<T> {
        pub const fn new(value: T) -> Self {
            Self(std::sync::Mutex::new(value))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SysHandle(u64);
impl SysHandle {
    pub const NONE: Self = Self(0);
    pub const SELF: Self = Self(u64::MAX);
    pub const fn from_u64(raw: u64) -> Self {
        Self(raw)
    }
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

pub mod sys_mem {
    pub const PAGE_SIZE_SMALL: u64 = 4096;
}
pub mod syscalls {
    pub use super::{SysCpu, SysMem, SysObj, sys_mem};
}

#[repr(C, align(4096))]
struct Page(UnsafeCell<[u8; 4096]>);
type SyscallHook = Box<dyn FnOnce() -> Result<(), ErrorCode>>;

#[derive(Default)]
struct Kernel {
    next_handle: u64,
    handles: BTreeSet<SysHandle>,
    // Refcount raw heap pages so map mutations never invalidate `addr` provenance.
    pages: BTreeMap<u64, (usize, *mut Page)>,
    wait_hook: Option<SyscallHook>,
    wake_hook: Option<SyscallHook>,
}

thread_local! {
    static KERNEL: RefCell<Kernel> = RefCell::new(Kernel::default());
}

pub struct SysMem;
impl SysMem {
    pub const F_READABLE: u32 = 1;
    pub const F_WRITABLE: u32 = 2;
    pub const F_SHARE_SELF: u32 = 4;

    pub fn map2(
        _: SysHandle,
        _: u32,
        _: u64,
        _: u64,
        page_size: u64,
        page_count: u64,
    ) -> Result<(u64, u64), ErrorCode> {
        assert_eq!((page_size, page_count), (sys_mem::PAGE_SIZE_SMALL, 1));
        KERNEL.with_borrow_mut(|k| {
            let ptr = Box::into_raw(Box::new(Page(UnsafeCell::new([0; 4096]))));
            let addr = ptr as u64;
            assert!(k.pages.insert(addr, (2, ptr)).is_none());
            Ok((addr, addr))
        })
    }

    pub fn unmap(_: SysHandle, _: u32, _: u64, address: u64) -> Result<(), ErrorCode> {
        KERNEL.with_borrow_mut(|k| {
            let entry = k.pages.get_mut(&address).expect("unknown page");
            entry.0 -= 1;
            if entry.0 == 0 {
                let (_, ptr) = k.pages.remove(&address).unwrap();
                unsafe { drop(Box::from_raw(ptr)) };
            }
        });
        Ok(())
    }
}

pub struct SysObj;
impl SysObj {
    pub fn create_ipc_pair(
        _: SysHandle,
        _: SysHandle,
        _: u32,
    ) -> Result<(SysHandle, SysHandle), ErrorCode> {
        KERNEL.with_borrow_mut(|k| {
            k.next_handle += 2;
            let (h1, h2) = (SysHandle(k.next_handle - 1), SysHandle(k.next_handle));
            assert!(k.handles.insert(h1) && k.handles.insert(h2));
            Ok((h1, h2))
        })
    }
    pub fn put(h: SysHandle) -> Result<(), ErrorCode> {
        KERNEL.with_borrow_mut(|k| assert!(k.handles.remove(&h)));
        Ok(())
    }
    pub fn put_remote(_: SysHandle, h: SysHandle) -> Result<(), ErrorCode> {
        Self::put(h)
    }
}

pub struct SysCpu;
impl SysCpu {
    pub fn wait(
        _: &mut [SysHandle],
        _: SysHandle,
        _: SysHandle,
        _: Option<std::time::Instant>,
    ) -> Result<(), ErrorCode> {
        KERNEL
            .with_borrow_mut(|k| k.wait_hook.take())
            .map_or(Ok(()), |hook| hook())
    }
    pub fn wake(_: SysHandle) -> Result<(), ErrorCode> {
        KERNEL
            .with_borrow_mut(|k| k.wake_hook.take())
            .map_or(Ok(()), |hook| hook())
    }
}

#[allow(dead_code)]
#[path = "../src/ipc/stdio_pipe.rs"]
mod stdio_pipe;
use stdio_pipe::{CtrlCAction, StdioPipe, make_pair};

fn atomic_usize(addr: usize, offset: usize) -> &'static AtomicUsize {
    unsafe { &*((addr + offset) as *const AtomicUsize) }
}
fn atomic_u64(addr: usize, offset: usize) -> &'static AtomicU64 {
    unsafe { &*((addr + offset) as *const AtomicU64) }
}
fn pair() -> (StdioPipe, StdioPipe, usize, usize) {
    let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
    let (addr, ring_len) = (rx.buf_addr, rx.buf_size >> 1);
    unsafe {
        (
            StdioPipe::new_reader(rx),
            StdioPipe::new_writer(tx),
            addr,
            ring_len,
        )
    }
}
fn on_wait(hook: impl FnOnce() -> Result<(), ErrorCode> + 'static) {
    KERNEL.with_borrow_mut(|k| k.wait_hook = Some(Box::new(hook)));
}
fn on_wake(hook: impl FnOnce() -> Result<(), ErrorCode> + 'static) {
    KERNEL.with_borrow_mut(|k| k.wake_hook = Some(Box::new(hook)));
}

#[test]
fn writer_and_reader_reject_corrupt_counters_without_panicking() {
    // Writer: reader_counter > writer_counter and usize::MAX latch E_INVALID_DATA permanently.
    for bad_reader in [1, usize::MAX] {
        let (_r, w, addr, _) = pair();
        atomic_usize(addr, 0).store(bad_reader, Ordering::SeqCst);
        assert!(w.can_write());
        assert_eq!(w.write(b"abc"), Err(E_INVALID_DATA));
        atomic_usize(addr, 0).store(0, Ordering::SeqCst);
        atomic_usize(addr, 32).store(1, Ordering::SeqCst); // reader_closing cannot mask
        assert_eq!(w.write(b"abc"), Err(E_INVALID_DATA));
        assert_eq!(w.nonblocking_write(b"abc"), Err(E_INVALID_DATA));
        assert_eq!(w.flush(), Err(E_INVALID_DATA));
        assert_eq!(w.flush_nonblocking(), Err(E_INVALID_DATA));
        assert_eq!(w.take_unread(), Err(E_INVALID_DATA));
        assert_eq!(w.peer_bytes_read(), Err(E_INVALID_DATA));
        assert_eq!(w.total_written(), 0);
    }

    // Writer: rewound reader_counter, forged writer_counter, mid-flush, and failed_write/unwrite.
    let (r, w, addr, _) = pair();
    assert_eq!(w.write(b"abcdef"), Ok(6));
    assert_eq!(r.nonblocking_read(&mut [0; 4]), Ok(4));
    assert_eq!(w.peer_bytes_read(), Ok(4));
    atomic_usize(addr, 0).store(1, Ordering::SeqCst);
    assert_eq!(w.nonblocking_write(b"x"), Err(E_INVALID_DATA));
    assert_eq!(w.take_unread(), Err(E_INVALID_DATA));

    let (_r, w, addr, _) = pair();
    atomic_usize(addr, 64).store(16, Ordering::SeqCst);
    assert_eq!(w.flush(), Err(E_INVALID_DATA));
    assert_eq!(w.total_written(), 0);

    let (_r, w, addr, _) = pair();
    assert_eq!(w.write(b"abcd"), Ok(4));
    on_wait(move || {
        atomic_usize(addr, 0).store(usize::MAX, Ordering::SeqCst);
        Ok(())
    });
    assert_eq!(w.flush(), Err(E_INVALID_DATA));

    let (_r, w, addr, _) = pair();
    on_wake(move || {
        atomic_usize(addr, 0).store(100, Ordering::SeqCst);
        Err(E_BAD_HANDLE)
    });
    assert_eq!(w.write(b"abcd"), Err(E_INVALID_DATA));
    assert_eq!(w.total_written(), 4);

    // Reader: > work_buf_len, usize::MAX, reader_counter > writer_counter with 4 KiB read buf.
    let mut big_buf = [0u8; 4096];
    for (bad_r, bad_w) in [(0, 2049), (0, usize::MAX), (10, 0), (10, 9)] {
        let (r, _w, addr, _) = pair();
        atomic_usize(addr, 0).store(bad_r, Ordering::SeqCst);
        atomic_usize(addr, 64).store(bad_w, Ordering::SeqCst);
        assert!(r.can_read());
        assert_eq!(r.peer_bytes_written(), 0);
        assert_eq!(r.nonblocking_peek(&mut big_buf), Err(E_INVALID_DATA));
        assert_eq!(r.read(&mut big_buf), Err(E_INVALID_DATA));
        atomic_usize(addr, 0).store(0, Ordering::SeqCst);
        atomic_usize(addr, 64).store(0, Ordering::SeqCst);
        atomic_usize(addr, 24).store(1, Ordering::SeqCst); // writer_closed cannot mask
        assert_eq!(r.nonblocking_read(&mut big_buf), Err(E_INVALID_DATA));
        assert_eq!(r.total_read(), 0);
    }

    // Reader: rewound writer_counter, mid-wait corruption, and bad initial version/counters.
    let (r, w, addr, _) = pair();
    assert_eq!(w.write(b"abcdef"), Ok(6));
    assert_eq!(r.nonblocking_peek(&mut [0u8; 4]), Ok(4));
    atomic_usize(addr, 64).store(3, Ordering::SeqCst);
    assert_eq!(r.nonblocking_read(&mut big_buf), Err(E_INVALID_DATA));

    let (r, _w, addr, ring_len) = pair();
    on_wait(move || {
        atomic_usize(addr, 64).store(ring_len + 5, Ordering::SeqCst);
        Err(E_BAD_HANDLE)
    });
    assert_eq!(r.read(&mut big_buf), Err(E_INVALID_DATA));

    for bad_version in [true, false] {
        let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
        if bad_version {
            atomic_u64(rx.buf_addr, 16).store(1, Ordering::SeqCst);
        } else {
            atomic_usize(rx.buf_addr, 0).store(5, Ordering::SeqCst);
            atomic_usize(rx.buf_addr, 64).store(2, Ordering::SeqCst);
        }
        let (r, w) = unsafe { (StdioPipe::new_reader(rx), StdioPipe::new_writer(tx)) };
        assert_eq!(r.nonblocking_read(&mut big_buf), Err(E_INVALID_DATA));
        assert_eq!(w.nonblocking_write(b"a"), Err(E_INVALID_DATA));
    }
}

#[test]
fn peer_progress_during_continuous_drain_and_refill() {
    use std::rc::Rc;

    for start in [0, usize::MAX - 4096] {
        let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
        let len = rx.buf_size >> 1;
        atomic_usize(rx.buf_addr, 0).store(start, Ordering::SeqCst);
        atomic_usize(rx.buf_addr, 64).store(start, Ordering::SeqCst);
        let r = Rc::new(unsafe { StdioPipe::new_reader(rx) });
        let w = Rc::new(unsafe { StdioPipe::new_writer(tx) });
        let mut buf = vec![1; len];
        assert_eq!(w.write(&buf), Ok(len));
        let before = w.total_written();

        // Let the reader overtake even the sampled writer before the next load.
        let (reader, writer) = (r.clone(), w.clone());
        AFTER_LOAD.set(Some(Box::new(move || {
            for _ in 0..2 {
                assert_eq!(reader.nonblocking_read(&mut buf), Ok(len));
                assert_eq!(writer.nonblocking_write(&buf), Ok(len));
            }
        })));
        let sampled = r.peer_bytes_written();
        AFTER_LOAD.set(None);
        let after = w.total_written();
        assert_ne!(after, before, "the pipe must advance during the sample");
        let delta = sampled.wrapping_sub(before);
        assert_eq!(delta % len, 0);
        assert!(delta <= after.wrapping_sub(before));
    }
}

#[test]
fn wraparound_unwrite_counters_and_ctrl_c_saturation() {
    let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
    let start = usize::MAX - 3;
    atomic_usize(rx.buf_addr, 0).store(start, Ordering::SeqCst);
    atomic_usize(rx.buf_addr, 64).store(start, Ordering::SeqCst);
    let (r, w) = unsafe { (StdioPipe::new_reader(rx), StdioPipe::new_writer(tx)) };
    assert!(w.can_write() && !r.can_read() && w.peer_bytes_written() == 0);
    assert_eq!(w.write(b"abcdefgh"), Ok(8));
    assert!(r.can_read() && r.peer_bytes_written() == start.wrapping_add(8));
    let mut part = [0u8; 5];
    assert_eq!(r.read(&mut part), Ok(5));
    assert_eq!(&part, b"abcde");
    assert_eq!(w.peer_bytes_read(), Ok(start.wrapping_add(5)));
    assert_eq!(w.take_unread(), Ok(b"fgh".to_vec()));
    assert_eq!(w.flush(), Ok(()));

    // Legitimate failed_write / unwrite on departed reader (partial and zero consumed).
    let (r, w, _, _) = pair();
    on_wake(move || {
        assert_eq!(r.nonblocking_read(&mut [0u8; 2]), Ok(2));
        Err(E_BAD_HANDLE)
    });
    assert_eq!(w.write(b"abcdef"), Ok(2));
    assert_eq!(w.total_written(), 2);
    assert_eq!(w.flush(), Ok(()));

    let (_r, w, _, _) = pair();
    on_wake(|| Err(E_BAD_HANDLE));
    assert_eq!(w.write(b"abcdef"), Err(E_BAD_HANDLE));
    assert_eq!(w.total_written(), 0);

    // Concurrent live reads/writes must not make peer_bytes_written falsely report 0.
    let (r, w, _, ring_len) = pair();
    assert_eq!(w.write(&vec![b'x'; ring_len]), Ok(ring_len));
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..64 {
                while w.nonblocking_write(&[b'y'; 256]) == Err(E_NOT_READY) {
                    std::thread::yield_now();
                }
            }
            done.store(true, Ordering::Release);
        });
        s.spawn(|| {
            let mut buf = [0u8; 256];
            while !done.load(Ordering::Acquire) || r.can_read() {
                let _ = r.nonblocking_read(&mut buf);
                std::thread::yield_now();
            }
        });
        while !done.load(Ordering::Acquire) {
            assert!(r.peer_bytes_written() >= ring_len);
        }
    });

    // Saturated Ctrl+C handler sequence and forward-event count return E_INVALID_DATA.
    let (r, w, addr, _) = pair();
    assert_eq!(r.ctrl_c_register_handler(), Ok(0));
    atomic_u64(addr, 48).store(u64::MAX, Ordering::SeqCst);
    assert_eq!(w.ctrl_c_raise(), Err(E_INVALID_DATA));
    assert_eq!(w.ctrl_c_scan(b"a\x03", |_| {}), Err(E_INVALID_DATA));

    let (r, w, addr, _) = pair();
    let route = r.ctrl_c_install_forward().unwrap();
    assert_eq!(r.ctrl_c_install_forward(), Err(E_ALREADY_IN_USE));
    let sat = atomic_u64(addr, 40).load(Ordering::SeqCst) | (!0u64 << 33);
    atomic_u64(addr, 40).store(sat, Ordering::SeqCst);
    assert_eq!(w.ctrl_c_raise(), Err(E_INVALID_DATA));
    assert_eq!(r.ctrl_c_clear_forward(route), Ok(true));
    assert_eq!(w.ctrl_c_raise(), Ok(CtrlCAction::Default));
}
