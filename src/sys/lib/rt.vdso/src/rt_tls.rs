use alloc::collections::BTreeMap;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::RefCell;
use core::sync::atomic::*;
use moto_rt::spinlock::SpinLock;
use moto_rt::tls::Key;

pub type Dtor = unsafe extern "C" fn(*mut u8);

static NEXT_KEY: AtomicUsize = AtomicUsize::new(1); // Rust does not accept zeroes.
static KEYS: SpinLock<BTreeMap<Key, Option<Dtor>>> = SpinLock::new(BTreeMap::new());

/// Never created, so free for libc to say which of a thread's keys comes
/// last: the thread stores that key's number here. See `on_thread_exiting`.
const LAST_KEY_SLOT: Key = 0;

type PerThreadMap = BTreeMap<Key, *mut u8>;

/// What a thread keeps in the `tls` word of its control block: its TLS
/// values and its allocator cache. Created on the thread's first
/// allocation or TLS write, released when the thread exits through the
/// runtime's trampoline. Threads that never exit keep theirs.
///
/// `BTreeMap` edits allocate and free through `CachedAlloc`, re-entering
/// `cache` on the same thread, so both fields use interior mutability and
/// `ThreadBlock` is never accessed through `&mut` or `'static` references.
struct ThreadBlock {
    map: RefCell<PerThreadMap>,
    cache: frusa::Cache4K,
}

#[inline(always)]
fn utcb() -> *mut moto_sys::UserThreadControlBlock {
    let fsbase: usize;
    // SAFETY: The kernel sets FS.base to this thread's pinned UTCB before
    // entering userspace, and userspace never modifies FS.base.
    unsafe {
        core::arch::asm!("rdfsbase {}", out(reg) fsbase, options(nostack, preserves_flags));
    }
    debug_assert_ne!(fsbase, 0);
    fsbase as *mut moto_sys::UserThreadControlBlock
}

#[inline(always)]
fn read_block(tcb: *mut moto_sys::UserThreadControlBlock) -> *mut ThreadBlock {
    let tls = unsafe { (&raw const (*tcb).tls).read() } as usize;
    core::ptr::with_exposed_provenance_mut(tls)
}

#[cold]
fn try_init_block(tcb: *mut moto_sys::UserThreadControlBlock) -> *mut ThreadBlock {
    // Allocate the block itself from the shared path, never through the
    // cache it is about to hold.
    let block =
        unsafe { super::rt_alloc::FRUSA.alloc(Layout::new::<ThreadBlock>()) as *mut ThreadBlock };
    if block.is_null() {
        return core::ptr::null_mut();
    }
    unsafe {
        block.write(ThreadBlock {
            map: RefCell::new(PerThreadMap::new()),
            cache: frusa::Cache4K::new(),
        });
        (&raw mut (*tcb).tls).write(block.expose_provenance() as u64);
    }
    block
}

#[inline(always)]
fn get_or_init_block(tcb: *mut moto_sys::UserThreadControlBlock) -> *mut ThreadBlock {
    let block = read_block(tcb);
    if block.is_null() {
        try_init_block(tcb)
    } else {
        block
    }
}

/// Allocations and resizes create the cache on first use and fall back to the
/// shared allocator on OOM. Frees must never create a block, even during exit.
#[inline(always)]
pub(crate) fn with_thread_cache<const CREATE: bool, R>(
    f: impl FnOnce(Option<&frusa::Cache4K>) -> R,
) -> R {
    let tcb = utcb();
    let block = if CREATE {
        get_or_init_block(tcb)
    } else {
        read_block(tcb)
    };
    if block.is_null() {
        return f(None);
    }
    let cache = unsafe { &(*block).cache };
    let cpu = unsafe { (*tcb).current_cpu.load(Ordering::Relaxed) };
    cache.set_shard(cpu);
    f(Some(cache))
}

/// Runtime impl of ```fn create(dtor: Option<unsafe extern "C" fn(*mut u8)>) -> Key```
pub unsafe extern "C" fn create(dtor: u64) -> Key {
    let key = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
    if dtor == 0 {
        KEYS.lock().insert(key, None);
    } else {
        #[allow(clippy::missing_transmute_annotations)]
        KEYS.lock()
            .insert(key, Some(unsafe { core::mem::transmute(dtor) }));
    }
    key
}

/// Runtime impl of ```fn set(key: Key, value: *mut u8)```
pub unsafe extern "C" fn set(key: Key, value: *mut u8) {
    let tcb = utcb();
    let block = if value.is_null() {
        let block = read_block(tcb);
        if block.is_null() {
            return;
        }
        block
    } else {
        let block = get_or_init_block(tcb);
        assert!(!block.is_null(), "out of memory creating a thread block");
        block
    };

    // Like pthread_setspecific, replacement does not run a destructor. In
    // particular, std resets its cleanup guard from RUN to DEFER here.
    let mut map = unsafe { &(*block).map }.borrow_mut();
    if value.is_null() {
        map.remove(&key);
    } else {
        map.insert(key, value);
    }
}

/// Runtime impl of ```fn get(key: Key) -> *mut u8```
pub unsafe extern "C" fn get(key: Key) -> *mut u8 {
    let block = read_block(utcb());
    if block.is_null() {
        return core::ptr::null_mut();
    }
    unsafe { &(*block).map }
        .borrow()
        .get(&key)
        .copied()
        .unwrap_or(core::ptr::null_mut())
}

/// Runtime impl of ```fn destroy(key: Key)```
pub unsafe extern "C" fn destroy(key: Key) {
    KEYS.lock().remove(&key);
}

/// The first key after `after` that has both a value and a destructor. The
/// thread's last key is left out: it waits for the rounds to finish.
fn next_with_dtor(map: &PerThreadMap, after: Option<Key>) -> Option<(Key, Dtor)> {
    use core::ops::Bound::{Excluded, Unbounded};
    // Threads that only used the allocator can exit without taking KEYS.
    if map.is_empty() {
        return None;
    }
    let last = map.get(&LAST_KEY_SLOT).map(|ptr| ptr.addr());
    let lower = after.map_or(Unbounded, Excluded);
    let keys = KEYS.lock();
    map.range((lower, Unbounded))
        .filter(|(key, _)| Some(**key) != last)
        .find_map(|(key, _)| match keys.get(key) {
            Some(Some(dtor)) => Some((*key, *dtor)),
            _ => None,
        })
}

/// One POSIX destructor round, in key order. As in POSIX, a value is taken
/// out before its destructor runs, so its key reads as null meanwhile, and
/// keys without a destructor keep their values for the destructors that
/// read them (std's current-thread handle). Returns whether any ran.
fn run_dtor_round(map_cell: &RefCell<PerThreadMap>) -> bool {
    let mut ran = false;
    let mut after = None;
    // Borrowed anew each step and never across a destructor, which can reach
    // this map itself through `set` and `get`.
    loop {
        let Some((key, dtor)) = next_with_dtor(&map_cell.borrow(), after) else {
            break;
        };
        after = Some(key);
        let Some(value) = map_cell.borrow_mut().remove(&key) else {
            continue;
        };
        unsafe { dtor(value) };
        ran = true;
    }
    ran
}

/// The turn of the thread's last key, once the rounds have nothing left to
/// do: its value is taken out and its destructor runs. Returns whether it ran.
fn run_last_dtor(map_cell: &RefCell<PerThreadMap>) -> bool {
    let Some(key) = map_cell.borrow().get(&LAST_KEY_SLOT).map(|ptr| ptr.addr()) else {
        return false;
    };
    // Looked up in a statement of its own: the destructor can take KEYS.
    let dtor = KEYS.lock().get(&key).copied().flatten();
    let Some(dtor) = dtor else {
        return false;
    };
    let Some(value) = map_cell.borrow_mut().remove(&key) else {
        return false;
    };
    unsafe { dtor(value) };
    true
}

/// # Safety
/// Only the exiting thread may tear down its block, with no outstanding
/// borrows of the map or cache. Destructors must not re-enter teardown.
pub(super) unsafe fn on_thread_exiting() {
    let tcb = utcb();
    let block = read_block(tcb);
    if block.is_null() {
        return;
    }
    // Destructors can edit the map, but only this function detaches its block.
    let map_cell = unsafe { &(*block).map };

    // Destructors can set values, their own key's included: std's cleanup
    // guard defers itself to a later round, and runs only in a round where no
    // other destructor of its runtime ran. Every non-null value is passed
    // on: 1 is that guard's "defer" state, not a sentinel.
    //
    // libc owns what the other destructors of its thread use: C thread-local
    // storage and the thread's pthread state. It names the key it keeps them
    // under in LAST_KEY_SLOT, and that key's destructor runs only when the
    // rounds are over. If it leaves values behind, or sets its own again, the
    // rounds resume and it gets another turn after them.
    loop {
        while run_dtor_round(map_cell) {}
        if !run_last_dtor(map_cell) {
            break;
        }
    }

    // Detach the thread block before releasing its cache or dropping its map:
    // freeing remaining B-tree nodes then takes FRUSA's shared path and
    // nothing on this thread can observe a half-torn-down block.
    unsafe {
        (&raw mut (*tcb).tls).write(0);
        super::rt_alloc::FRUSA.release_cache(&(*block).cache);
        core::ptr::drop_in_place(block);
        super::rt_alloc::FRUSA.dealloc(block.cast::<u8>(), Layout::new::<ThreadBlock>());
    }
}
