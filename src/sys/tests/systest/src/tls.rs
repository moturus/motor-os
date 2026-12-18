use std::cell::RefCell;
use std::sync::atomic::*;
use std::time::Duration;

static TLS_COUNTER: AtomicU32 = AtomicU32::new(0);
static TLS_EXIT: AtomicBool = AtomicBool::new(false);

struct TlsTester {
    val: u64,
}

impl Drop for TlsTester {
    fn drop(&mut self) {
        TLS_COUNTER.fetch_sub(1, Ordering::Release);
    }
}

impl TlsTester {
    fn new() -> Self {
        TLS_COUNTER.fetch_add(1, Ordering::Release);
        Self { val: 0 }
    }

    fn wait(&self) {
        while !TLS_EXIT.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::new(0, 1000));
        }
    }
}

thread_local! {
    static TLS_TESTER : RefCell<TlsTester> = RefCell::new(TlsTester::new());
}

pub fn test_tls() {
    assert_eq!(0, TLS_COUNTER.load(Ordering::Acquire));
    TLS_EXIT.store(false, Ordering::Release);

    let thread_fn = || {
        TLS_TESTER.with_borrow_mut(|v| {
            v.val = 1;
            v.wait();
        });
    };

    let t1 = std::thread::spawn(thread_fn);
    let t2 = std::thread::spawn(thread_fn);
    let t3 = std::thread::spawn(thread_fn);

    while TLS_COUNTER.load(Ordering::Relaxed) != 3 {
        std::thread::sleep(Duration::new(0, 1000));
    }

    TLS_EXIT.store(true, Ordering::Relaxed);
    t1.join().unwrap();
    t2.join().unwrap();
    t3.join().unwrap();

    assert_eq!(0, TLS_COUNTER.load(Ordering::Acquire));
    println!("test_tls PASS");
}

// From https://github.com/rust-lang/rust/issues/74875.
struct TlsJoiner {
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TlsJoiner {
    fn new() -> Self {
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
        });

        Self {
            thread: Some(thread),
        }
    }
}

impl Drop for TlsJoiner {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

pub fn test_tls_join() {
    thread_local!(
        static R: TlsJoiner = TlsJoiner::new();
    );

    std::thread::spawn(|| {
        R.with(|_| {});
    })
    .join()
    .unwrap();

    println!("test_tls_join PASS");
}

// Thread-exit destructors follow POSIX, as std's cleanup guard relies on: a
// value of 1 reaches its destructor, a destructor may set its own key again
// for a later round, and keys without a destructor stay readable meanwhile.
static EXIT_DTOR_SEEN: AtomicU32 = AtomicU32::new(0);
static PLAIN_KEY: AtomicUsize = AtomicUsize::new(0);
static DEFER_KEY: AtomicUsize = AtomicUsize::new(0);
static MARKER: u8 = 0;

unsafe extern "C" fn defer_dtor(value: *mut u8) {
    let plain = unsafe { moto_rt::tls::get(PLAIN_KEY.load(Ordering::Relaxed)) };
    let seen = match value.addr() {
        1 => {
            let again = std::ptr::without_provenance_mut(2);
            unsafe { moto_rt::tls::set(DEFER_KEY.load(Ordering::Relaxed), again) };
            1
        }
        2 => 2,
        _ => 4,
    };
    let seen = if std::ptr::eq(plain, &MARKER) {
        seen
    } else {
        8
    };
    EXIT_DTOR_SEEN.fetch_or(seen, Ordering::AcqRel);
}

pub fn test_tls_exit_dtors() {
    let plain = moto_rt::tls::create(None);
    let defer = moto_rt::tls::create(Some(defer_dtor));
    PLAIN_KEY.store(plain, Ordering::Relaxed);
    DEFER_KEY.store(defer, Ordering::Relaxed);
    EXIT_DTOR_SEEN.store(0, Ordering::Relaxed);

    std::thread::spawn(move || unsafe {
        moto_rt::tls::set(plain, (&raw const MARKER).cast_mut());
        moto_rt::tls::set(defer, std::ptr::without_provenance_mut(1));
    })
    .join()
    .unwrap();

    // Both rounds ran, and each still read the destructor-less value.
    assert_eq!(EXIT_DTOR_SEEN.load(Ordering::Acquire), 1 | 2);
    unsafe {
        moto_rt::tls::destroy(plain);
        moto_rt::tls::destroy(defer);
    }
    println!("test_tls_exit_dtors PASS");
}

// Destructors that set their own key again, to the value they were called
// with or to another, each get one call a round: neither waits for the other
// to finish.
static FAIR_EVENTS: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static FAIR_OLD_KEY: AtomicUsize = AtomicUsize::new(0);
static FAIR_YOUNG_KEY: AtomicUsize = AtomicUsize::new(0);
static FAIR_OLD_CALLS: AtomicU32 = AtomicU32::new(0);
static FAIR_YOUNG_CALLS: AtomicU32 = AtomicU32::new(0);

unsafe extern "C" fn fair_old_dtor(value: *mut u8) {
    FAIR_EVENTS.lock().unwrap().push('o');
    // Done one round after the younger key is.
    if FAIR_OLD_CALLS.fetch_add(1, Ordering::Relaxed) < 3 {
        unsafe { moto_rt::tls::set(FAIR_OLD_KEY.load(Ordering::Relaxed), value) };
    }
}

unsafe extern "C" fn fair_young_dtor(value: *mut u8) {
    FAIR_EVENTS.lock().unwrap().push('y');
    if FAIR_YOUNG_CALLS.fetch_add(1, Ordering::Relaxed) < 2 {
        unsafe { moto_rt::tls::set(FAIR_YOUNG_KEY.load(Ordering::Relaxed), value) };
    }
}

pub fn test_tls_exit_fair_rounds() {
    let old = moto_rt::tls::create(Some(fair_old_dtor));
    let young = moto_rt::tls::create(Some(fair_young_dtor));
    FAIR_OLD_KEY.store(old, Ordering::Relaxed);
    FAIR_YOUNG_KEY.store(young, Ordering::Relaxed);
    FAIR_OLD_CALLS.store(0, Ordering::Relaxed);
    FAIR_YOUNG_CALLS.store(0, Ordering::Relaxed);
    FAIR_EVENTS.lock().unwrap().clear();

    std::thread::spawn(move || unsafe {
        moto_rt::tls::set(old, std::ptr::without_provenance_mut(1));
        moto_rt::tls::set(young, std::ptr::without_provenance_mut(1));
    })
    .join()
    .unwrap();

    assert_eq!(FAIR_EVENTS.lock().unwrap().as_str(), "oyoyoyo");
    unsafe {
        moto_rt::tls::destroy(old);
        moto_rt::tls::destroy(young);
    }
    println!("test_tls_exit_fair_rounds PASS");
}

// libc names one of a thread's keys in key 0, which is never created. That
// key's destructor is left out of the rounds: its turn comes when they have
// nothing left to do, and again after the rounds that follow whatever it
// leaves behind.
static LAST_EVENTS: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static LAST_KEY: AtomicUsize = AtomicUsize::new(0);
static LAST_ROUND_KEY: AtomicUsize = AtomicUsize::new(0);
static LAST_CALLS: AtomicU32 = AtomicU32::new(0);
static LAST_ROUND_CALLS: AtomicU32 = AtomicU32::new(0);

fn last_event(event: char) {
    // The destructor-less key stays readable through all of it.
    let plain = unsafe { moto_rt::tls::get(PLAIN_KEY.load(Ordering::Relaxed)) };
    let event = if std::ptr::eq(plain, &MARKER) {
        event
    } else {
        '!'
    };
    LAST_EVENTS.lock().unwrap().push(event);
}

unsafe extern "C" fn last_dtor(value: *mut u8) {
    last_event('l');
    if LAST_CALLS.fetch_add(1, Ordering::Relaxed) == 0 {
        // Leaves work for the rounds, and asks for another turn after them.
        unsafe {
            moto_rt::tls::set(LAST_ROUND_KEY.load(Ordering::Relaxed), value);
            moto_rt::tls::set(LAST_KEY.load(Ordering::Relaxed), value);
        }
    }
}

unsafe extern "C" fn last_round_dtor(value: *mut u8) {
    last_event('r');
    // Three rounds before the last key's first turn, one before its second.
    if LAST_ROUND_CALLS.fetch_add(1, Ordering::Relaxed) < 2 {
        unsafe { moto_rt::tls::set(LAST_ROUND_KEY.load(Ordering::Relaxed), value) };
    }
}

pub fn test_tls_exit_last_key() {
    let plain = moto_rt::tls::create(None);
    // Older than the key that takes rounds: its place is not a matter of age.
    let last = moto_rt::tls::create(Some(last_dtor));
    let round = moto_rt::tls::create(Some(last_round_dtor));
    PLAIN_KEY.store(plain, Ordering::Relaxed);
    LAST_KEY.store(last, Ordering::Relaxed);
    LAST_ROUND_KEY.store(round, Ordering::Relaxed);
    LAST_CALLS.store(0, Ordering::Relaxed);
    LAST_ROUND_CALLS.store(0, Ordering::Relaxed);
    LAST_EVENTS.lock().unwrap().clear();

    std::thread::spawn(move || unsafe {
        moto_rt::tls::set(plain, (&raw const MARKER).cast_mut());
        moto_rt::tls::set(0, std::ptr::without_provenance_mut(last));
        moto_rt::tls::set(last, std::ptr::without_provenance_mut(1));
        moto_rt::tls::set(round, std::ptr::without_provenance_mut(1));
    })
    .join()
    .unwrap();

    assert_eq!(LAST_EVENTS.lock().unwrap().as_str(), "rrrlrl");
    unsafe {
        moto_rt::tls::destroy(plain);
        moto_rt::tls::destroy(last);
        moto_rt::tls::destroy(round);
    }
    println!("test_tls_exit_last_key PASS");
}

static SET_DTOR_CALLS: AtomicU32 = AtomicU32::new(0);
static SET_DTOR_VALUE: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn set_dtor(value: *mut u8) {
    SET_DTOR_VALUE.store(value.addr(), Ordering::Relaxed);
    SET_DTOR_CALLS.fetch_add(1, Ordering::Relaxed);
}

pub fn test_tls_set_no_dtor() {
    let key = moto_rt::tls::create(Some(set_dtor));
    SET_DTOR_CALLS.store(0, Ordering::Relaxed);
    SET_DTOR_VALUE.store(0, Ordering::Relaxed);
    std::thread::spawn(move || unsafe {
        // Replacement, including writing the same value, leaves ownership
        // with the caller. Only the final value reaches the exit destructor.
        for value in [2, 3, 3, 0, 0, 4] {
            let ptr = std::ptr::without_provenance_mut(value);
            moto_rt::tls::set(key, ptr);
            assert_eq!(moto_rt::tls::get(key), ptr);
            assert_eq!(SET_DTOR_CALLS.load(Ordering::Relaxed), 0);
        }
    })
    .join()
    .unwrap();
    assert_eq!(SET_DTOR_CALLS.load(Ordering::Relaxed), 1);
    assert_eq!(SET_DTOR_VALUE.load(Ordering::Relaxed), 4);
    unsafe { moto_rt::tls::destroy(key) };
    println!("test_tls_set_no_dtor PASS");
}

static CURRENT_DTOR_CALLS: AtomicU32 = AtomicU32::new(0);

struct CurrentOnDrop(std::thread::ThreadId);

impl Drop for CurrentOnDrop {
    fn drop(&mut self) {
        let current = std::thread::current();
        assert_eq!(current.id(), self.0);
        assert_eq!(current.name(), Some("tls-current-on-drop"));
        CURRENT_DTOR_CALLS.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn test_tls_current_on_drop() {
    thread_local! {
        static FIRST: CurrentOnDrop = CurrentOnDrop(std::thread::current().id());
        static SECOND: CurrentOnDrop = CurrentOnDrop(std::thread::current().id());
    }
    CURRENT_DTOR_CALLS.store(0, Ordering::Relaxed);
    std::thread::Builder::new()
        .name("tls-current-on-drop".into())
        .spawn(|| {
            // The cleanup guard already exists when the first key is created.
            // FIRST's destructor resets RUN to DEFER; SECOND must still be
            // able to access the original current-thread handle afterwards.
            FIRST.with(|_| {});
            SECOND.with(|_| {});
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(CURRENT_DTOR_CALLS.load(Ordering::Relaxed), 2);
    println!("test_tls_current_on_drop PASS");
}

struct ReentrantTlsCtx {
    dtor_keys: [usize; 64],
    plain_keys: [usize; 20],
    plain_values: [usize; 20],
    last_key: usize,
    round1_calls: AtomicU32,
    round2_calls: AtomicU32,
    last_calls: AtomicU32,
}

struct DtorPayload {
    ctx: *const ReentrantTlsCtx,
    key: usize,
    tag: usize,
    round: u32,
}

impl ReentrantTlsCtx {
    // TLS takes *mut u8. These values stay read-only in the parent until join.
    fn plain_ptr(&self, idx: usize) -> *mut u8 {
        (&raw const self.plain_values[idx]).cast_mut().cast()
    }

    fn assert_plain_keys(&self, initialized: usize) {
        for (idx, &key) in self.plain_keys[..initialized].iter().enumerate() {
            let p = unsafe { moto_rt::tls::get(key) };
            assert_eq!(p, self.plain_ptr(idx));
            assert_eq!(unsafe { *p.cast::<usize>() }, idx + 1000);
        }
        for &key in &self.plain_keys[initialized..] {
            assert!(unsafe { moto_rt::tls::get(key) }.is_null());
        }
    }
}

unsafe extern "C" fn reentrant_round_dtor(raw: *mut u8) {
    let mut payload = unsafe { Box::from_raw(raw.cast::<DtorPayload>()) };
    let ctx = unsafe { &*payload.ctx };

    // Own key was cleared before the destructor ran.
    assert!(unsafe { moto_rt::tls::get(payload.key) }.is_null());

    if payload.round == 1 && payload.tag == 0 {
        // Only the first plain key was populated before exit; inserting the
        // remaining 19 here grows the live map and forces B-tree node splits
        // inside `tls::set` during destructor execution.
        ctx.assert_plain_keys(1);
        for (idx, &pkey) in ctx.plain_keys.iter().enumerate().skip(1) {
            unsafe { moto_rt::tls::set(pkey, ctx.plain_ptr(idx)) };
        }
    }
    ctx.assert_plain_keys(ctx.plain_keys.len());

    // Churn the thread's allocator cache (including realloc growth) inside the destructor.
    let mut grown = Vec::new();
    for n in 0..32u64 {
        grown.push(n);
    }
    assert_eq!(grown.len(), 32);
    let mut scratch: Vec<Vec<u64>> = (0..16).map(|n| vec![n as u64; (n % 8) + 1]).collect();
    scratch.retain(|v| v[0] & 1 == 0);
    drop((grown, scratch));

    if payload.round == 1 {
        ctx.round1_calls.fetch_add(1, Ordering::Relaxed);
        let tag = payload.tag;
        if tag < 16 {
            payload.round = 2;
            let raw_again = Box::into_raw(payload).cast::<u8>();
            unsafe { moto_rt::tls::set(ctx.dtor_keys[tag], raw_again) };
        }
    } else {
        assert_eq!(payload.round, 2);
        ctx.round2_calls.fetch_add(1, Ordering::Relaxed);
    }
}

unsafe extern "C" fn reentrant_last_dtor(raw: *mut u8) {
    let payload = unsafe { Box::from_raw(raw.cast::<DtorPayload>()) };
    let ctx = unsafe { &*payload.ctx };
    assert_eq!(payload.tag, 999);
    assert!(unsafe { moto_rt::tls::get(ctx.last_key) }.is_null());
    assert_eq!(ctx.round1_calls.load(Ordering::Relaxed), 32);
    assert_eq!(ctx.round2_calls.load(Ordering::Relaxed), 16);
    ctx.assert_plain_keys(ctx.plain_keys.len());
    ctx.last_calls.fetch_add(1, Ordering::Relaxed);
}

fn current_utcb_tls() -> u64 {
    let fsbase: usize;
    unsafe {
        core::arch::asm!("rdfsbase {}", out(reg) fsbase, options(nostack, preserves_flags));
        let utcb = fsbase as *const moto_sys::UserThreadControlBlock;
        (&raw const (*utcb).tls).read()
    }
}

extern "C" fn reentrant_tls_worker(arg: u64) {
    let ctx = unsafe { &*(arg as usize as *const ReentrantTlsCtx) };

    // A raw runtime thread enters with no ThreadBlock (`tls == 0`), and
    // reading or clearing an unset key must not allocate one.
    assert_eq!(current_utcb_tls(), 0);
    assert!(unsafe { moto_rt::tls::get(ctx.dtor_keys[0]) }.is_null());
    unsafe { moto_rt::tls::set(ctx.dtor_keys[0], core::ptr::null_mut()) };
    assert_eq!(current_utcb_tls(), 0);

    // Populate 1 plain key + 64 dtor keys (> BTreeMap node capacity 11)
    // starting from `tls == 0` so `set` allocates the ThreadBlock and splits
    // multiple B-tree nodes re-entering the thread's allocator cache. The
    // remaining 19 plain keys are inserted inside the first exit destructor.
    unsafe { moto_rt::tls::set(ctx.plain_keys[0], ctx.plain_ptr(0)) };
    assert_ne!(current_utcb_tls(), 0);

    let mut payloads = [core::ptr::null_mut::<DtorPayload>(); 64];
    for (idx, &key) in ctx.dtor_keys.iter().enumerate() {
        let p = Box::into_raw(Box::new(DtorPayload {
            ctx,
            key,
            tag: idx,
            round: 1,
        }));
        payloads[idx] = p;
        unsafe { moto_rt::tls::set(key, p.cast::<u8>()) };
    }

    // Verify provenance-preserving round-trip reads and writes across all 64 keys.
    for (idx, &key) in ctx.dtor_keys.iter().enumerate() {
        let got = unsafe { moto_rt::tls::get(key) }.cast::<DtorPayload>();
        assert_eq!(got, payloads[idx]);
        assert_eq!(unsafe { (*got).tag }, idx);
    }

    // Remove 32 keys via `set(..., null)` to force B-tree node merges and
    // deallocations while holding the TLS map borrow, freeing their payloads.
    for idx in 32..64 {
        unsafe {
            moto_rt::tls::set(ctx.dtor_keys[idx], core::ptr::null_mut());
            assert!(moto_rt::tls::get(ctx.dtor_keys[idx]).is_null());
            drop(Box::from_raw(payloads[idx]));
        }
    }
    assert_eq!(ctx.round1_calls.load(Ordering::Relaxed), 0);

    // Register LAST_KEY_SLOT (0) and leave 32 dtor keys + 1 plain key live;
    // the first destructor adds the other 19 plain keys (splitting B-tree
    // nodes), later rounds merge nodes, and final teardown drops a multi-node
    // map after detaching `tls` and releasing the thread cache.
    let last_payload = Box::into_raw(Box::new(DtorPayload {
        ctx,
        key: ctx.last_key,
        tag: 999,
        round: 1,
    }));
    unsafe {
        moto_rt::tls::set(0, std::ptr::without_provenance_mut(ctx.last_key));
        moto_rt::tls::set(ctx.last_key, last_payload.cast::<u8>());
    }
}

pub fn test_tls_reentrant_alloc_and_dtors() {
    let ctx = ReentrantTlsCtx {
        dtor_keys: core::array::from_fn(|_| moto_rt::tls::create(Some(reentrant_round_dtor))),
        plain_keys: core::array::from_fn(|_| moto_rt::tls::create(None)),
        plain_values: core::array::from_fn(|idx| idx + 1000),
        last_key: moto_rt::tls::create(Some(reentrant_last_dtor)),
        round1_calls: AtomicU32::new(0),
        round2_calls: AtomicU32::new(0),
        last_calls: AtomicU32::new(0),
    };

    let handle = moto_rt::thread::spawn(
        reentrant_tls_worker,
        256 * 1024,
        (&raw const ctx) as usize as u64,
    )
    .unwrap();
    moto_rt::thread::join(handle).unwrap();

    assert_eq!(ctx.round1_calls.load(Ordering::Acquire), 32);
    assert_eq!(ctx.round2_calls.load(Ordering::Acquire), 16);
    assert_eq!(ctx.last_calls.load(Ordering::Acquire), 1);

    unsafe {
        for key in ctx.dtor_keys.into_iter().chain(ctx.plain_keys) {
            moto_rt::tls::destroy(key);
        }
        moto_rt::tls::destroy(ctx.last_key);
    }
    println!("test_tls_reentrant_alloc_and_dtors PASS");
}
