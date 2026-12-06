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
