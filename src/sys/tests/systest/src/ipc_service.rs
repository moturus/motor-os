use moto_sdk::ipc::sync::{
    ChannelSize, ClientConnection, LocalServer, RequestHeader, ResponseHeader,
};
use moto_sys::{SysHandle, SysObj};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdout, Command, Stdio};

const CHILD: &str = "ipc-service-child";
const POOL_GROWTH: &str = "ipc-service-pool-growth";
const CHILD_CAPS: u64 = moto_sys::caps::CAP_SPAWN | moto_sys::caps::CAP_INTERACTIVE;

fn listen(url: &str) -> Result<LocalServer, moto_rt::ErrorCode> {
    LocalServer::new(url, ChannelSize::Small, 4, 1)
}

// Connects with an address that is not a mapped page, so mapping fails.
fn connect_unmapped(url: &str) -> Result<SysHandle, moto_rt::ErrorCode> {
    let url = moto_sys::url_encode(url);
    SysObj::get(
        SysHandle::SELF,
        0,
        &format!("shared:url={url};address=0;page_type=small;page_num=1"),
    )
}

pub fn run_command(args: &[String]) -> bool {
    match args.get(1).map(String::as_str) {
        Some("test-ipc-service-ownership") => run_tests(),
        Some("test-get-wake-peer") => test_get_wake_peer(),
        Some("listener-wake-soak") => listener_wake_soak(),
        Some("ipc-service-busy") if args.len() == 3 => {
            assert_eq!(listen(&args[2]).err(), Some(moto_rt::E_INVALID_ARGUMENT));
        }
        Some(CHILD) if args.len() == 3 => run_child(&args[2]),
        Some(POOL_GROWTH) if args.len() == 3 => run_pool_growth(&args[2]),
        _ => return false,
    }
    true
}

fn run_child(url: &str) {
    let mut server = Some(listen(url).unwrap());
    let mut last = SysHandle::NONE;
    let mut duplicate = SysHandle::NONE;
    println!("ready");
    std::io::stdout().flush().unwrap();
    for command in std::io::stdin().lock().lines() {
        match command.unwrap().as_str() {
            "accept" => {
                let server = server.as_mut().unwrap();
                let ready = server.wait(SysHandle::NONE, &[]).unwrap();
                assert_eq!(ready.len(), 1);
                assert!(!server.get_connection(ready[0]).unwrap().have_req());
            }
            command @ ("rpc" | "retry") => {
                let server = server.as_mut().unwrap();
                let mut report_retry = command == "retry";
                // While refills are refused, wait() also returns empty.
                let ready = loop {
                    let ready: Vec<_> = server
                        .wait(SysHandle::NONE, &[])
                        .unwrap()
                        .into_iter()
                        .filter(|handle| server.get_connection(*handle).unwrap().have_req())
                        .collect();
                    if !ready.is_empty() {
                        break ready;
                    }
                    if report_retry {
                        println!("retrying");
                        std::io::stdout().flush().unwrap();
                        report_retry = false;
                    }
                };
                assert_eq!(ready.len(), 1);
                last = ready[0];
                let conn = server.get_connection(last).unwrap();
                assert!(conn.have_req());
                conn.resp::<ResponseHeader>().result = moto_rt::E_OK;
                conn.finish_rpc().unwrap();
            }
            "reap" => assert!(server.as_mut().unwrap().wait(SysHandle::NONE, &[]).is_err()),
            "kick" => {
                let server = server.as_mut().unwrap();
                server.get_connection(last).unwrap().disconnect();
            }
            "duplicate" => duplicate = SysObj::dup(last).unwrap(),
            "close" => drop(server.take().unwrap()),
            "release" => {
                SysObj::put(duplicate).unwrap();
                duplicate = SysHandle::NONE;
            }
            "busy" => assert_eq!(listen(url).err(), Some(moto_rt::E_INVALID_ARGUMENT)),
            "free" => drop(listen(url).unwrap()),
            _ => panic!("unknown IPC service test command"),
        }
        println!("ok");
        std::io::stdout().flush().unwrap();
    }
    assert_eq!(duplicate, SysHandle::NONE);
}

// Grow the pool past the old contiguous allocation boundary.
// A contiguous pool of this many entries fills 64 KiB, and the next insertion
// would double it to 128 KiB. Larger counts leave the kernel heap bloated for
// the rest of the suite: it does not shrink when the listeners are freed.
fn run_pool_growth(url: &str) -> ! {
    let object = format!("shared:url={url};address=4096;page_type=small;page_num=1");
    for _ in 0..8_192 {
        SysObj::create(SysHandle::SELF, 0, &object).unwrap();
    }
    println!("ready");
    SysObj::create(SysHandle::SELF, 0, &object).unwrap();
    println!("grown");
    loop {
        std::thread::park();
    }
}

struct Peer {
    child: Child,
    stdout: BufReader<ChildStdout>,
}

impl Peer {
    fn start(url: &str) -> Self {
        Self::spawn(&[CHILD, url])
    }

    fn spawn(args: &[&str]) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(args)
            .env(
                moto_sys::caps::MOTOR_OS_CAPS_ENV_KEY,
                format!(
                    "0x{:x}",
                    CHILD_CAPS & moto_sys::ProcessStaticPage::get().capabilities
                ),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut peer = Self { child, stdout };
        peer.expect("ready\n");
        peer
    }

    fn expect(&mut self, expected: &str) {
        let mut line = String::new();
        assert_ne!(self.stdout.read_line(&mut line).unwrap(), 0);
        assert_eq!(line, expected);
    }

    fn send(&mut self, command: &str) {
        writeln!(self.child.stdin.as_mut().unwrap(), "{command}").unwrap();
    }

    fn command(&mut self, command: &str) {
        self.send(command);
        self.expect("ok\n");
    }

    fn rpc(&mut self, client: &mut ClientConnection) {
        self.send("rpc");
        client.req::<RequestHeader>().cmd = 1;
        client.do_rpc(None).unwrap();
        assert_eq!(client.resp::<ResponseHeader>().result, moto_rt::E_OK);
        self.expect("ok\n");
    }

    fn stop(mut self) {
        drop(self.child.stdin.take());
        assert_eq!(self.child.wait().unwrap().code(), Some(0));
    }
}

/// A peer can find a new listener, connect to it and wake it before the kernel
/// has given the listener's creator its handle. The creator must still see
/// that wake: its handle counts wakes from before the listener was published.
fn listener_wake_soak() {
    use moto_sys::{SysCpu, SysMem};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ROUNDS: usize = 10_000;
    let url = format!("systest-ipc-wake-race-{}", std::process::id());
    let round = Arc::new(AtomicUsize::new(0));

    // Connects the moment a listener can be found, once a round.
    let client = std::thread::spawn({
        let (url, round) = (url.clone(), round.clone());
        move || {
            let mut conn = ClientConnection::new(ChannelSize::Small).unwrap();
            for current in 0..ROUNDS {
                while conn.connect(&url).is_err() {
                    core::hint::spin_loop();
                }
                while round.load(Ordering::Acquire) == current {
                    core::hint::spin_loop();
                }
                conn.disconnect();
            }
        }
    });

    // The creator's handle goes into the process's handle table, and these
    // threads keep that table busy: the creator then gets its handle later,
    // which gives the peer's wake the time to come first.
    let stop = Arc::new(AtomicUsize::new(0));
    let (ring, doorbell) = SysObj::create_ipc_pair(SysHandle::SELF, SysHandle::SELF, 0).unwrap();
    let hammers: Vec<_> = (0..2)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while stop.load(Ordering::Relaxed) == 0 {
                    SysObj::put(SysObj::dup(ring).unwrap()).unwrap();
                }
            })
        })
        .collect();

    let url = moto_sys::url_encode(&url);
    for current in 0..ROUNDS {
        let page = moto_sys::sys_mem::PAGE_SIZE_SMALL;
        let address = SysMem::map(SysHandle::SELF, 0, u64::MAX, u64::MAX, page, 1).unwrap();
        let listener = SysObj::create(
            SysHandle::SELF,
            0,
            &format!("shared:url={url};address={address};page_type=small;page_num=1"),
        )
        .unwrap();
        let deadline = moto_rt::time::Instant::now() + std::time::Duration::from_secs(10);
        // A late wake of an earlier listener may end a wait without a waker.
        let mut wakers = [SysHandle::NONE];
        while wakers[0] != listener {
            wakers[0] = listener;
            SysCpu::wait(
                &mut wakers,
                SysHandle::NONE,
                SysHandle::NONE,
                Some(deadline),
            )
            .unwrap_or_else(|err| panic!("round {current}: the connect wake was lost ({err})"));
        }
        SysObj::put(listener).unwrap();
        SysMem::unmap(SysHandle::SELF, 0, u64::MAX, address).unwrap();
        round.store(current + 1, Ordering::Release);
    }
    client.join().unwrap();
    stop.store(1, Ordering::Relaxed);
    for hammer in hammers {
        hammer.join().unwrap();
    }
    SysObj::put(ring).unwrap();
    SysObj::put(doorbell).unwrap();
    println!("listener-wake-soak PASS");
}

pub fn run_tests() {
    test_silent_connections();
    let url = format!("systest-ipc-owner-{}", std::process::id());
    let mut peer = Peer::start(&url);
    assert_eq!(listen(&url).err(), Some(moto_rt::E_INVALID_ARGUMENT));
    // Each failed mapping leaves the only listener pooled for the next client.
    for _ in 0..8 {
        assert_eq!(connect_unmapped(&url), Err(moto_rt::E_INVALID_ARGUMENT));
    }
    let mut client = ClientConnection::new(ChannelSize::Small).unwrap();
    assert_eq!(client.handle(), SysHandle::NONE);
    client.connect(&url).unwrap();
    assert_eq!(
        SysObj::get_pid(client.handle()).unwrap(),
        u64::from(peer.child.id())
    );
    assert_eq!(
        SysObj::get_capabilities(client.handle()).unwrap(),
        CHILD_CAPS & moto_sys::ProcessStaticPage::get().capabilities
    );

    // Connecting and a subsequent failed lookup must both retain ownership.
    assert_eq!(listen(&url).err(), Some(moto_rt::E_INVALID_ARGUMENT));
    let mut extra = ClientConnection::new(ChannelSize::Small).unwrap();
    assert_eq!(extra.connect(&url), Err(moto_rt::E_NOT_READY));
    assert_eq!(listen(&url).err(), Some(moto_rt::E_INVALID_ARGUMENT));
    peer.rpc(&mut client);
    peer.rpc(&mut client); // Replenishes the exhausted listener pool.
    extra.connect(&url).unwrap();
    assert_eq!(
        SysObj::get_pid(extra.handle()).unwrap(),
        u64::from(peer.child.id())
    );
    assert_eq!(listen(&url).err(), Some(moto_rt::E_INVALID_ARGUMENT));

    // Closing a client does not release the server's endpoint or name.
    extra.disconnect();
    assert_eq!(extra.handle(), SysHandle::NONE);
    assert_eq!(listen(&url).err(), Some(moto_rt::E_INVALID_ARGUMENT));
    peer.command("duplicate");
    peer.command("close");
    assert_eq!(listen(&url).err(), Some(moto_rt::E_INVALID_ARGUMENT));
    peer.command("release");
    let replacement = listen(&url).unwrap();
    client.disconnect(); // Old client cleanup must not affect the replacement.
    peer.command("busy");
    drop(replacement);
    peer.command("free"); // Closing an unconnected listener also releases its name.
    peer.stop();
    assert_eq!(extra.connect(&url), Err(moto_rt::E_NOT_FOUND));

    // Preserve takeover after death even with an exhausted pool and retained
    // process/client handles. The original pending-listener restart test stays.
    // Unlike Child::kill, kill_pid does not wait for exit cleanup, so the
    // takeover may precede the dead owner's cleanup; both orders must pass.
    let mut peer = Peer::start(&url);
    client.connect(&url).unwrap();
    moto_sys::SysCpu::kill_pid(u64::from(peer.child.id())).unwrap();
    let replacement = listen(&url).unwrap();
    assert_eq!(peer.child.wait().unwrap().code(), Some(-1));
    client.disconnect();
    assert!(
        Command::new(std::env::current_exe().unwrap())
            .args(["ipc-service-busy", &url])
            .status()
            .unwrap()
            .success()
    );
    drop(replacement);
    drop(listen(&url).unwrap());
    println!("test_ipc_service_ownership PASS");

    test_closed_listeners_freed();
    test_closed_endpoints_keep_name();
    test_dup_races_close();
    test_get_wake_peer();
    test_listener_pool_closes();
    test_listener_pool_growth();
}

fn test_silent_connections() {
    let url = format!("systest-ipc-silent-{}", std::process::id());
    let mut server = listen(&url).unwrap();
    let (ring, doorbell) = SysObj::create_ipc_pair(SysHandle::SELF, SysHandle::SELF, 0).unwrap();
    let mut clients = Vec::new();
    for _ in 0..4 {
        let mut client = ClientConnection::new(ChannelSize::Small).unwrap();
        client.connect(&url).unwrap();
        // Connect before the first wait. The listener must deliver the wake
        // even when the peer has not sent a request and stays connected.
        let ready = server.wait(SysHandle::NONE, &[]).unwrap();
        assert_eq!(ready.len(), 1);
        let conn = server.get_connection(ready[0]).unwrap();
        assert!(conn.connected());
        assert!(!conn.have_req());
        clients.push(client);

        // A separate wake lets wait() refill without any RPC or client close.
        moto_sys::SysCpu::wake(ring).unwrap();
        assert_eq!(
            server.wait(SysHandle::NONE, &[doorbell]),
            Ok(vec![doorbell])
        );
    }
    let mut extra = ClientConnection::new(ChannelSize::Small).unwrap();
    assert_eq!(extra.connect(&url), Err(moto_rt::E_NOT_READY));
    drop(clients.pop());
    assert_eq!(server.wait(SysHandle::NONE, &[]).unwrap_err().len(), 1);
    moto_sys::SysCpu::wake(ring).unwrap();
    assert_eq!(
        server.wait(SysHandle::NONE, &[doorbell]),
        Ok(vec![doorbell])
    );
    extra.connect(&url).unwrap();
    SysObj::put(ring).unwrap();
    SysObj::put(doorbell).unwrap();
    println!("test_silent_connections PASS");
}

fn test_listener_pool_growth() {
    let url = format!("systest-ipc-pool-growth-{}", std::process::id());
    let object = format!("shared:url={url};address=4096;page_type=small;page_num=1");
    let mut peer = Peer::spawn(&[POOL_GROWTH, &url]);
    let mut grown = [0_u8; 6];
    peer.stdout.read_exact(&mut grown).unwrap();
    assert_eq!(&grown, b"grown\n");
    moto_sys::SysCpu::kill_pid(u64::from(peer.child.id())).unwrap();
    // Let exit cleanup close the entire pool before taking its name again.
    assert_eq!(peer.child.wait().unwrap().code(), Some(-1));
    drop(peer);
    let replacement = SysObj::create(SysHandle::SELF, 0, &object).unwrap();
    SysObj::put(replacement).unwrap();
    println!("test_listener_pool_growth PASS");
}

fn test_listener_pool_closes() {
    use moto_sys::{SysMem, sys_mem::PAGE_SIZE_SMALL};

    let url = format!("systest-ipc-pool-closes-{}", std::process::id());
    let page = SysMem::map(SysHandle::SELF, 0, u64::MAX, u64::MAX, PAGE_SIZE_SMALL, 1).unwrap();
    let object = format!("shared:url={url};address={page};page_type=small;page_num=1");
    let listeners: Vec<_> = (0..4_096)
        .map(|_| SysObj::create(SysHandle::SELF, 0, &object).unwrap())
        .collect();
    for handle in listeners.iter().step_by(2) {
        SysObj::put(*handle).unwrap();
    }

    let mut client = ClientConnection::new(ChannelSize::Small).unwrap();
    for handle in listeners.into_iter().skip(1).step_by(2) {
        assert_eq!(connect_unmapped(&url), Err(moto_rt::E_INVALID_ARGUMENT));
        client.connect(&url).unwrap();
        assert_eq!(SysObj::is_connected(handle), Ok(true));
        // Closing an accepted endpoint must leave the other listeners alone.
        SysObj::put(handle).unwrap();
        client.disconnect();
    }
    assert_eq!(client.connect(&url), Err(moto_rt::E_NOT_FOUND));
    SysMem::unmap(SysHandle::SELF, 0, u64::MAX, page).unwrap();
    drop(listen(&url).unwrap());
    println!("test_listener_pool_closes PASS");
}

// Closed listeners must not accumulate in the kernel while another endpoint
// keeps the name: each leaked one would hold a few hundred heap bytes.
fn test_closed_listeners_freed() {
    let url = format!("systest-ipc-churn-{}", std::process::id());
    let _holder = listen(&url).unwrap();
    let churn = |count| {
        for _ in 0..count {
            drop(listen(&url).unwrap());
        }
    };
    let heap = || moto_sys::stats::MemoryStats::get().unwrap().heap_total;

    churn(1_000); // Warms up the kernel allocator's caches.
    let before = heap();
    churn(10_000);
    let growth = heap().saturating_sub(before);
    assert!(growth < (1 << 20), "kernel heap grew by {growth} bytes");
    println!("test_closed_listeners_freed PASS (kernel heap grew by {growth} bytes)");
}

// A live server keeps its name while it replaces a closed endpoint, even
// when that endpoint was its last one.
fn test_closed_endpoints_keep_name() {
    let url = format!("systest-ipc-retire-{}", std::process::id());
    let mut client = ClientConnection::new(ChannelSize::Small).unwrap();

    // The only listener connects and drops before the server wakes.
    let mut peer = Peer::start(&url);
    client.connect(&url).unwrap();
    client.disconnect();
    peer.command("reap");
    assert_eq!(listen(&url).err(), Some(moto_rt::E_INVALID_ARGUMENT));
    peer.stop();

    // The server disconnects its only connection before refilling its pool.
    let mut peer = Peer::start(&url);
    client.connect(&url).unwrap();
    peer.rpc(&mut client);
    peer.command("kick");
    assert_eq!(listen(&url).err(), Some(moto_rt::E_INVALID_ARGUMENT));
    client.disconnect();
    peer.stop();
    println!("test_closed_endpoints_keep_name PASS");
}

struct SharedTestPages {
    listener_page: u64,
    client_page: u64,
    listener_url: String,
    client_url: String,
}

impl SharedTestPages {
    fn new(url: &str) -> Self {
        use moto_sys::{SysMem, sys_mem::PAGE_SIZE_SMALL};
        let map = |flags| {
            SysMem::map(
                SysHandle::SELF,
                flags,
                u64::MAX,
                u64::MAX,
                PAGE_SIZE_SMALL,
                1,
            )
            .unwrap()
        };
        let encoded = moto_sys::url_encode(url);
        let shared_url =
            |addr| format!("shared:url={encoded};address={addr};page_type=small;page_num=1");
        let listener_page = map(0);
        let client_page = map(SysMem::F_READABLE | SysMem::F_WRITABLE);
        Self {
            listener_page,
            client_page,
            listener_url: shared_url(listener_page),
            client_url: shared_url(client_page),
        }
    }
}

impl Drop for SharedTestPages {
    fn drop(&mut self) {
        use moto_sys::SysMem;
        SysMem::unmap(SysHandle::SELF, 0, u64::MAX, self.listener_page).unwrap();
        SysMem::unmap(SysHandle::SELF, 0, u64::MAX, self.client_page).unwrap();
    }
}

// Spinning starts both syscalls together; yielding keeps one vCPU moving.
fn wait_for_round(counter: &std::sync::atomic::AtomicUsize, value: usize) {
    let mut spins = 0;
    while counter.load(std::sync::atomic::Ordering::Acquire) != value {
        spins += 1;
        if spins < 10_000 {
            std::hint::spin_loop();
        } else {
            std::thread::yield_now();
        }
    }
}

// Duplicating a listener's only handle while another thread closes it: when
// the duplicate is created, the listener must stay open and connectable.
// Both orders are correct, so the test cannot flake. It runs both orders, but
// the old race window was a few instructions wide and is rarely hit.
fn test_dup_races_close() {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    const ROUNDS: usize = 2_000;
    let pages = SharedTestPages::new(&format!("systest-ipc-dup-{}", std::process::id()));
    let (listener, published, closed) =
        (AtomicU64::new(0), AtomicUsize::new(0), AtomicUsize::new(0));
    let mut duplicated = 0;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for round in 1..=ROUNDS {
                wait_for_round(&published, round);
                SysObj::put(SysHandle::from_u64(listener.load(Ordering::Relaxed))).unwrap();
                closed.store(round, Ordering::Release);
            }
        });
        for round in 1..=ROUNDS {
            let handle = SysObj::create(SysHandle::SELF, 0, &pages.listener_url).unwrap();
            listener.store(handle.as_u64(), Ordering::Relaxed);
            published.store(round, Ordering::Release);
            // Sweeps the timing so that either call can come first or overlap.
            for _ in 0..round % 16 {
                std::hint::spin_loop();
            }
            let dup = SysObj::dup(handle);
            wait_for_round(&closed, round);
            let Ok(dup) = dup else {
                continue;
            };
            duplicated += 1;
            let client = SysObj::get(SysHandle::SELF, 0, &pages.client_url).unwrap();
            SysObj::put(client).unwrap();
            SysObj::put(dup).unwrap();
        }
    });
    drop(pages);
    println!("test_dup_races_close PASS ({duplicated} of {ROUNDS} duplicated)");
}

// K-18: F_WAKE_PEER must reject non-wakeable URLs and wake shared peers before
// handle publication so concurrent sibling closes cannot trip rollback panics.
fn test_get_wake_peer() {
    use moto_rt::{E_BAD_HANDLE, E_INVALID_ARGUMENT, E_NOT_FOUND, E_NOT_READY, E_OK};
    use std::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering};

    const ROUNDS: usize = 1_000;
    let pages = SharedTestPages::new(&format!("systest-ipc-get-wake-{}", std::process::id()));
    let listen = || SysObj::create(SysHandle::SELF, 0, &pages.listener_url).unwrap();
    let connect = |flags| SysObj::get(SysHandle::SELF, flags, &pages.client_url);

    assert_eq!(
        SysObj::get(SysHandle::SELF, 0, "capabilities")
            .unwrap()
            .as_u64(),
        moto_sys::ProcessStaticPage::get().capabilities
    );
    for (parent, url) in [
        (SysHandle::SELF, "capabilities"),
        (SysHandle::KERNEL, "irq_wait:64"),
        (SysHandle::KERNEL, "serial_console:0:0"),
    ] {
        assert_eq!(
            SysObj::get(parent, SysObj::F_WAKE_PEER, url),
            Err(E_INVALID_ARGUMENT)
        );
    }
    assert_eq!(
        SysObj::create(SysHandle::SELF, SysObj::F_WAKE_PEER, &pages.listener_url),
        Err(E_INVALID_ARGUMENT)
    );

    // Extra flags must leave an otherwise usable listener untouched.
    let listener = listen();
    assert_eq!(connect(SysObj::F_WAKE_PEER | 2), Err(E_INVALID_ARGUMENT));
    assert_eq!(SysObj::is_connected(listener), Ok(false));
    SysObj::put(connect(0).unwrap()).unwrap();
    SysObj::put(listener).unwrap();

    let mut closed_by_sibling = 0;
    let mut listener_errors = 0;
    for close_client in [true, false] {
        let target = AtomicU64::new(0);
        let started = AtomicUsize::new(0);
        let done = AtomicUsize::new(usize::MAX);
        let close_status = AtomicU16::new(E_OK);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                done.store(0, Ordering::Release);
                for round in 1..=ROUNDS {
                    wait_for_round(&started, round);
                    let delay = if close_client {
                        (round % 64) * 32
                    } else {
                        (round % 32) * 16
                    };
                    for _ in 0..delay {
                        std::hint::spin_loop();
                    }
                    let result = SysObj::put(SysHandle::from_u64(target.load(Ordering::Relaxed)));
                    close_status.store(result.err().unwrap_or(E_OK), Ordering::Relaxed);
                    done.store(round, Ordering::Release);
                }
            });
            // Finish thread startup before predicting the next handle.
            wait_for_round(&done, 0);
            for round in 1..=ROUNDS {
                let listener = listen();
                let handle = if close_client {
                    listener.as_u64() + 1
                } else {
                    listener.as_u64()
                };
                target.store(handle, Ordering::Relaxed);
                started.store(round, Ordering::Release);
                for _ in 0..round % 16 {
                    std::hint::spin_loop();
                }
                let client = connect(SysObj::F_WAKE_PEER);
                wait_for_round(&done, round);
                let status = close_status.load(Ordering::Relaxed);
                if close_client {
                    // Closing the predicted handle either misses publication
                    // or wins the only successful close.
                    let client = client.unwrap();
                    assert_eq!(client.as_u64(), handle);
                    match status {
                        E_OK => {
                            assert_eq!(SysObj::put(client), Err(E_BAD_HANDLE));
                            closed_by_sibling += 1;
                        }
                        E_BAD_HANDLE => SysObj::put(client).unwrap(),
                        err => panic!("unexpected client close error: {err}"),
                    }
                    SysObj::put(listener).unwrap();
                } else {
                    assert_eq!(status, E_OK);
                    match client {
                        Ok(client) => SysObj::put(client).unwrap(),
                        Err(E_NOT_FOUND | E_NOT_READY | E_INVALID_ARGUMENT) => listener_errors += 1,
                        Err(err) => panic!("unexpected SysObj::get error: {err}"),
                    }
                }
            }
        });
    }
    assert_eq!(connect(0), Err(E_NOT_FOUND));
    drop(pages);
    println!(
        "test_get_wake_peer PASS ({closed_by_sibling} sibling closes, {listener_errors} listener-close races)"
    );
}
