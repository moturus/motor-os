use std::cell::Cell;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, Stream};

use crate::http::{HopResponse, receive_hop, write_request_for_origin};
use crate::{CurlError, CurlResult, HttpUrl, Options, Scheme, TransferInfo, client_config};

const MAX_REDIRECTS: usize = 50;
/// How long upstream curl gives a connection attempt before it starts the
/// next one beside it.
const ATTEMPT_DELAY: Duration = Duration::from_millis(200);
const SECOND: Duration = Duration::from_secs(1);

/// Run one transfer. `body` must be resolved by the caller (`main` reads
/// stdin for `--data-binary @-`): the request carries a Content-Length, so
/// the bytes have to exist before the first one is sent.
pub fn transfer(
    options: &Options,
    body: Option<&[u8]>,
    output: &mut impl Write,
) -> CurlResult<TransferInfo> {
    crate::verbose(1, "initializing transfer deadlines and URL");
    let started = Instant::now();
    // No --max-time leaves the whole transfer unbounded, as in upstream curl.
    let total_deadline = options
        .max_time
        .map(|limit| Deadline::after(started, limit));
    let initial_url = HttpUrl::parse(&options.url)?;
    check_login(options, &initial_url)?;
    let initial_origin = (
        initial_url.scheme(),
        initial_url.host().to_owned(),
        initial_url.port(),
    );
    let mut url = initial_url;
    let mut current_body = body;
    let mut tls_config: Option<Arc<ClientConfig>> = None;
    let mut redirects = 0_usize;

    loop {
        options.protocols.check(url.scheme())?;
        // Body bytes sent and received for this request.
        let transferred = Cell::new(0);
        let connect_deadline = Deadline::after(Instant::now(), options.connect_timeout);
        let connect_deadline =
            total_deadline.map_or(connect_deadline, |total| total.min(connect_deadline));
        crate::verbose(
            1,
            &format!(
                "parsed {} endpoint {}:{}",
                url.scheme().as_str(),
                url.host(),
                url.port()
            ),
        );
        // HTTP must not depend on a CA file or initialize a TLS connection.
        let config = if url.scheme() == Scheme::Https {
            Some(match &tls_config {
                Some(config) => Arc::clone(config),
                None => {
                    let loaded = client_config(options.ca_cert.as_deref())?;
                    crate::verbose(1, "loaded TLS roots");
                    tls_config = Some(Arc::clone(&loaded));
                    loaded
                }
            })
        } else {
            None
        };

        crate::verbose(1, "resolving and connecting TCP");
        let socket = connect(&url, connect_deadline)?;
        crate::verbose(
            2,
            &format!(
                "TCP connected {:?} -> {:?}",
                socket.local_addr(),
                socket.peer_addr()
            ),
        );
        let mut socket = TimedStream::new(socket, connect_deadline);
        // Upstream takes a host name that TLS cannot, so one is refused
        // only here, once it has turned out to exist.
        let mut connection = match config {
            Some(config) => {
                let server_name = ServerName::try_from(url.host().to_owned()).map_err(|_| {
                    CurlError::new(CurlError::MALFORMED_URL, "invalid TLS server name")
                })?;
                Some(ClientConnection::new(config, server_name).map_err(|error| {
                    CurlError::new(
                        CurlError::TLS_CONNECT,
                        format!("failed creating TLS connection: {error}"),
                    )
                })?)
            }
            None => None,
        };
        if let Some(connection) = connection.as_mut() {
            connection.complete_io(&mut socket).map_err(|error| {
                CurlError::from_io(error, CurlError::TLS_CONNECT, "TLS handshake failed")
            })?;
            crate::verbose(1, "TLS handshake completed");
            if connection
                .alpn_protocol()
                .is_some_and(|protocol| protocol != b"http/1.1")
            {
                return Err(CurlError::new(
                    CurlError::TLS_CONNECT,
                    "server selected an unsupported application protocol",
                ));
            }
        }

        let low_speed = options
            .low_speed()
            .map(|(limit, period)| LowSpeed::new(limit, period, &transferred));
        socket.set_limits(total_deadline, low_speed);
        let same_origin = url.scheme() == initial_origin.0
            && url.host() == initial_origin.1
            && url.port() == initial_origin.2;
        let hop = match connection.as_mut() {
            Some(connection) => exchange(
                &mut Stream::new(connection, &mut socket),
                &url,
                options,
                current_body,
                same_origin,
                output,
                &transferred,
            )?,
            None => exchange(
                &mut socket,
                &url,
                options,
                current_body,
                same_origin,
                output,
                &transferred,
            )?,
        };
        match hop {
            HopResponse::Final(response) => {
                crate::verbose(
                    1,
                    &format!(
                        "HTTP response completed: status {}, {} body bytes",
                        response.status, response.body_size
                    ),
                );
                return Ok(TransferInfo {
                    response_code: response.status,
                    url_effective: url.as_str().to_owned(),
                    redirect_url: response.redirect_url,
                    content_type: response.content_type,
                    size_download: response.body_size,
                });
            }
            HopResponse::Redirect { status, location } => {
                crate::verbose(1, &format!("HTTP {status} redirect received"));
                if redirects == MAX_REDIRECTS {
                    return Err(CurlError::new(
                        CurlError::TOO_MANY_REDIRECTS,
                        format!("maximum ({MAX_REDIRECTS}) redirects followed"),
                    ));
                }
                redirects += 1;
                // Upstream counts the redirect before it reads the target.
                let next = url.redirect(&location)?;
                check_login(options, &next)?;
                if matches!(status, 301..=303) {
                    current_body = None;
                }
                crate::verbose(
                    1,
                    &format!("following HTTP {status} redirect ({redirects}/{MAX_REDIRECTS})"),
                );
                url = next;
            }
        }
    }
}

/// `--disallow-username-in-url`, for the URL given and each one followed.
fn check_login(options: &Options, url: &HttpUrl) -> CurlResult<()> {
    if options.disallow_username_in_url && url.credentials().is_some() {
        return Err(CurlError::new(
            CurlError::LOGIN_DENIED,
            "credentials were passed in the URL when prohibited",
        ));
    }
    Ok(())
}

fn exchange(
    stream: &mut (impl Read + Write),
    url: &HttpUrl,
    options: &Options,
    body: Option<&[u8]>,
    same_origin: bool,
    output: &mut impl Write,
    transferred: &Cell<u64>,
) -> CurlResult<HopResponse> {
    crate::verbose(
        1,
        &format!(
            "writing HTTP request with {} body bytes",
            body.map_or(0, <[u8]>::len)
        ),
    );
    write_request_for_origin(stream, url, options, body, same_origin, transferred)?;
    stream.flush().map_err(|error| {
        CurlError::from_io(error, CurlError::SEND, "failed sending HTTP request")
    })?;
    crate::verbose(1, "HTTP request flushed; waiting for response");
    receive_hop(
        stream,
        url,
        options.include,
        options.follow_redirects,
        output,
        transferred,
    )
}

fn connect(url: &HttpUrl, deadline: Deadline) -> CurlResult<TcpStream> {
    let addresses = resolve(url, deadline)?;
    crate::verbose(1, &format!("DNS returned {} address(es)", addresses.len()));
    crate::verbose(
        2,
        &format!(
            "resolved addresses: {}",
            addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    match addresses[..] {
        // There is nothing to race against, so no thread is needed.
        [address] => {
            TcpStream::connect_timeout(&address, deadline.remaining()?).map_err(connect_error)
        }
        _ => race(interleave(addresses), deadline, |address, timeout| {
            TcpStream::connect_timeout(&address, timeout)
        }),
    }
}

fn connect_error(error: io::Error) -> CurlError {
    CurlError::from_io(error, CurlError::CONNECT, "failed connecting to server")
}

/// The order upstream curl tries addresses in: the families take turns,
/// IPv6 first, each in the order the resolver gave.
fn interleave(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let (v6, v4): (Vec<_>, Vec<_>) = addresses.into_iter().partition(SocketAddr::is_ipv6);
    let (mut v6, mut v4) = (v6.into_iter(), v4.into_iter());
    let mut ordered = Vec::new();
    loop {
        match (v6.next(), v4.next()) {
            (None, None) => return ordered,
            (v6, v4) => ordered.extend(v6.into_iter().chain(v4)),
        }
    }
}

/// Connect to whichever address answers first, the way upstream curl does:
/// an attempt that has neither connected nor failed after 200 ms is joined
/// by the next one, and each has until the deadline. The attempts that lose
/// end on their own.
fn race<T: Send + 'static>(
    addresses: Vec<SocketAddr>,
    deadline: Deadline,
    connect: impl Fn(SocketAddr, Duration) -> io::Result<T> + Clone + Send + 'static,
) -> CurlResult<T> {
    let (sender, receiver) = mpsc::channel();
    let mut waiting = addresses.into_iter();
    let mut running = 0;
    let mut started = Instant::now();
    let mut failure = None;
    loop {
        let timeout = deadline.remaining()?;
        if running == 0 || started.elapsed() >= ATTEMPT_DELAY {
            if let Some(address) = waiting.next() {
                crate::verbose(2, &format!("trying resolved address {address}"));
                let (sender, connect) = (sender.clone(), connect.clone());
                std::thread::Builder::new()
                    .name("curl-connect".into())
                    .spawn(move || {
                        let _ = sender.send(connect(address, timeout));
                    })
                    .map_err(|error| {
                        let message = format!("failed starting a connection attempt: {error}");
                        CurlError::new(CurlError::CONNECT, message)
                    })?;
                running += 1;
                started = Instant::now();
            } else if running == 0 {
                return Err(failure.map_or_else(
                    || CurlError::new(CurlError::RESOLVE, "name resolved to no addresses"),
                    connect_error,
                ));
            }
        }
        let wait = match waiting.len() {
            0 => timeout,
            _ => timeout.min(ATTEMPT_DELAY.saturating_sub(started.elapsed())),
        };
        match receiver.recv_timeout(wait) {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                running -= 1;
                failure = Some(error);
            }
            // Time for the next attempt, or the deadline.
            Err(_) => {}
        }
    }
}

fn resolve(url: &HttpUrl, deadline: Deadline) -> CurlResult<Vec<SocketAddr>> {
    let (host, port) = (url.host().to_owned(), url.port());
    let scoped = url.zone().map(|zone| format!("{host}%{zone}"));
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("curl-dns".into())
        .spawn(move || {
            let lookup = |name: &str| {
                (name, port)
                    .to_socket_addrs()
                    .map(|addresses| addresses.collect())
            };
            // A zone that the system does not know is left out, as upstream
            // leaves it out.
            let result = match scoped.map(|name| lookup(&name)) {
                Some(Ok(addresses)) => Ok(addresses),
                _ => lookup(&host),
            };
            let _ = sender.send(result);
        })
        .map_err(|error| {
            CurlError::new(
                CurlError::RESOLVE,
                format!("failed starting name resolution: {error}"),
            )
        })?;
    match receiver.recv_timeout(deadline.remaining()?) {
        Ok(Ok(addresses)) => Ok(addresses),
        Ok(Err(error)) => Err(CurlError::new(
            CurlError::RESOLVE,
            format!("failed resolving host: {error}"),
        )),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(CurlError::new(
            CurlError::TIMEOUT,
            "name resolution timed out",
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(CurlError::new(CurlError::RESOLVE, "name resolution failed"))
        }
    }
}

#[derive(Clone, Copy)]
struct Deadline(Instant);

impl Deadline {
    /// A deadline too far off for the clock is as good as a decade away.
    fn after(start: Instant, duration: Duration) -> Self {
        const DECADE: Duration = Duration::from_secs(10 * 365 * 24 * 3600);
        Self(start.checked_add(duration).unwrap_or(start + DECADE))
    }

    fn min(self, other: Self) -> Self {
        Self(self.0.min(other.0))
    }

    fn remaining(self) -> CurlResult<Duration> {
        self.0
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| CurlError::new(CurlError::TIMEOUT, "operation timed out"))
    }
}

struct TimedStream<'a> {
    socket: TcpStream,
    /// `None` once the connection is up and there is no `--max-time`.
    deadline: Option<Deadline>,
    /// The low-speed check, when it is on.
    low_speed: Option<LowSpeed<'a>>,
}

impl<'a> TimedStream<'a> {
    /// A stream that is connecting: only the connect deadline applies.
    fn new(socket: TcpStream, deadline: Deadline) -> Self {
        Self {
            socket,
            deadline: Some(deadline),
            low_speed: None,
        }
    }

    fn set_limits(&mut self, deadline: Option<Deadline>, low_speed: Option<LowSpeed<'a>>) {
        self.deadline = deadline;
        self.low_speed = low_speed;
    }

    /// Run a socket operation until it is through or the time is up. It is
    /// given a timeout that ends no later than the next thing to look at,
    /// and is repeated when that was not yet the deadline. With no deadline
    /// and no low-speed limit it blocks without one, as an upstream transfer
    /// does.
    fn blocking<T>(
        &mut self,
        mut operation: impl FnMut(&mut TcpStream, Option<Duration>) -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            let now = Instant::now();
            if self.deadline.is_some_and(|deadline| now >= deadline.0) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "operation timed out",
                ));
            }
            let mut wake = self.deadline.map(|deadline| deadline.0);
            if let Some(low_speed) = &mut self.low_speed {
                low_speed.check(now)?;
                wake = Some(wake.map_or(low_speed.due, |wake| wake.min(low_speed.due)));
            }
            let timeout = wake.map(|wake| slice(wake.saturating_duration_since(now)));
            match operation(&mut self.socket, timeout) {
                Err(error)
                    if timeout.is_some()
                        && matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                result => return result,
            }
        }
    }
}

/// How long a socket operation may block when `left` is the time to the
/// next moment to look at the clock. A socket timeout can fire late in
/// proportion to its length (on Linux by up to an eighth of it), so all but
/// a short wait is taken half at a time. It is never zero, which a socket
/// would not take for a timeout.
fn slice(left: Duration) -> Duration {
    const SHORT: Duration = Duration::from_millis(16);
    match left > SHORT {
        true => left / 2,
        false => left.max(Duration::from_nanos(1)),
    }
}

impl Read for TimedStream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        crate::verbose(
            3,
            &format!("socket read waiting (capacity {})", buffer.len()),
        );
        let result = self.blocking(|socket, timeout| {
            socket.set_read_timeout(timeout)?;
            socket.read(buffer)
        });
        match &result {
            Ok(count) => crate::verbose(3, &format!("socket read returned {count} bytes")),
            Err(error) => crate::verbose(3, &format!("socket read failed: {error}")),
        }
        result
    }
}

impl Write for TimedStream<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        crate::verbose(
            3,
            &format!("socket write starting ({} bytes)", buffer.len()),
        );
        let result = self.blocking(|socket, timeout| {
            socket.set_write_timeout(timeout)?;
            socket.write(buffer)
        });
        match &result {
            Ok(count) => crate::verbose(3, &format!("socket write accepted {count} bytes")),
            Err(error) => crate::verbose(3, &format!("socket write failed: {error}")),
        }
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        crate::verbose(3, "socket flush starting");
        let result = self.blocking(|socket, timeout| {
            socket.set_write_timeout(timeout)?;
            socket.flush()
        });
        match &result {
            Ok(()) => crate::verbose(3, "socket flush completed"),
            Err(error) => crate::verbose(3, &format!("socket flush failed: {error}")),
        }
        result
    }
}

/// Upstream curl's low-speed check. The speed is that of the last five
/// seconds: the body bytes sent and received are sampled once a second and
/// six samples are kept. The transfer fails when the speed has been under
/// the limit for the whole period.
struct LowSpeed<'a> {
    limit: u64,
    period: Duration,
    transferred: &'a Cell<u64>,
    samples: VecDeque<(Instant, u64)>,
    slow_since: Option<Instant>,
    /// When the next sample is due, independent of intermediate reads and writes.
    due: Instant,
}

impl<'a> LowSpeed<'a> {
    const SAMPLES: usize = 6;

    /// The first check is due at once: it comes as the request goes out.
    fn new(limit: u64, period: Duration, transferred: &'a Cell<u64>) -> Self {
        Self {
            limit,
            period,
            transferred,
            samples: VecDeque::with_capacity(Self::SAMPLES),
            slow_since: None,
            due: Instant::now(),
        }
    }

    /// Instants are compared here, not subtracted: a clock need not give
    /// back exactly the time that was added to it, and that of Motor OS does
    /// not.
    fn check(&mut self, now: Instant) -> io::Result<()> {
        if now < self.due {
            return Ok(());
        }
        if self.samples.len() == Self::SAMPLES {
            self.samples.pop_front();
        }
        let bytes = self.transferred.get();
        self.samples.push_back((now, bytes));
        self.due = now + SECOND;

        // The first sample has zero progress. Subsequent samples give the
        // average bytes per second, rounded down as upstream rounds it.
        let (oldest, before) = self.samples[0];
        let millis = now.duration_since(oldest).as_millis().max(1);
        let speed = u128::from(bytes - before) * 1000 / millis;
        if speed >= u128::from(self.limit) {
            self.slow_since = None;
        } else {
            let end = self.slow_since.get_or_insert(now).checked_add(self.period);
            if end.is_some_and(|end| now >= end) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "transfer stayed below the low-speed limit",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_deadline_is_a_timeout() {
        let deadline = Deadline(Instant::now());
        let error = deadline.remaining().unwrap_err();
        assert_eq!(error.code(), CurlError::TIMEOUT);
        // One that the clock cannot hold is far off instead.
        let never = Deadline::after(Instant::now(), Duration::MAX);
        assert!(never.remaining().unwrap() > Duration::from_secs(1 << 24));
    }

    #[test]
    fn socket_waits_are_halved_until_they_are_short() {
        let millis = Duration::from_millis;
        for (left, wait) in [(300_000, 150_000), (1000, 500), (18, 9), (16, 16), (1, 1)] {
            assert_eq!(slice(millis(left)), millis(wait));
        }
        assert_eq!(slice(Duration::ZERO), Duration::from_nanos(1));
    }

    /// Run the low-speed check once a second, as a stalled transfer does,
    /// and return the second at which it fails. `received` is the body bytes
    /// counted by each second.
    fn stalls_at(limit: u64, period: u64, received: &[u64]) -> usize {
        let transferred = Cell::new(0);
        let mut low_speed = LowSpeed::new(limit, Duration::from_secs(period), &transferred);
        let begin = low_speed.due;
        assert!(low_speed.due <= Instant::now());
        for second in 0..60 {
            let bytes = received.get(second).or(received.last()).unwrap();
            transferred.set(*bytes);
            let now = begin + SECOND * second as u32;
            match low_speed.check(now) {
                Ok(()) => assert_eq!(low_speed.due, now + SECOND),
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                    return second;
                }
            }
        }
        panic!("the transfer was never found too slow");
    }

    /// The seconds are those at which upstream curl 8.18 gives up on a
    /// transfer that stalls in the same way.
    #[test]
    fn low_speed_is_judged_over_the_last_five_seconds_as_upstream_does() {
        // Nothing arrives: slow from the first look, for the whole period.
        assert_eq!(stalls_at(1, 3, &[0]), 3);
        assert_eq!(stalls_at(100, 30, &[0]), 30);
        // Ten bytes come, or a request body of ten goes, right away. They
        // keep the speed of the last five seconds at one a second or more
        // until they are six seconds old.
        assert_eq!(stalls_at(1, 3, &[0, 10]), 9);
        assert_eq!(stalls_at(3, 3, &[0, 10]), 7);
        assert_eq!(stalls_at(100, 30, &[0, 10]), 30);
        // A steady trickle under the limit, and a flow that stops.
        assert_eq!(stalls_at(10, 5, &[0, 5, 10, 15, 20, 25, 30, 35]), 5);
        assert_eq!(stalls_at(5, 2, &[0, 50, 100, 150, 150]), 10);
        // A period too long for the clock never ends.
        let transferred = Cell::new(0);
        let mut low_speed = LowSpeed::new(1, Duration::MAX, &transferred);
        for second in 0..10 {
            low_speed.check(Instant::now() + SECOND * second).unwrap();
        }
    }

    #[test]
    fn low_speed_leaves_a_transfer_above_the_limit_alone() {
        let transferred = Cell::new(0);
        let mut low_speed = LowSpeed::new(10, SECOND, &transferred);
        let begin = low_speed.due;
        for second in 0..60 {
            transferred.set(12 * second);
            // A look in between takes no sample and changes nothing.
            for millis in [0, 400, 900] {
                let now = begin + Duration::from_millis(1000 * second + millis);
                low_speed.check(now).unwrap();
            }
        }
        assert_eq!(low_speed.samples.len(), LowSpeed::SAMPLES);
    }

    #[test]
    fn a_partial_read_does_not_postpone_a_low_speed_timeout() {
        let transferred = Cell::new(0);
        let mut low_speed = LowSpeed::new(100, SECOND, &transferred);
        let start = low_speed.due;
        low_speed.check(start).unwrap();
        transferred.set(1);
        low_speed.check(start + Duration::from_millis(650)).unwrap();
        assert_eq!(low_speed.due, start + SECOND);
        let error = low_speed.check(low_speed.due).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_burst_after_the_first_second_keeps_the_download_alive() {
        let transferred = Cell::new(0);
        let mut low_speed = LowSpeed::new(1, Duration::from_secs(30), &transferred);
        let start = low_speed.due;
        // Headers arrive first. The burst belongs to the second sample
        // interval, so it leaves the five-second window at 7 s.
        for (millis, bytes) in [(600, 0), (1150, 512), (17_320, 513), (36_800, 1013)] {
            let now = start + Duration::from_millis(millis);
            while low_speed.due <= now {
                low_speed.check(low_speed.due).unwrap();
            }
            transferred.set(bytes);
            low_speed.check(now).unwrap();
        }
        assert_eq!(low_speed.slow_since, Some(start + SECOND * 7));
        low_speed.check(low_speed.due).unwrap();
        assert_eq!(low_speed.slow_since, None);
    }

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn address_families_take_turns_with_ipv6_first() {
        let order = |addresses: &[&str]| -> Vec<String> {
            let addresses = addresses.iter().map(|text| address(text)).collect();
            let ordered = interleave(addresses).into_iter();
            ordered.map(|address| address.ip().to_string()).collect()
        };
        assert_eq!(
            order(&["1.0.0.1:1", "1.0.0.2:1", "[::1]:1", "[::2]:1", "[::3]:1"]),
            ["::1", "1.0.0.1", "::2", "1.0.0.2", "::3"]
        );
        assert_eq!(order(&["1.0.0.1:1", "1.0.0.2:1"]), ["1.0.0.1", "1.0.0.2"]);
        assert_eq!(order(&["[::1]:1"]), ["::1"]);
        assert!(order(&[]).is_empty());
    }

    /// A connection attempt for [`race`]: port 1 never answers, port 2
    /// refuses, and any other port connects.
    fn attempt(address: SocketAddr, timeout: Duration) -> io::Result<SocketAddr> {
        match address.port() {
            1 => {
                std::thread::sleep(timeout);
                Err(io::ErrorKind::TimedOut.into())
            }
            2 => Err(io::ErrorKind::ConnectionRefused.into()),
            _ => Ok(address),
        }
    }

    #[test]
    fn a_silent_address_does_not_hold_up_the_next_one() {
        let deadline = || Deadline::after(Instant::now(), Duration::from_secs(20));
        let started = Instant::now();
        let silent_first = vec![address("1.0.0.1:1"), address("1.0.0.2:3")];
        let winner = race(silent_first, deadline(), attempt).unwrap();
        assert_eq!(winner, address("1.0.0.2:3"));
        // The second attempt waited its turn, and not for the first to end.
        assert!(started.elapsed() >= ATTEMPT_DELAY);
        assert!(started.elapsed() < Duration::from_secs(10));

        // A refusal makes room for the next attempt at once.
        let refused_first = vec![address("1.0.0.1:2"), address("1.0.0.2:3")];
        let winner = race(refused_first, deadline(), attempt).unwrap();
        assert_eq!(winner, address("1.0.0.2:3"));
        // The first to answer wins, wherever it is in the list.
        let silent_last = vec![address("1.0.0.1:3"), address("1.0.0.2:1")];
        let winner = race(silent_last, deadline(), attempt).unwrap();
        assert_eq!(winner, address("1.0.0.1:3"));
    }

    #[test]
    fn connecting_fails_when_every_address_does_or_the_time_is_up() {
        let refusing = vec![address("1.0.0.1:2"), address("[::1]:2")];
        let deadline = Deadline::after(Instant::now(), Duration::from_secs(20));
        let error = race(refusing, deadline, attempt).unwrap_err();
        assert_eq!(error.code(), CurlError::CONNECT);

        let started = Instant::now();
        let limit = Duration::from_millis(500);
        let silent = vec![address("1.0.0.1:1"), address("1.0.0.2:1")];
        let error = race(silent, Deadline::after(started, limit), attempt).unwrap_err();
        assert_eq!(error.code(), CurlError::TIMEOUT);
        assert!(started.elapsed() >= limit);

        let error = race(Vec::new(), deadline, attempt).unwrap_err();
        assert_eq!(error.code(), CurlError::RESOLVE);
    }
}
