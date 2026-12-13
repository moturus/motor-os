use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, Stream};

use crate::http::{HopResponse, receive_hop, write_request_for_origin};
use crate::{CurlError, CurlResult, HttpUrl, Options, Scheme, TransferInfo, client_config};

const MAX_REDIRECTS: usize = 50;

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
        .map(|limit| Deadline::after(started, limit))
        .transpose()?;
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
        let connect_deadline = Deadline::after(Instant::now(), options.connect_timeout)?;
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
        let mut connection = if url.scheme() == Scheme::Https {
            let config = match &tls_config {
                Some(config) => Arc::clone(config),
                None => {
                    let loaded = client_config(options.ca_cert.as_deref())?;
                    crate::verbose(1, "loaded TLS roots");
                    tls_config = Some(Arc::clone(&loaded));
                    loaded
                }
            };
            let server_name = ServerName::try_from(url.host().to_owned())
                .map_err(|_| CurlError::new(CurlError::MALFORMED_URL, "invalid TLS server name"))?;
            Some(ClientConnection::new(config, server_name).map_err(|error| {
                CurlError::new(
                    CurlError::TLS_CONNECT,
                    format!("failed creating TLS connection: {error}"),
                )
            })?)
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

        let stall = options.low_speed().map(|(_, period)| period);
        socket.set_limits(total_deadline, stall);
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
            )?,
            None => exchange(
                &mut socket,
                &url,
                options,
                current_body,
                same_origin,
                output,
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
) -> CurlResult<HopResponse> {
    crate::verbose(
        1,
        &format!(
            "writing HTTP request with {} body bytes",
            body.map_or(0, <[u8]>::len)
        ),
    );
    write_request_for_origin(stream, url, options, body, same_origin)?;
    stream.flush().map_err(|error| {
        CurlError::from_io(error, CurlError::SEND, "failed sending HTTP request")
    })?;
    crate::verbose(1, "HTTP request flushed; waiting for response");
    let mut progress = SpeedOutput::new(output, options.low_speed());
    let response = receive_hop(
        stream,
        url,
        options.include,
        options.follow_redirects,
        &mut progress,
    )?;
    progress.finish()?;
    Ok(response)
}

fn connect(url: &HttpUrl, deadline: Deadline) -> CurlResult<TcpStream> {
    let addresses = resolve(url.host().to_owned(), url.port(), deadline)?;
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
    let mut last_error = None;
    for (index, address) in addresses.into_iter().enumerate() {
        crate::verbose(
            2,
            &format!("trying resolved address {}: {address}", index + 1),
        );
        match TcpStream::connect_timeout(&address, deadline.remaining()?) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    let error = last_error
        .ok_or_else(|| CurlError::new(CurlError::RESOLVE, "name resolved to no addresses"))?;
    Err(CurlError::from_io(
        error,
        CurlError::CONNECT,
        "failed connecting to server",
    ))
}

fn resolve(host: String, port: u16, deadline: Deadline) -> CurlResult<Vec<SocketAddr>> {
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("curl-dns".into())
        .spawn(move || {
            let result = (host.as_str(), port)
                .to_socket_addrs()
                .map(|addresses| addresses.collect());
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
    fn after(start: Instant, duration: Duration) -> CurlResult<Self> {
        start
            .checked_add(duration)
            .map(Self)
            .ok_or_else(|| CurlError::usage("timeout value is too large"))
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

struct TimedStream {
    socket: TcpStream,
    /// `None` once the connection is up and there is no `--max-time`.
    deadline: Option<Deadline>,
    /// The low-speed period, when that check is on.
    stall: Option<Duration>,
}

impl TimedStream {
    /// A stream that is connecting: only the connect deadline applies.
    fn new(socket: TcpStream, deadline: Deadline) -> Self {
        Self {
            socket,
            deadline: Some(deadline),
            stall: None,
        }
    }

    fn set_limits(&mut self, deadline: Option<Deadline>, stall: Option<Duration>) {
        self.deadline = deadline;
        self.stall = stall;
    }

    fn timeout(&self) -> io::Result<Option<Duration>> {
        io_timeout(self.deadline, self.stall)
    }
}

/// How long one socket operation may block: until the deadline or for the
/// stall limit, whichever is shorter. With neither it blocks without limit,
/// as an upstream transfer without `--max-time` or a low-speed limit does.
fn io_timeout(deadline: Option<Deadline>, stall: Option<Duration>) -> io::Result<Option<Duration>> {
    let Some(deadline) = deadline else {
        return Ok(stall);
    };
    let remaining = deadline
        .remaining()
        .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))?;
    Ok(Some(stall.map_or(remaining, |stall| remaining.min(stall))))
}

impl Read for TimedStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(self.timeout()?)?;
        crate::verbose(
            3,
            &format!("socket read waiting (capacity {})", buffer.len()),
        );
        let result = self.socket.read(buffer);
        match &result {
            Ok(count) => crate::verbose(3, &format!("socket read returned {count} bytes")),
            Err(error) => crate::verbose(3, &format!("socket read failed: {error}")),
        }
        result
    }
}

impl Write for TimedStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(self.timeout()?)?;
        crate::verbose(
            3,
            &format!("socket write starting ({} bytes)", buffer.len()),
        );
        let result = self.socket.write(buffer);
        match &result {
            Ok(count) => crate::verbose(3, &format!("socket write accepted {count} bytes")),
            Err(error) => crate::verbose(3, &format!("socket write failed: {error}")),
        }
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.set_write_timeout(self.timeout()?)?;
        crate::verbose(3, "socket flush starting");
        let result = self.socket.flush();
        match &result {
            Ok(()) => crate::verbose(3, "socket flush completed"),
            Err(error) => crate::verbose(3, &format!("socket flush failed: {error}")),
        }
        result
    }
}

struct SpeedOutput<'a, W> {
    output: &'a mut W,
    /// Bytes per second and the period they are averaged over.
    low_speed: Option<(u64, Duration)>,
    started: Instant,
    bytes: u64,
}

impl<'a, W: Write> SpeedOutput<'a, W> {
    fn new(output: &'a mut W, low_speed: Option<(u64, Duration)>) -> Self {
        Self {
            output,
            low_speed,
            started: Instant::now(),
            bytes: 0,
        }
    }

    fn finish(&mut self) -> CurlResult<()> {
        self.check().map_err(|error| {
            CurlError::from_io(error, CurlError::LOCAL_WRITE, "download speed check failed")
        })
    }

    fn check(&mut self) -> io::Result<()> {
        let Some((limit, interval)) = self.low_speed else {
            return Ok(());
        };
        let elapsed = self.started.elapsed();
        if elapsed >= interval {
            if u128::from(self.bytes) * 1_000_000_000 < u128::from(limit) * elapsed.as_nanos() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "download stayed below the low-speed limit",
                ));
            }
            self.started = Instant::now();
            self.bytes = 0;
        }
        Ok(())
    }
}

impl<W: Write> Write for SpeedOutput<'_, W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.check()?;
        let count = self.output.write(buffer)?;
        self.bytes = self.bytes.saturating_add(count as u64);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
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
    }

    #[test]
    fn socket_operations_wait_for_the_stall_limit_or_the_deadline() {
        let stall = Some(Duration::from_secs(30));
        // The defaults: no --max-time and no low-speed limit, so no timeout.
        assert_eq!(io_timeout(None, None).unwrap(), None);
        assert_eq!(io_timeout(None, stall).unwrap(), stall);
        let far = Deadline::after(Instant::now(), Duration::from_secs(3600)).unwrap();
        assert_eq!(io_timeout(Some(far), stall).unwrap(), stall);
        assert!(io_timeout(Some(far), None).unwrap() > stall);
        let near = Deadline::after(Instant::now(), Duration::from_secs(5)).unwrap();
        assert!(io_timeout(Some(near), stall).unwrap() <= Some(Duration::from_secs(5)));
        for stall in [stall, None] {
            let expired = io_timeout(Some(Deadline(Instant::now())), stall).unwrap_err();
            assert_eq!(expired.kind(), io::ErrorKind::TimedOut);
        }
    }

    #[test]
    fn low_speed_output_detects_an_expired_empty_window() {
        let mut output = Vec::new();
        let mut progress = SpeedOutput::new(&mut output, Some((1, Duration::from_nanos(1))));
        std::thread::yield_now();
        let error = progress.write_all(b"x").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(output.is_empty());

        // Without a limit, as by default, a slow transfer is left alone.
        let mut progress = SpeedOutput::new(&mut output, None);
        std::thread::yield_now();
        progress.write_all(b"x").unwrap();
        progress.finish().unwrap();
        assert_eq!(output, b"x");
    }
}
