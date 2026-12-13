use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::Command;
use std::time::{Duration, Instant};

mod common;

use common::Server;
use curl::{CurlError, Options, Protocols};

fn serve(response: &'static [u8]) -> (String, Server<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(listener, move |listener| {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_http_request(&mut stream);
        stream.write_all(response).unwrap();
        request
    });
    (format!("http://{addr}/v1/chat/completions"), server)
}

fn options(url: String) -> Options {
    Options {
        protocols: Protocols::Http,
        url,
        max_time: Some(Duration::from_secs(3)),
        // An explicit HTTP transfer must not attempt to load this file.
        ca_cert: Some("/nonexistent/http-ca.pem".into()),
        ..Options::default()
    }
}

#[test]
fn get_reports_body_and_redirect_without_following_it() {
    let (url, server) =
        serve(b"HTTP/1.1 302 Found\r\nContent-Length: 5\r\nLocation: /next\r\n\r\nhello");
    let mut body = Vec::new();
    let info = curl::transfer(&options(url.clone()), None, &mut body).unwrap();
    let request = server.join().unwrap();
    assert!(request.starts_with(b"GET /v1/chat/completions HTTP/1.1\r\n"));
    assert_eq!(body, b"hello");
    assert_eq!(info.response_code, 302);
    assert_eq!(info.url_effective, url);
    assert_eq!(
        info.redirect_url,
        url.replace("/v1/chat/completions", "/next").as_bytes()
    );
}

#[test]
fn binary_posts_and_decodes_chunked_sse() {
    let (url, server) = serve(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nb\r\ndata: one\n\n\r\ne\r\ndata: [DONE]\n\n\r\n0\r\n\r\n");
    let output = Command::new(env!("CARGO_BIN_EXE_curl"))
        .args([
            "--proto",
            "=http",
            "--data-binary",
            r#"{"model":"local"}"#,
            "--url",
            &url,
        ])
        .output()
        .unwrap();
    let request = server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(request.starts_with(b"POST /v1/chat/completions HTTP/1.1\r\n"));
    assert!(request.ends_with(br#"{"model":"local"}"#));
    assert_eq!(output.stdout, b"data: one\n\ndata: [DONE]\n\n");
}

#[test]
fn refuses_disallowed_protocols_before_connecting_or_loading_ca() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    for (scheme, protocols) in [("http", Protocols::Https), ("https", Protocols::Http)] {
        let mut opts = options(format!("{scheme}://{}/", listener.local_addr().unwrap()));
        opts.protocols = protocols;
        let error = curl::transfer(&opts, None, &mut Vec::new()).unwrap_err();
        assert_eq!(error.code(), CurlError::UNSUPPORTED_PROTOCOL);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn refuses_truncated_plaintext_responses() {
    for response in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc".as_slice(),
    ] {
        let (url, server) = serve(response);
        let error = curl::transfer(&options(url), None, &mut Vec::new()).unwrap_err();
        server.join().unwrap();
        assert_eq!(error.code(), CurlError::RECEIVE);
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 65536);
        let mut byte = [0];
        stream
            .read_exact(&mut byte)
            .expect("client stopped before sending the expected request");
        head.push(byte[0]);
    }
    let length = String::from_utf8_lossy(&head)
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let start = head.len();
    head.resize(start + length, 0);
    stream.read_exact(&mut head[start..]).unwrap();
    head
}

/// The two requests of a redirect that was followed once.
type Hops = (Vec<u8>, Vec<u8>);

/// Answer the first request with `redirect` and the second with a 200.
fn serve_redirect(redirect: String) -> (SocketAddr, Server<Hops>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(listener, move |listener| {
        let (mut first_stream, _) = listener.accept().unwrap();
        let first = read_http_request(&mut first_stream);
        first_stream.write_all(redirect.as_bytes()).unwrap();

        let (mut second_stream, _) = listener.accept().unwrap();
        let second = read_http_request(&mut second_stream);
        second_stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        (first, second)
    });
    (addr, server)
}

/// A server may send a space or raw UTF-8 in a Location. Upstream curl
/// follows it percent-encoded, and so must this one.
#[test]
fn location_percent_encodes_an_unencoded_redirect_target() {
    let (addr, server) = serve_redirect(
        "HTTP/1.1 302 Found\r\nLocation: /caf\u{e9} au lait?q=a b#top\r\nContent-Length: 0\r\n\r\n"
            .to_owned(),
    );
    let mut opts = options(format!("http://{addr}/start"));
    opts.follow_redirects = true;
    let mut out = Vec::new();
    let result = curl::transfer(&opts, None, &mut out);
    let (_, second) = server.join().unwrap();
    let info = result.unwrap();
    let second = String::from_utf8(second).unwrap();

    assert!(
        second.starts_with("GET /caf%C3%A9%20au%20lait?q=a+b HTTP/1.1\r\n"),
        "{second}"
    );
    assert_eq!(
        info.url_effective,
        format!("http://{addr}/caf%C3%A9%20au%20lait?q=a+b#top")
    );
    assert_eq!(out, b"ok");
}

#[test]
fn location_uses_the_redirect_status_to_choose_the_next_request_method() {
    for (status, method, expected_tail) in [
        ("300 Multiple Choices", "POST", "payload"),
        ("302 Found", "GET", "\r\n\r\n"),
        ("307 Temporary Redirect", "POST", "payload"),
    ] {
        // Withhold the 300 body until the next request. For the other
        // redirects, make sure the received body never reaches the output.
        let body = if status.starts_with("300") {
            ""
        } else {
            "skip"
        };
        let (addr, server) = serve_redirect(format!(
            "HTTP/1.1 {status}\r\nLocation: /final\r\nContent-Length: 4\r\n\r\n{body}"
        ));

        let mut opts = options(format!("http://{addr}/start"));
        opts.follow_redirects = true;
        opts.include = status.starts_with("302");
        let mut out = Vec::new();
        let result = curl::transfer(&opts, Some(b"payload"), &mut out);
        let (first, second) = server.join().unwrap();
        let info = result.unwrap();
        let first = String::from_utf8(first).unwrap();
        let second = String::from_utf8(second).unwrap();

        assert!(first.starts_with("POST /start HTTP/1.1\r\n"), "{first}");
        assert!(first.ends_with("payload"), "{first}");
        assert!(
            second.starts_with(&format!("{method} /final HTTP/1.1\r\n")),
            "{second}"
        );
        assert!(second.ends_with(expected_tail), "{second}");
        assert_eq!(info.response_code, 200);
        assert_eq!(info.url_effective, format!("http://{addr}/final"));
        assert!(info.redirect_url.is_empty());
        assert_eq!(info.size_download, 2);
        if opts.include {
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 4\r\n\r\n\
                 HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            );
        } else {
            assert_eq!(out, b"ok");
        }
    }
}

#[test]
fn location_stops_after_fifty_redirects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(listener, |listener| {
        for _ in 0..=50 {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_http_request(&mut stream);
            stream
                .write_all(b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        }
    });
    let mut opts = options(format!("http://{addr}/loop"));
    opts.follow_redirects = true;
    let result = curl::transfer(&opts, None, &mut Vec::new());
    server.join().unwrap();
    assert_eq!(result.unwrap_err().code(), CurlError::TOO_MANY_REDIRECTS);
}

#[test]
fn location_includes_headers_before_reporting_redirect_errors() {
    for (head, code) in [
        (
            b"HTTP/1.1 302 Found\r\nLocation: ftp://example.test/file\r\nContent-Length: 0\r\n\r\n"
                .as_slice(),
            CurlError::UNSUPPORTED_PROTOCOL,
        ),
        (
            b"HTTP/1.1 302 Found\r\nLocation: http://[bad\r\nContent-Length: 0\r\n\r\n".as_slice(),
            CurlError::MALFORMED_URL,
        ),
    ] {
        let (url, server) = serve(head);
        let mut opts = options(url);
        opts.follow_redirects = true;
        opts.include = true;
        let mut output = Vec::new();
        let result = curl::transfer(&opts, None, &mut output);
        server.join().unwrap();
        assert_eq!(result.unwrap_err().code(), code);
        assert_eq!(output, head);
    }
}

/// Credentials in the URL authenticate, a relative redirect keeps them, and
/// the effective URL never shows them. Upstream curl does the same.
#[test]
fn url_credentials_authenticate_across_a_relative_redirect() {
    let (addr, server) = serve_redirect(
        "HTTP/1.1 302 Found\r\nLocation: next?q\r\nContent-Length: 0\r\n\r\n".to_owned(),
    );
    let mut opts = options(format!("http://us%40er:p%20w@{addr}/dir/start"));
    opts.follow_redirects = true;
    let result = curl::transfer(&opts, None, &mut Vec::new());
    let (first, second) = server.join().unwrap();
    let info = result.unwrap();
    for request in [first, second] {
        let request = String::from_utf8(request).unwrap();
        assert!(
            request.contains("\r\nAuthorization: Basic dXNAZXI6cCB3\r\n"),
            "{request}"
        );
    }
    assert_eq!(info.url_effective, format!("http://{addr}/dir/next?q"));
}

#[test]
fn disallow_username_in_url_refuses_credentials_given_or_redirected_to() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut opts = options(format!(
        "http://user:pw@{}/",
        listener.local_addr().unwrap()
    ));
    opts.disallow_username_in_url = true;
    let error = curl::transfer(&opts, None, &mut Vec::new()).unwrap_err();
    assert_eq!(error.code(), CurlError::LOGIN_DENIED);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    let redirect: &[u8] =
        b"HTTP/1.1 302 Found\r\nLocation: //u2:p2@other.test/next\r\nContent-Length: 0\r\n\r\n";
    let (url, server) = serve(redirect);
    let mut opts = options(url);
    opts.follow_redirects = true;
    opts.disallow_username_in_url = true;
    let error = curl::transfer(&opts, None, &mut Vec::new()).unwrap_err();
    server.join().unwrap();
    assert_eq!(error.code(), CurlError::LOGIN_DENIED);

    // A redirect that is not followed is only reported.
    let (url, server) = serve(redirect);
    let mut opts = options(url);
    opts.disallow_username_in_url = true;
    let info = curl::transfer(&opts, None, &mut Vec::new()).unwrap();
    server.join().unwrap();
    assert_eq!(info.redirect_url, b"http://u2:p2@other.test/next");
}

/// Header bytes that are not UTF-8 reach `--write-out` as received, and a
/// `Location` that does not parse is reported unchanged.
#[test]
fn binary_reports_header_bytes_as_the_server_sent_them() {
    let (url, server) = serve(
        b"HTTP/1.1 302 Found\r\nLocation: http://other.test/p q\xe9\r\n\
          Content-Type: text/\xff\r\nContent-Length: 0\r\n\r\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_curl"))
        .args([
            "--proto",
            "=http",
            "--silent",
            "--max-time",
            "3",
            "--write-out",
            "%{redirect_url}|%{content_type}",
            "--url",
            &url,
        ])
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"http://other.test/p q\xe9|text/\xff");
}

/// A URL without a scheme is taken for HTTP, and a host of numbers for an
/// IPv4 address, as upstream curl takes them.
#[test]
fn requests_a_url_without_a_scheme_from_a_numeric_host() {
    let (url, server) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let given = url.replace("http://127.0.0.1", "0x7f.1");
    let mut body = Vec::new();
    let info = curl::transfer(&options(given), None, &mut body).unwrap();
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    assert_eq!(body, b"ok");
    assert_eq!(info.url_effective, url);
    let host = url.split('/').nth(2).unwrap();
    assert!(
        request.contains(&format!("\r\nHost: {host}\r\n")),
        "{request}"
    );
}

/// Answer one request piece by piece, each after its pause, then hold the
/// connection until the client lets go of it.
fn serve_slowly(pieces: Vec<(Duration, &'static [u8])>) -> (SocketAddr, Server<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::spawn(listener, move |listener| {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_http_request(&mut stream);
        for (pause, piece) in pieces {
            std::thread::sleep(pause);
            stream.write_all(piece).unwrap();
        }
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let _ = stream.read(&mut [0]);
        request
    });
    (addr, server)
}

/// A response that comes slowly, but within the limits, is received whole:
/// the waits in between must not end the transfer.
#[test]
fn receives_a_slow_response_within_the_limits() {
    let pause = Duration::from_millis(300);
    let (addr, server) = serve_slowly(vec![
        (pause, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n01234"),
        (pause, b"56789"),
    ]);
    let options = Options {
        speed_limit: 1,
        speed_time: 5,
        ..options(format!("http://{addr}/"))
    };
    let started = Instant::now();
    let mut body = Vec::new();
    let info = curl::transfer(&options, None, &mut body).unwrap();
    assert!(started.elapsed() >= 2 * pause);
    server.join().unwrap();
    assert_eq!(body, b"0123456789");
    assert_eq!(info.size_download, 10);
}

/// Both of the first two seconds exceed ten bytes per second. Deferring
/// the first sample until 1.6 s would count only eight bytes per second.
#[test]
fn partial_reads_keep_the_low_speed_samples_on_schedule() {
    let millis = Duration::from_millis;
    let (addr, server) = serve_slowly(vec![
        (
            millis(600),
            b"HTTP/1.1 200 OK\r\nContent-Length: 37\r\n\r\nabcdefghijklm",
        ),
        (millis(1280), b"nopqrstuvwxyz012345678"),
        (millis(360), b"9"),
        (millis(260), b"!"),
    ]);
    let options = Options {
        speed_limit: 10,
        speed_time: 2,
        ..options(format!("http://{addr}/"))
    };
    let mut body = Vec::new();
    let result = curl::transfer(&options, None, &mut body);
    server.join().unwrap();
    assert_eq!(result.unwrap().size_download, 37);
    assert_eq!(body, b"abcdefghijklmnopqrstuvwxyz0123456789!");
}

/// Upstream measures the speed over the last five seconds. Ten bytes that
/// came at once make six a second or more for one second and less after
/// it, so a limit of six for one second ends the transfer after three:
/// upstream curl 8.18 takes 3.01 seconds here.
#[test]
fn ends_a_stalled_transfer_when_its_last_seconds_were_too_slow() {
    let (addr, server) = serve_slowly(vec![(
        Duration::ZERO,
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789",
    )]);
    let options = Options {
        speed_limit: 6,
        speed_time: 1,
        max_time: Some(Duration::from_secs(30)),
        ..options(format!("http://{addr}/"))
    };
    let started = Instant::now();
    let mut body = Vec::new();
    let error = curl::transfer(&options, None, &mut body).unwrap_err();
    let elapsed = started.elapsed();
    server.join().unwrap();
    assert_eq!(error.code(), CurlError::TIMEOUT);
    assert!(error.message().contains("low-speed limit"), "{error}");
    assert_eq!(body, b"0123456789");
    // Not after the single second that a count from the stall would take.
    assert!(elapsed >= Duration::from_secs(2), "{elapsed:?}");
}

/// `--max-time` takes decimals, and a zero stands for no limit there and
/// for the default in `--connect-timeout`, as in upstream curl.
#[test]
fn binary_takes_decimal_and_zero_timeouts() {
    for (arguments, at_least) in [
        (&["--max-time", "0.4"][..], Duration::from_millis(400)),
        (
            &["--max-time", "0", "--speed-time", "1"],
            Duration::from_secs(1),
        ),
    ] {
        let (addr, server) = serve_slowly(Vec::new());
        let started = Instant::now();
        let output = Command::new(env!("CARGO_BIN_EXE_curl"))
            .args(["--proto", "=http", "--connect-timeout", "0"])
            .args(arguments)
            .arg(format!("http://{addr}/"))
            .output()
            .unwrap();
        assert!(started.elapsed() >= at_least, "{arguments:?}");
        server.join().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(28), "{arguments:?}: {stderr}");
    }
}
