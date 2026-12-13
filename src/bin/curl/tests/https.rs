use std::io::{BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

mod common;

use common::Server;
use curl::{CurlError, Options};
use rustls::crypto::aws_lc_rs;
use rustls::version::{TLS12, TLS13};
use rustls::{ServerConfig, ServerConnection, Stream};

const CERTIFICATE: &[u8] = include_bytes!("server-cert.pem");
const PRIVATE_KEY: &[u8] = include_bytes!("server-key.pem");
const HOSTNAME_CERTIFICATE: &[u8] = include_bytes!("hostname-server-cert.pem");
const HOSTNAME_PRIVATE_KEY: &[u8] = include_bytes!("hostname-server-key.pem");

fn fixture_path(name: &str) -> PathBuf {
    std::env::var_os("MOTOR_CURL_TEST_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("tests"))
        .join(name)
}

fn server_config(certificate: &[u8], private_key: &[u8]) -> Arc<ServerConfig> {
    let certificates = rustls_pemfile::certs(&mut BufReader::new(certificate))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let private_key = rustls_pemfile::private_key(&mut BufReader::new(private_key))
        .unwrap()
        .unwrap();
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&TLS13, &TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

fn serve(response: &'static [u8]) -> (String, JoinHandle<()>) {
    serve_after(response, Duration::ZERO)
}

fn serve_after(response: &'static [u8], delay: Duration) -> (String, JoinHandle<()>) {
    serve_with_identity(response, delay, CERTIFICATE, PRIVATE_KEY)
}

fn serve_with_identity(
    response: &'static [u8],
    delay: Duration,
    certificate: &'static [u8],
    private_key: &'static [u8],
) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        serve_one(listener, response, delay, certificate, private_key);
    });
    (format!("https://{address}/object"), handle)
}

/// Like [`serve`], but the join handle yields the request the server read —
/// head and, per its Content-Length, body.
fn serve_capture(response: &'static [u8]) -> (String, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        serve_one(listener, response, Duration::ZERO, CERTIFICATE, PRIVATE_KEY)
    });
    (format!("https://{address}/object"), handle)
}

fn serve_one(
    listener: TcpListener,
    response: &[u8],
    delay: Duration,
    certificate: &'static [u8],
    private_key: &'static [u8],
) -> Vec<u8> {
    let (mut socket, _) = listener.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut connection = ServerConnection::new(server_config(certificate, private_key)).unwrap();
    let mut stream = Stream::new(&mut connection, &mut socket);
    let mut request = Vec::new();
    let mut byte = [0];
    while request.len() < 64 * 1024 {
        if stream.read_exact(&mut byte).is_err() {
            return request;
        }
        request.push(byte[0]);
        if request.ends_with(b"\r\n\r\n") {
            // A request with a body must be read whole before the socket
            // closes, or the client can see a reset instead of the response.
            if let Some(length) = content_length(&request) {
                let start = request.len();
                request.resize(start + length, 0);
                if stream.read_exact(&mut request[start..]).is_err() {
                    return request;
                }
            }
            std::thread::sleep(delay);
            if stream.write_all(response).is_ok() {
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
            return request;
        }
    }
    request
}

fn content_length(head: &[u8]) -> Option<usize> {
    String::from_utf8_lossy(head)
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .filter(|length| *length > 0)
}

#[test]
fn tls_server_child() {
    let Ok(scenario) = std::env::var("LORRY_TEST_TLS_SERVER_SCENARIO") else {
        return;
    };
    let attempts = std::env::var("LORRY_TEST_TLS_SERVER_ATTEMPTS")
        .map(|value| value.parse::<usize>().unwrap())
        .unwrap_or(1);
    assert!(attempts > 0);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    println!("\nLORRY_TLS_PORT={}", listener.local_addr().unwrap().port());
    std::io::stdout().flush().unwrap();
    if scenario == "tls-failure" {
        for _ in 0..attempts {
            let (mut socket, _) = listener.accept().unwrap();
            socket.write_all(b"not TLS").unwrap();
        }
        return;
    }
    if scenario == "large" {
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n".to_vec();
        response.resize(response.len() + 1024 * 1024, b'x');
        for _ in 0..attempts {
            serve_one(
                listener.try_clone().unwrap(),
                &response,
                Duration::ZERO,
                CERTIFICATE,
                PRIVATE_KEY,
            );
        }
        return;
    }
    let (response, delay) = match scenario.as_str() {
        "success" => (
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".as_slice(),
            Duration::ZERO,
        ),
        "redirect" => (
            b"HTTP/1.1 302 Found\r\nContent-Length: 4\r\n\
              Location: /next\r\n\r\nbody"
                .as_slice(),
            Duration::ZERO,
        ),
        "chunked" => (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              3\r\nabc\r\n2;test=yes\r\nde\r\n0\r\nTrailer: yes\r\n\r\n"
                .as_slice(),
            Duration::ZERO,
        ),
        "close" => (
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil close".as_slice(),
            Duration::ZERO,
        ),
        "stall" => (
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            Duration::from_secs(2),
        ),
        "hostname" => (
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            Duration::ZERO,
        ),
        "truncated" => (
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc".as_slice(),
            Duration::ZERO,
        ),
        "malformed" => (b"NOT HTTP\r\n\r\n".as_slice(), Duration::ZERO),
        _ => panic!("unknown TLS server scenario `{scenario}`"),
    };
    let (certificate, private_key) = if scenario == "hostname" {
        (HOSTNAME_CERTIFICATE, HOSTNAME_PRIVATE_KEY)
    } else {
        (CERTIFICATE, PRIVATE_KEY)
    };
    for _ in 0..attempts {
        serve_one(
            listener.try_clone().unwrap(),
            response,
            delay,
            certificate,
            private_key,
        );
    }
}

fn options(url: String) -> Options {
    Options {
        ca_cert: Some(fixture_path("test-ca.pem")),
        url,
        connect_timeout: Duration::from_secs(2),
        max_time: Some(Duration::from_secs(3)),
        speed_time: Some(Duration::from_secs(2)),
        ..Options::default()
    }
}

#[test]
fn obtains_distinct_system_random_values() {
    let mut first = [0u8; 64];
    let mut second = [0u8; 64];
    let random = aws_lc_rs::default_provider().secure_random;
    random.fill(&mut first).unwrap();
    random.fill(&mut second).unwrap();
    assert_ne!(first, [0; 64]);
    assert_ne!(first, second);
}

#[test]
fn transfers_a_verified_https_response() {
    let (url, server) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let mut body = Vec::new();
    let info = curl::transfer(&options(url.clone()), None, &mut body).unwrap();
    server.join().unwrap();
    assert_eq!(body, b"hello");
    assert_eq!(info.response_code, 200);
    assert_eq!(info.url_effective, url);
    assert_eq!(info.size_download, 5);
}

#[test]
fn binary_separates_body_and_write_out_trailer() {
    let (url, server) = serve(
        b"HTTP/1.1 302 Found\r\nContent-Length: 4\r\n\
          Location: /next\r\n\r\nbody",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_curl"))
        .args([
            "--silent",
            "--show-error",
            "--cacert",
            fixture_path("test-ca.pem").to_str().unwrap(),
            "--write-out",
            "%{stderr}\\nstatus=%{response_code}\\nurl=%{url_effective}\\nredirect=%{redirect_url}\\nsize=%{size_download}\\n",
            "--url",
            &url,
        ])
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"body");
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!(
            "\nstatus=302\nurl={url}\nredirect=https://{}/next\nsize=4\n",
            url.strip_prefix("https://")
                .unwrap()
                .split('/')
                .next()
                .unwrap()
        )
    );
}

#[test]
fn rejects_an_untrusted_server_certificate() {
    let (url, server) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let mut options = options(url);
    options.ca_cert = Some(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../img_files/motor-os-base/system/cfg/ssl/ssl-cert.pem"),
    );
    let error = curl::transfer(&options, None, &mut Vec::new()).unwrap_err();
    server.join().unwrap();
    assert_eq!(error.code(), CurlError::CERTIFICATE);
}

#[test]
fn rejects_a_server_certificate_for_another_host() {
    let (url, server) = serve_with_identity(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        Duration::ZERO,
        HOSTNAME_CERTIFICATE,
        HOSTNAME_PRIVATE_KEY,
    );
    let mut options = options(url);
    options.ca_cert = Some(fixture_path("hostname-ca.pem"));
    let error = curl::transfer(&options, None, &mut Vec::new()).unwrap_err();
    server.join().unwrap();
    assert_eq!(error.code(), CurlError::CERTIFICATE);
}

#[test]
fn transfers_chunked_and_close_delimited_responses() {
    for (response, expected) in [
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
                .as_slice(),
            b"abcde".as_slice(),
        ),
        (
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil close".as_slice(),
            b"until close".as_slice(),
        ),
    ] {
        let (url, server) = serve(response);
        let mut body = Vec::new();
        let info = curl::transfer(&options(url), None, &mut body).unwrap();
        server.join().unwrap();
        assert_eq!(body, expected);
        assert_eq!(info.size_download, expected.len() as u64);
    }
}

#[test]
fn rejects_malformed_and_truncated_https_responses() {
    for response in [
        b"NOT HTTP\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc".as_slice(),
    ] {
        let (url, server) = serve(response);
        let error = curl::transfer(&options(url), None, &mut Vec::new()).unwrap_err();
        server.join().unwrap();
        assert_eq!(error.code(), CurlError::RECEIVE);
    }
}

#[test]
fn enforces_the_total_transfer_timeout() {
    let (url, server) = serve_after(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        Duration::from_secs(2),
    );
    let mut options = options(url);
    options.max_time = Some(Duration::from_secs(1));
    let error = curl::transfer(&options, None, &mut Vec::new()).unwrap_err();
    server.join().unwrap();
    assert_eq!(error.code(), CurlError::TIMEOUT);
}

/// A streaming POST whose body arrives on stdin,
/// whose Authorization header reaches the argument vector only as a
/// variable name, and whose response comes back head first (`--include`).
#[test]
fn binary_posts_stdin_body_with_expanded_secret_and_streams_the_head() {
    use std::process::Stdio;

    let (url, server) = serve_capture(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
          Content-Length: 15\r\n\r\n{\"answer\":\"ok\"}",
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_curl"))
        .args([
            "--disable",
            "--silent",
            "--show-error",
            "--no-buffer",
            "--include",
            "--http1.1",
            "--noproxy",
            "*",
            "--header",
            "Expect:",
            "--header",
            "Accept-Encoding: identity",
            "--cacert",
            fixture_path("test-ca.pem").to_str().unwrap(),
            "--header",
            "Content-Type: application/json",
            "--variable",
            "%CURL_HTTPS_TEST_KEY",
            "--expand-header",
            "Authorization: Bearer {{CURL_HTTPS_TEST_KEY}}",
            "--data-binary",
            "@-",
            &url,
        ])
        .env("CURL_HTTPS_TEST_KEY", "sk-or-test-1234")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"{\"model\":\"x\",\"messages\":[]}")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let request = server.join().unwrap();

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        stdout,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
         Content-Length: 15\r\n\r\n{\"answer\":\"ok\"}"
    );

    let request = String::from_utf8(request).unwrap();
    assert!(
        request.starts_with("POST /object HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        request.contains("\r\nAuthorization: Bearer sk-or-test-1234\r\n"),
        "the expanded secret must reach the server"
    );
    assert!(
        request.contains("\r\nContent-Type: application/json\r\n"),
        "{request}"
    );
    assert!(request.contains("\r\nContent-Length: 27\r\n"), "{request}");
    assert!(
        !request.contains("Expect"),
        "the removal form must hold: {request}"
    );
    assert!(
        request.ends_with("{\"model\":\"x\",\"messages\":[]}"),
        "{request}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn matches_upstream_curl_for_supported_success_output() {
    fn run(program: &str, url: &str) -> std::process::Output {
        Command::new(program)
            .args([
                "--disable",
                "--silent",
                "--show-error",
                "--http1.1",
                "--cacert",
                fixture_path("test-ca.pem").to_str().unwrap(),
                "--output",
                "-",
                "--write-out",
                "\\n%{response_code}|%{redirect_url}|%{size_download}",
                "--url",
                url,
            ])
            .output()
            .unwrap()
    }

    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let (upstream_url, upstream_server) = serve(response);
    let upstream = run("curl", &upstream_url);
    upstream_server.join().unwrap();

    let (motor_url, motor_server) = serve(response);
    let motor = run(env!("CARGO_BIN_EXE_curl"), &motor_url);
    motor_server.join().unwrap();

    assert!(upstream.status.success(), "{upstream:?}");
    assert!(motor.status.success(), "{motor:?}");
    assert_eq!(motor.stdout, upstream.stdout);
    assert_eq!(motor.stderr, upstream.stderr);
}

#[test]
fn binary_follows_https_redirects_and_strips_cross_origin_credentials() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let cdn_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cdn_addr = cdn_listener.local_addr().unwrap();

    let cdn_url = format!("https://{cdn_addr}/asset.tar.zst?sig=1#download");
    let hop2_response = format!(
        "HTTP/1.1 302 Found\r\nLocation: {cdn_url}\r\nContent-Length: 11\r\n\r\nredirecting"
    )
    .into_bytes();

    let origin_server = Server::spawn(origin_listener, move |origin_listener| {
        let first = serve_one(
            origin_listener.try_clone().unwrap(),
            b"HTTP/1.1 302 Found\r\nLocation: ../download/1.99.1-7/asset.tar.zst\r\nContent-Length: 4\r\n\r\nhop1",
            Duration::ZERO,
            CERTIFICATE,
            PRIVATE_KEY,
        );
        assert!(!first.is_empty(), "client exited before the first request");
        let second = serve_one(
            origin_listener,
            &hop2_response,
            Duration::ZERO,
            CERTIFICATE,
            PRIVATE_KEY,
        );
        (first, second)
    });
    let cdn_server = Server::spawn(cdn_listener, |cdn_listener| {
        serve_one(
            cdn_listener,
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 13\r\n\r\narchive-bytes",
            Duration::ZERO,
            CERTIFICATE,
            PRIVATE_KEY,
        )
    });

    let start_url = format!("https://{origin_addr}/releases/latest/asset.tar.zst");
    let output = Command::new(env!("CARGO_BIN_EXE_curl"))
        .args([
            "-L",
            "--silent",
            "--show-error",
            "--max-time",
            "3",
            "--cacert",
            fixture_path("test-ca.pem").to_str().unwrap(),
            "--header",
            "Authorization: Bearer secret-token",
            "--header",
            "Cookie: session=abc",
            "--write-out",
            "%{stderr}%{response_code}|%{url_effective}|%{redirect_url}|%{size_download}",
            &start_url,
        ])
        .output();

    let origin = origin_server.join();
    let cdn = cdn_server.join();
    let output = output.unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"archive-bytes");
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!("200|{cdn_url}||13")
    );

    let (first_req, second_req) = origin.unwrap();
    let cdn_req = cdn.unwrap();
    let first_req = String::from_utf8(first_req).unwrap();
    let second_req = String::from_utf8(second_req).unwrap();
    let cdn_req = String::from_utf8(cdn_req).unwrap();
    assert!(
        first_req.starts_with("GET /releases/latest/asset.tar.zst HTTP/1.1\r\n"),
        "{first_req}"
    );
    assert!(
        second_req.starts_with("GET /releases/download/1.99.1-7/asset.tar.zst HTTP/1.1\r\n"),
        "{second_req}"
    );
    assert!(
        second_req.contains("\r\nAuthorization: Bearer secret-token\r\n")
            && second_req.contains("\r\nCookie: session=abc\r\n"),
        "same-origin redirect keeps credentials: {second_req}"
    );
    assert!(
        cdn_req.starts_with("GET /asset.tar.zst?sig=1 HTTP/1.1\r\n"),
        "{cdn_req}"
    );
    assert!(
        !cdn_req.to_ascii_lowercase().contains("authorization")
            && !cdn_req.to_ascii_lowercase().contains("cookie"),
        "cross-origin redirect must strip credentials: {cdn_req}"
    );
}

#[test]
fn location_refuses_https_to_http_downgrade_under_default_protocol_policy() {
    let plain_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    plain_listener.set_nonblocking(true).unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    let downgrade = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://{plain_addr}/plain\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes();

    let https_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let https_addr = https_listener.local_addr().unwrap();
    let server = Server::spawn(https_listener, move |https_listener| {
        serve_one(
            https_listener,
            &downgrade,
            Duration::ZERO,
            CERTIFICATE,
            PRIVATE_KEY,
        );
    });

    let mut opts = options(format!("https://{https_addr}/start"));
    opts.follow_redirects = true;
    let result = curl::transfer(&opts, None, &mut Vec::new());
    server.join().unwrap();
    assert_eq!(result.unwrap_err().code(), CurlError::UNSUPPORTED_PROTOCOL);
    assert_eq!(
        plain_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
