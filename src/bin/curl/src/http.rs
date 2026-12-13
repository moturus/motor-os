use std::cell::Cell;
use std::io::{self, BufRead, BufReader, Read, Write};

use crate::{CurlError, CurlResult, HttpUrl, Options};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 200;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    pub status: u16,
    /// Bytes as received where they are reported as received: a server is
    /// not held to UTF-8 in a header value.
    pub redirect_url: Vec<u8>,
    pub content_type: Vec<u8>,
    pub body_size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum HopResponse {
    Final(Response),
    Redirect { status: u16, location: Vec<u8> },
}

/// Write the request head and body. A body makes it a POST with a
/// Content-Length; the built-in headers give way to a caller's `--header` of
/// the same name, or to its removal form, except the ones that frame the
/// message itself (Host, Connection, Content-Length — the parser refuses
/// those as arguments).
pub fn write_request(
    stream: &mut impl Write,
    url: &HttpUrl,
    options: &Options,
    body: Option<&[u8]>,
) -> CurlResult<()> {
    write_request_for_origin(stream, url, options, body, true, &Cell::new(0))
}

/// `transferred` counts the body bytes as they leave: with those received,
/// they are what the low-speed limit is measured on.
pub(crate) fn write_request_for_origin(
    stream: &mut impl Write,
    url: &HttpUrl,
    options: &Options,
    body: Option<&[u8]>,
    same_origin: bool,
    transferred: &Cell<u64>,
) -> CurlResult<()> {
    let method = if body.is_some() { "POST" } else { "GET" };
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\n",
        url.request_target(),
        url.authority(),
    );
    // Credentials in the URL authenticate, as in upstream curl, unless the
    // caller sets or removes the header, and never on another origin.
    let managed = |name: &str| {
        let given = options.headers.iter().map(|(have, _)| have);
        given
            .chain(&options.suppressed)
            .any(|have| have.eq_ignore_ascii_case(name))
    };
    if same_origin
        && !managed("authorization")
        && let Some((user, password)) = url.credentials()
    {
        let login = [user, b":", password].concat();
        head.push_str(&format!("Authorization: Basic {}\r\n", base64(&login)));
    }
    let defaults = [
        ("User-Agent", options.user_agent.as_str()),
        ("Accept", "*/*"),
        ("Accept-Encoding", "identity"),
    ];
    for (name, value) in defaults {
        let given = options
            .headers
            .iter()
            .any(|(have, _)| have.eq_ignore_ascii_case(name));
        let suppressed = options
            .suppressed
            .iter()
            .any(|s| s.eq_ignore_ascii_case(name));
        if !given && !suppressed {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("Connection: close\r\n");
    if let Some(body) = body {
        // What upstream curl sends for --data-binary, unless told otherwise.
        let typed = options
            .headers
            .iter()
            .any(|(have, _)| have.eq_ignore_ascii_case("content-type"))
            || options
                .suppressed
                .iter()
                .any(|s| s.eq_ignore_ascii_case("content-type"));
        if !typed {
            head.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        }
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (name, value) in &options.headers {
        if !same_origin && is_sensitive_header(name) {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let send = |error| CurlError::from_io(error, CurlError::SEND, "failed sending HTTP request");
    stream.write_all(head.as_bytes()).map_err(send)?;
    let mut body = body.unwrap_or_default();
    while !body.is_empty() {
        let count = match stream.write(body) {
            Ok(0) => return Err(send(io::ErrorKind::WriteZero.into())),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(send(error)),
        };
        transferred.set(transferred.get() + count as u64);
        body = &body[count..];
    }
    Ok(())
}

/// Receive the response, pushing the body into `output` as it arrives. With
/// `include`, the raw head — status line, headers, blank line, interim heads
/// too — goes to `output` first, byte for byte as the server sent it: that
/// is what `--include` promises, and a parsing consumer downstream gets the
/// reason phrase and every header this parser itself has no use for.
pub fn receive_response(
    stream: &mut impl Read,
    url: &HttpUrl,
    include: bool,
    output: &mut impl Write,
) -> CurlResult<Response> {
    match receive_hop(stream, url, include, false, output, &Cell::new(0))? {
        HopResponse::Final(response) => Ok(response),
        HopResponse::Redirect { .. } => unreachable!("redirect following is disabled"),
    }
}

/// `transferred` counts the body bytes received, as it does those sent.
pub(crate) fn receive_hop(
    stream: &mut impl Read,
    url: &HttpUrl,
    include: bool,
    follow_redirects: bool,
    output: &mut impl Write,
    transferred: &Cell<u64>,
) -> CurlResult<HopResponse> {
    let mut reader = BufReader::new(stream);
    let head = loop {
        let mut raw = Vec::new();
        let head = read_head(&mut reader, include.then_some(&mut raw))?;
        crate::verbose(
            2,
            &format!(
                "received HTTP head: status {}, chunked {}, content length {:?}",
                head.status, head.chunked, head.content_length
            ),
        );
        if include {
            write_body(output, &raw)?;
        }
        if (100..200).contains(&head.status) && head.status != 101 {
            continue;
        }
        break head;
    };

    // Each request sends Connection: close. The next hop gets a new socket,
    // so there is no need to drain a redirect body before following it.
    if follow_redirects
        && (300..400).contains(&head.status)
        && let Some(location) = &head.location
    {
        return Ok(HopResponse::Redirect {
            status: head.status,
            location: location.clone(),
        });
    }

    let body_size = if (100..200).contains(&head.status) || head.status == 204 || head.status == 304
    {
        0
    } else if head.chunked {
        copy_chunked(&mut reader, output, transferred)?
    } else if let Some(length) = head.content_length {
        copy_exact(&mut reader, output, length, transferred)?
    } else {
        copy_to_end(&mut reader, output, transferred)?
    };
    let redirect_url = head
        .location
        .map(|location| url.redirect_url(location))
        .unwrap_or_default();
    Ok(HopResponse::Final(Response {
        status: head.status,
        redirect_url,
        content_type: head.content_type.unwrap_or_default(),
        body_size,
    }))
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .fold(0_u32, |group, byte| group << 8 | u32::from(*byte))
            << (8 * (3 - chunk.len()));
        for index in 0..4 {
            let sextet = (group >> (18 - 6 * index)) & 63;
            match index <= chunk.len() {
                true => encoded.push(char::from(ALPHABET[sextet as usize])),
                false => encoded.push('='),
            }
        }
    }
    encoded
}

fn is_sensitive_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
}

struct Head {
    status: u16,
    content_length: Option<u64>,
    chunked: bool,
    location: Option<Vec<u8>>,
    content_type: Option<Vec<u8>>,
}

fn read_head(reader: &mut impl BufRead, mut raw: Option<&mut Vec<u8>>) -> CurlResult<Head> {
    let mut consumed = 0;
    if reader
        .fill_buf()
        .map_err(|error| CurlError::from_io(error, CurlError::RECEIVE, "failed reading response"))?
        .is_empty()
    {
        return Err(CurlError::new(
            CurlError::EMPTY_REPLY,
            "server returned an empty response",
        ));
    }
    let mut read_line = |consumed: &mut usize| -> CurlResult<Vec<u8>> {
        let line = read_line(reader, consumed)?;
        if let Some(raw) = raw.as_deref_mut() {
            // `read_line` verified the CRLF before trimming it, so this
            // reconstructs the wire bytes exactly.
            raw.extend_from_slice(&line);
            raw.extend_from_slice(b"\r\n");
        }
        Ok(line)
    };
    let status_line = read_line(&mut consumed)?;
    let status = parse_status(&status_line)?;
    let mut content_length = None;
    let mut chunked = false;
    let mut location = None;
    let mut content_type = None;

    for count in 0..=MAX_HEADERS {
        let line = read_line(&mut consumed)?;
        if line.is_empty() {
            if chunked && content_length.is_some() {
                return Err(receive_error(
                    "response has both Transfer-Encoding and Content-Length",
                ));
            }
            return Ok(Head {
                status,
                content_length,
                chunked,
                location,
                content_type,
            });
        }
        if count == MAX_HEADERS {
            return Err(receive_error("response has too many headers"));
        }
        let (name, value) = parse_header(&line)?;
        match name.as_str() {
            "content-length" => {
                let parsed = std::str::from_utf8(value)
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
                    .ok_or_else(|| receive_error("invalid Content-Length"))?;
                if content_length
                    .replace(parsed)
                    .is_some_and(|old| old != parsed)
                {
                    return Err(receive_error("conflicting Content-Length headers"));
                }
            }
            "transfer-encoding" => {
                if !value.eq_ignore_ascii_case(b"chunked") {
                    return Err(receive_error("unsupported Transfer-Encoding"));
                }
                if std::mem::replace(&mut chunked, true) {
                    return Err(receive_error("duplicate Transfer-Encoding header"));
                }
            }
            "location" if location.is_none() && !value.is_empty() => {
                location = Some(value.to_vec());
            }
            "content-type" => {
                if content_type.replace(value.to_vec()).is_some() {
                    return Err(receive_error("duplicate Content-Type header"));
                }
            }
            _ => {}
        }
    }
    unreachable!()
}

fn read_line(reader: &mut impl BufRead, consumed: &mut usize) -> CurlResult<Vec<u8>> {
    let mut line = Vec::new();
    let count = reader.read_until(b'\n', &mut line).map_err(|error| {
        CurlError::from_io(error, CurlError::RECEIVE, "failed reading response")
    })?;
    if count == 0 {
        return Err(receive_error("response ended before the header block"));
    }
    *consumed += count;
    if *consumed > MAX_HEADER_BYTES {
        return Err(receive_error("response headers are too large"));
    }
    if !line.ends_with(b"\r\n") {
        return Err(receive_error("response header line is not CRLF terminated"));
    }
    line.truncate(line.len() - 2);
    Ok(line)
}

fn parse_status(line: &[u8]) -> CurlResult<u16> {
    if line.len() < 12
        || (!line.starts_with(b"HTTP/1.1 ") && !line.starts_with(b"HTTP/1.0 "))
        || !line[9..12].iter().all(u8::is_ascii_digit)
        || line.get(12).is_some_and(|byte| *byte != b' ')
    {
        return Err(receive_error("invalid HTTP status line"));
    }
    Ok(u16::from(line[9] - b'0') * 100
        + u16::from(line[10] - b'0') * 10
        + u16::from(line[11] - b'0'))
}

/// The lowercase name and the value without the blanks around it. The value
/// is bytes: upstream curl does not require UTF-8 of a server either.
fn parse_header(line: &[u8]) -> CurlResult<(String, &[u8])> {
    let colon = line
        .iter()
        .position(|byte| *byte == b':')
        .ok_or_else(|| receive_error("malformed response header"))?;
    let name = &line[..colon];
    let value = &line[colon + 1..];
    if name.is_empty() || !name.iter().all(|byte| is_token(*byte)) {
        return Err(receive_error("invalid response header name"));
    }
    // Upstream takes every byte but NUL in a value, and ends the value at a
    // stray carriage return.
    if value.contains(&0) {
        return Err(CurlError::new(
            CurlError::WEIRD_SERVER_REPLY,
            "NUL byte in a response header",
        ));
    }
    let value = value
        .split(|byte| *byte == b'\r')
        .next()
        .unwrap_or_default();
    let blank = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let start = value.iter().position(|byte| !blank(byte));
    let end = value.iter().rposition(|byte| !blank(byte));
    let value = match (start, end) {
        (Some(start), Some(end)) => &value[start..=end],
        _ => &[],
    };
    Ok((String::from_utf8_lossy(name).to_ascii_lowercase(), value))
}

pub(crate) fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn copy_exact(
    reader: &mut impl Read,
    output: &mut impl Write,
    mut remaining: u64,
    transferred: &Cell<u64>,
) -> CurlResult<u64> {
    let total = remaining;
    let mut buffer = [0; 16 * 1024];
    while remaining != 0 {
        let wanted = usize::try_from(remaining.min(buffer.len() as u64)).unwrap();
        let count = reader.read(&mut buffer[..wanted]).map_err(|error| {
            CurlError::from_io(error, CurlError::RECEIVE, "failed reading response body")
        })?;
        if count == 0 {
            return Err(receive_error("response body ended before Content-Length"));
        }
        write_body(output, &buffer[..count])?;
        transferred.set(transferred.get() + count as u64);
        remaining -= count as u64;
    }
    Ok(total)
}

fn copy_to_end(
    reader: &mut impl Read,
    output: &mut impl Write,
    transferred: &Cell<u64>,
) -> CurlResult<u64> {
    let mut total = 0_u64;
    let mut buffer = [0; 16 * 1024];
    loop {
        let count = reader.read(&mut buffer).map_err(|error| {
            CurlError::from_io(error, CurlError::RECEIVE, "failed reading response body")
        })?;
        if count == 0 {
            return Ok(total);
        }
        write_body(output, &buffer[..count])?;
        transferred.set(transferred.get() + count as u64);
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| receive_error("response body is too large"))?;
    }
}

fn copy_chunked(
    reader: &mut impl BufRead,
    output: &mut impl Write,
    transferred: &Cell<u64>,
) -> CurlResult<u64> {
    let mut total = 0_u64;
    loop {
        let mut consumed = 0;
        let line = read_line(reader, &mut consumed)?;
        let size_text = line.split(|byte| *byte == b';').next().unwrap_or_default();
        let size_text = std::str::from_utf8(size_text)
            .map_err(|_| receive_error("invalid chunk size"))?
            .trim();
        let size =
            u64::from_str_radix(size_text, 16).map_err(|_| receive_error("invalid chunk size"))?;
        crate::verbose(2, &format!("received HTTP chunk header: {size} bytes"));
        if size == 0 {
            read_trailers(reader)?;
            return Ok(total);
        }
        copy_exact(reader, output, size, transferred)?;
        let mut ending = [0; 2];
        reader.read_exact(&mut ending).map_err(|error| {
            CurlError::from_io(error, CurlError::RECEIVE, "failed reading chunk ending")
        })?;
        if ending != *b"\r\n" {
            return Err(receive_error("invalid chunk ending"));
        }
        total = total
            .checked_add(size)
            .ok_or_else(|| receive_error("response body is too large"))?;
    }
}

fn read_trailers(reader: &mut impl BufRead) -> CurlResult<()> {
    let mut consumed = 0;
    for count in 0..=MAX_HEADERS {
        let line = read_line(reader, &mut consumed)?;
        if line.is_empty() {
            return Ok(());
        }
        if count == MAX_HEADERS {
            return Err(receive_error("response has too many trailers"));
        }
        parse_header(&line)?;
    }
    unreachable!()
}

fn write_body(output: &mut impl Write, bytes: &[u8]) -> CurlResult<()> {
    crate::verbose(
        3,
        &format!("writing {} response bytes to stdout", bytes.len()),
    );
    output.write_all(bytes).map_err(|error| {
        CurlError::from_io(
            error,
            CurlError::LOCAL_WRITE,
            "failed writing response body",
        )
    })?;
    crate::verbose(3, "response bytes written to stdout");
    Ok(())
}

fn receive_error(message: impl Into<String>) -> CurlError {
    CurlError::new(CurlError::RECEIVE, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receive(response: &[u8]) -> CurlResult<(Response, Vec<u8>)> {
        let url = HttpUrl::parse("https://example.test/old/path").unwrap();
        let mut body = Vec::new();
        let response = receive_response(&mut &*response, &url, false, &mut body)?;
        Ok((response, body))
    }

    fn render(options: &Options, body: Option<&[u8]>) -> String {
        let url = HttpUrl::parse("https://example.test:8443/a?q=1").unwrap();
        let mut request = Vec::new();
        write_request(&mut request, &url, options, body).unwrap();
        String::from_utf8(request).unwrap()
    }

    #[test]
    fn renders_fixed_get_request() {
        let options = Options {
            user_agent: "lorry/0.1.0".to_owned(),
            ..Options::default()
        };
        assert_eq!(
            render(&options, None),
            "GET /a?q=1 HTTP/1.1\r\nHost: example.test:8443\r\n\
             User-Agent: lorry/0.1.0\r\nAccept: */*\r\n\
             Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn renders_a_post_with_headers_a_body_and_the_framing() {
        let options = Options {
            user_agent: "curl/0.2.0".to_owned(),
            headers: vec![
                ("Content-Type".to_owned(), "application/json".to_owned()),
                ("Authorization".to_owned(), "Bearer sk-x".to_owned()),
            ],
            ..Options::default()
        };
        assert_eq!(
            render(&options, Some(b"{\"a\":1}")),
            "POST /a?q=1 HTTP/1.1\r\nHost: example.test:8443\r\n\
             User-Agent: curl/0.2.0\r\nAccept: */*\r\n\
             Accept-Encoding: identity\r\nConnection: close\r\n\
             Content-Length: 7\r\n\
             Content-Type: application/json\r\nAuthorization: Bearer sk-x\r\n\r\n\
             {\"a\":1}"
        );
    }

    #[test]
    fn a_bodys_default_content_type_matches_upstream_curl() {
        let rendered = render(&Options::default(), Some(b"a=b"));
        assert!(
            rendered.contains("Content-Type: application/x-www-form-urlencoded\r\n"),
            "{rendered}"
        );
    }

    #[test]
    fn given_and_suppressed_headers_displace_the_defaults() {
        let options = Options {
            headers: vec![("Accept".to_owned(), "text/html".to_owned())],
            suppressed: vec!["accept-encoding".to_owned(), "user-agent".to_owned()],
            ..Options::default()
        };
        let rendered = render(&options, None);
        assert_eq!(
            rendered,
            "GET /a?q=1 HTTP/1.1\r\nHost: example.test:8443\r\n\
             Connection: close\r\nAccept: text/html\r\n\r\n"
        );
    }

    #[test]
    fn include_prefixes_the_raw_head_interim_heads_and_reason_intact() {
        let url = HttpUrl::parse("https://example.test/x").unwrap();
        let wire: &[u8] = b"HTTP/1.1 103 Early Hints\r\nLink: </y>\r\n\r\n\
                            HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\n\
                            Content-Length: 4\r\n\r\nbody";
        let mut output = Vec::new();
        let response = receive_response(&mut &*wire, &url, true, &mut output).unwrap();
        assert_eq!(response.status, 429);
        assert_eq!(response.body_size, 4);
        assert_eq!(output, wire, "--include must reproduce the wire bytes");
    }

    #[test]
    fn receives_content_length_and_redirect() {
        let (response, body) = receive(
            b"HTTP/1.1 302 Found\r\nContent-Length: 4\r\n\
              Content-Type: application/octet-stream\r\n\
              Location: ../new\r\n\r\nbody",
        )
        .unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(response.redirect_url, b"https://example.test/new");
        assert_eq!(response.content_type, b"application/octet-stream");
        assert_eq!(response.body_size, 4);
        assert_eq!(body, b"body");
    }

    #[test]
    fn follows_redirects_from_the_head_without_reading_the_body() {
        let url = HttpUrl::parse("https://example.test/start").unwrap();
        for status in [300, 302, 307, 399] {
            // The server has sent only the head. Reading a chunk would fail.
            let head = format!(
                "HTTP/1.1 {status} Redirect\r\nLocation: /next\r\nTransfer-Encoding: chunked\r\n\r\n"
            );
            let mut output = Vec::new();
            let hop = receive_hop(
                &mut head.as_bytes(),
                &url,
                true,
                true,
                &mut output,
                &Cell::new(0),
            )
            .unwrap();
            assert_eq!(output, head.as_bytes());
            assert_eq!(
                hop,
                HopResponse::Redirect {
                    status,
                    location: b"/next".to_vec(),
                }
            );
        }
    }

    #[test]
    fn returns_the_body_when_there_is_no_redirect_to_follow() {
        let url = HttpUrl::parse("https://example.test/start").unwrap();
        for (status, location) in [
            (302, "Location:  \t\r\n"),
            (302, ""),
            (201, "Location: /new\r\n"),
        ] {
            let wire = format!("HTTP/1.1 {status} Test\r\n{location}Content-Length: 4\r\n\r\nbody");
            let mut output = Vec::new();
            let hop = receive_hop(
                &mut wire.as_bytes(),
                &url,
                false,
                true,
                &mut output,
                &Cell::new(0),
            )
            .unwrap();
            let HopResponse::Final(response) = hop else {
                panic!("unexpected redirect for {wire:?}");
            };
            assert_eq!(response.status, status);
            assert_eq!(response.body_size, 4);
            assert_eq!(output, b"body");
        }
    }

    /// A server is not held to UTF-8, or to printable bytes, in a header
    /// value. Upstream curl reports such bytes as received and encodes them
    /// in a relative `Location`.
    #[test]
    fn takes_header_values_as_bytes() {
        let url = HttpUrl::parse("https://example.test/dir/doc").unwrap();
        let wire = b"HTTP/1.1 302 Found\r\nContent-Type: text/\xff\x01\x7f \r\n\
                     X-Odd:\t\xfe\x1b\r\nLocation:  /lat\xe9 x?\x7f \r\n\
                     Content-Length: 0\r\n\r\n";
        let mut output = Vec::new();
        let response = receive_response(&mut &wire[..], &url, false, &mut output).unwrap();
        assert_eq!(response.content_type, b"text/\xff\x01\x7f");
        assert_eq!(
            response.redirect_url,
            b"https://example.test/lat%E9%20x?%7F"
        );
        let unused = Cell::new(0);
        let hop = receive_hop(&mut &wire[..], &url, false, true, &mut output, &unused).unwrap();
        let HopResponse::Redirect { location, .. } = hop else {
            panic!("expected a redirect");
        };
        assert_eq!(location, b"/lat\xe9 x?\x7f");

        // A stray carriage return ends the value; a NUL is refused.
        let wire = b"HTTP/1.1 200 OK\r\nContent-Type: a\rb\r\nContent-Length: 0\r\n\r\n";
        let response = receive_response(&mut &wire[..], &url, false, &mut output).unwrap();
        assert_eq!(response.content_type, b"a");
        let wire = b"HTTP/1.1 200 OK\r\nX-Odd: a\0b\r\n\r\n";
        let error = receive_response(&mut &wire[..], &url, false, &mut output).unwrap_err();
        assert_eq!(error.code(), CurlError::WEIRD_SERVER_REPLY);
    }

    #[test]
    fn authenticates_with_url_credentials_on_the_same_origin_only() {
        let request = |url: &str, options: &Options, same_origin| {
            let url = HttpUrl::parse(url).unwrap();
            let mut request = Vec::new();
            let unused = Cell::new(0);
            write_request_for_origin(&mut request, &url, options, None, same_origin, &unused)
                .unwrap();
            String::from_utf8(request).unwrap()
        };
        let plain = Options::default();
        // The values are what upstream curl 8.18 sends for the same URLs.
        for (login, header) in [
            ("user:pw@", "Authorization: Basic dXNlcjpwdw==\r\n"),
            ("user@", "Authorization: Basic dXNlcjo=\r\n"),
            (":pw@", "Authorization: Basic OnB3\r\n"),
            ("@", "Authorization: Basic Og==\r\n"),
            (
                "us%40er:p%3Aw%20x@",
                "Authorization: Basic dXNAZXI6cDp3IHg=\r\n",
            ),
        ] {
            let sent = request(&format!("http://{login}Example.test/a"), &plain, true);
            let expected = format!("GET /a HTTP/1.1\r\nHost: Example.test\r\n{header}User-Agent");
            assert!(sent.starts_with(&expected), "{sent}");
        }
        let sent = request("http://example.test/a", &plain, true);
        assert!(!sent.contains("Authorization"), "{sent}");
        let sent = request("http://user:pw@example.test/a", &plain, false);
        assert!(!sent.contains("Authorization"), "{sent}");

        // The caller's own header, or its removal, takes the place.
        let given = Options {
            headers: vec![("authorization".to_owned(), "Bearer x".to_owned())],
            ..Options::default()
        };
        let sent = request("http://user:pw@example.test/a", &given, true);
        assert!(!sent.contains("Basic"), "{sent}");
        assert!(sent.contains("authorization: Bearer x\r\n"), "{sent}");
        let removed = Options {
            suppressed: vec!["authorization".to_owned()],
            ..Options::default()
        };
        let sent = request("http://user:pw@example.test/a", &removed, true);
        assert!(
            !sent.to_ascii_lowercase().contains("authorization"),
            "{sent}"
        );
    }

    #[test]
    fn receives_chunked_and_close_delimited_bodies() {
        let (response, body) = receive(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              3\r\nabc\r\n2;extension=x\r\nde\r\n0\r\nTrailer: yes\r\n\r\n",
        )
        .unwrap();
        assert_eq!(response.body_size, 5);
        assert_eq!(body, b"abcde");

        let (response, body) =
            receive(b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nclose body").unwrap();
        assert_eq!(response.body_size, 10);
        assert_eq!(body, b"close body");
    }

    #[test]
    fn handles_interim_and_bodyless_responses() {
        let (response, body) = receive(
            b"HTTP/1.1 100 Continue\r\nX-Test: yes\r\n\r\n\
              HTTP/1.1 204 No Content\r\nContent-Length: 12\r\n\r\n",
        )
        .unwrap();
        assert_eq!(response.status, 204);
        assert_eq!(response.body_size, 0);
        assert!(body.is_empty());
    }

    #[test]
    fn rejects_ambiguous_malformed_and_truncated_responses() {
        for response in [
            &b""[..],
            &b"NOT HTTP\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\n\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\
                Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nbody"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                Content-Type: text/html\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                2\r\na\r\n0\r\n\r\n"[..],
        ] {
            assert!(receive(response).is_err());
        }
    }
}
