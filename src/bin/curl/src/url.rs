use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{CurlError, CurlResult};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    // Schemes are case-insensitive (RFC 3986 §3.1).
    fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("http") {
            Some(Self::Http)
        } else if name.eq_ignore_ascii_case("https") {
            Some(Self::Https)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// Where a URL comes from decides what upstream curl accepts in it, and
/// this parser follows upstream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Origin {
    /// `--url`: no spaces, and (stricter than upstream) ASCII only.
    CommandLine,
    /// A `Location` being followed: spaces and non-ASCII bytes are
    /// percent-encoded.
    Followed,
    /// A `Location` that `%{redirect_url}` only reports: nothing is encoded.
    Reported,
}

/// A parsed and normalized URL. Text that came from a `Location` holds one
/// `char` per byte, so that bytes that are not UTF-8 survive until they are
/// percent-encoded or reported as they were.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpUrl {
    /// The URL without its credentials: `%{url_effective}`.
    text: String,
    scheme: Scheme,
    /// `user[:password]@` as the URL carries it, or empty.
    login: String,
    /// Decoded user and password. Present, though empty, for `http://@host/`.
    credentials: Option<(Vec<u8>, Vec<u8>)>,
    /// Lowercase, for connecting and comparing.
    host: String,
    port: u16,
    /// The host as written, and the port if one was given: the `Host` header.
    authority: String,
    target: String,
}

impl HttpUrl {
    pub fn parse(value: &str) -> CurlResult<Self> {
        Self::parse_from(value, Origin::CommandLine)
    }

    fn parse_from(value: &str, origin: Origin) -> CurlResult<Self> {
        let acceptable = |c: char| match c {
            ' ' => origin == Origin::Followed,
            '!'..='~' => true,
            '\u{80}'..='\u{ff}' => origin != Origin::CommandLine,
            _ => false,
        };
        if !value.chars().all(acceptable) {
            return Err(malformed("URL contains invalid characters"));
        }
        // This client does not guess a missing scheme as upstream does.
        let name = scheme_name(value)
            .filter(|name| {
                origin != Origin::CommandLine || value[name.len() + 1..].starts_with('/')
            })
            .ok_or_else(|| malformed("only HTTP and HTTPS URLs are supported"))?;
        let scheme = Scheme::parse(name).ok_or_else(|| {
            CurlError::new(
                CurlError::UNSUPPORTED_PROTOCOL,
                format!("protocol `{}` is not supported", name.to_ascii_lowercase()),
            )
        })?;
        let rest = &value[name.len() + 1..];
        let slashes = rest.bytes().take_while(|byte| *byte == b'/').count();
        if !(1..=3).contains(&slashes) {
            return Err(malformed(
                "URL scheme is not followed by one to three slashes",
            ));
        }
        let (rest, fragment) = rest[slashes..]
            .split_once('#')
            .unwrap_or((&rest[slashes..], ""));
        let (authority, suffix) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let (login, authority) = match authority.split_once('@') {
            Some((login, authority)) => (Some(login), authority),
            None => (None, authority),
        };
        if login.is_some_and(|login| login.contains(' ')) {
            return Err(malformed("URL user information contains a space"));
        }
        let (host, port, authority) = parse_authority(authority, scheme.default_port())?;

        // Upstream stores the credentials of a URL it requests decoded and
        // writes them back encoded; one it only reports keeps them as sent.
        let credentials = login.map(|login| {
            let (user, password) = login.split_once(':').unwrap_or((login, ""));
            (percent_decode(user), percent_decode(password))
        });
        let login = match (&credentials, login) {
            (Some(_), Some(login)) if origin == Origin::Reported => format!("{login}@"),
            (Some((user, password)), _) => login_text(user, password),
            _ => String::new(),
        };

        let encode = |text: &str, in_query| match origin {
            Origin::Followed => percent_encode(text, in_query),
            _ => text.to_owned(),
        };
        let (path, query) = suffix.split_once('?').unwrap_or((suffix, ""));
        let mut target = remove_dot_segments(&encode(path, false));
        // An empty query or fragment is dropped, as upstream does.
        if !query.is_empty() {
            target.push('?');
            target.push_str(&encode(query, true));
        }
        let mut text = format!("{}://{authority}{target}", scheme.as_str());
        if !fragment.is_empty() {
            text.push('#');
            text.push_str(&encode(fragment, false));
        }
        Ok(Self {
            text,
            scheme,
            login,
            credentials,
            host,
            port,
            authority,
            target,
        })
    }

    /// The normalized URL without credentials, as `%{url_effective}` has it.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn request_target(&self) -> &str {
        &self.target
    }

    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// The decoded user and password, if the URL has user information.
    pub fn credentials(&self) -> Option<(&[u8], &[u8])> {
        self.credentials
            .as_ref()
            .map(|(user, password)| (user.as_slice(), password.as_slice()))
    }

    /// The URL a `Location` leads to when it is followed.
    pub fn redirect(&self, location: impl AsRef<[u8]>) -> CurlResult<Self> {
        self.resolve(location.as_ref(), Origin::Followed)
    }

    /// What `%{redirect_url}` reports for a `Location` that is not followed.
    /// As in upstream it keeps the credentials, and a header that does not
    /// parse is reported as the server sent it.
    pub fn redirect_url(&self, location: impl AsRef<[u8]>) -> Vec<u8> {
        let location = location.as_ref();
        match self.resolve(location, Origin::Reported) {
            Ok(url) => url.with_login().chars().map(|c| c as u8).collect(),
            Err(_) => location.to_vec(),
        }
    }

    fn with_login(&self) -> String {
        let root = self.scheme.as_str().len() + 3;
        format!("{}{}{}", &self.text[..root], self.login, &self.text[root..])
    }

    fn resolve(&self, location: &[u8], origin: Origin) -> CurlResult<Self> {
        if location.is_empty() {
            return Err(malformed("invalid redirect URL"));
        }
        let location: String = location.iter().map(|byte| char::from(*byte)).collect();
        if scheme_name(&location).is_some() {
            return Self::parse_from(&location, origin);
        }

        // A relative reference is always encoded, and keeps part of this
        // URL (RFC 3986 §5.2), credentials included.
        let reference = encode_reference(&location);
        let base = self.with_login();
        let root = self.scheme.as_str().len() + 3;
        let path = root + base[root..].find('/').unwrap();
        let (kept, reference) = match reference.strip_prefix("//") {
            Some(rest) => (root, rest),
            None => {
                let kept = match reference.as_bytes()[0] {
                    b'/' => path,
                    b'#' => base.find('#').unwrap_or(base.len()),
                    first => {
                        let end = base[path..].find(['?', '#']);
                        let end = end.map_or(base.len(), |end| path + end);
                        match first {
                            b'?' => end,
                            _ => base[..end].rfind('/').unwrap() + 1,
                        }
                    }
                };
                (kept, reference.as_str())
            }
        };
        Self::parse_from(&format!("{}{reference}", &base[..kept]), origin)
    }
}

/// The scheme of an absolute URL, as upstream curl recognizes one.
fn scheme_name(value: &str) -> Option<&str> {
    let (name, _) = value.split_once(':')?;
    let mut bytes = name.bytes();
    let valid = name.len() <= 40
        && bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte));
    valid.then_some(name)
}

/// The lowercase host, the port, and the authority as it is written back.
fn parse_authority(authority: &str, default_port: u16) -> CurlResult<(String, u16, String)> {
    let (host, text, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (address, port) = rest
            .split_once(']')
            .ok_or_else(|| malformed("unterminated IPv6 address"))?;
        let address = address
            .parse::<Ipv6Addr>()
            .map_err(|_| malformed("invalid IPv6 address"))?;
        let port = match port.strip_prefix(':') {
            Some(port) => Some(port),
            None if port.is_empty() => None,
            None => return Err(malformed("invalid characters after IPv6 address")),
        };
        (address.to_string(), format!("[{address}]"), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if host.is_empty() {
            return Err(malformed("URL has no host"));
        }
        validate_host(host)?;
        (host.to_ascii_lowercase(), host.to_owned(), port)
    };
    match port {
        Some(port) => {
            let port = parse_port(port)?;
            Ok((host, port, format!("{text}:{port}")))
        }
        None => Ok((host, default_port, text)),
    }
}

fn parse_port(value: &str) -> CurlResult<u16> {
    match value.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(malformed("invalid port")),
    }
}

fn validate_host(host: &str) -> CurlResult<()> {
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if host.len() > 253 {
        return Err(malformed("host name is too long"));
    }
    for label in host.split('.') {
        let valid = !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric);
        if !valid {
            return Err(malformed("invalid host name"));
        }
    }
    Ok(())
}

/// Percent-encode what a server may send unencoded in a `Location`, as
/// upstream curl does: a space is `%20` up to the first `?` and `+` after
/// it, a control or non-ASCII byte is `%XX`.
fn percent_encode(text: &str, mut in_query: bool) -> String {
    let mut encoded = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            ' ' if in_query => encoded.push('+'),
            ' ' => encoded.push_str("%20"),
            '!'..='~' => {
                in_query |= c == '?';
                encoded.push(c);
            }
            _ => encoded.push_str(&format!("%{:02X}", u32::from(c))),
        }
    }
    encoded
}

/// Encode a relative reference. The authority of `//host/path` is taken as
/// written, and is validated like any other.
fn encode_reference(reference: &str) -> String {
    let authority = reference
        .strip_prefix("//")
        .map_or(0, |rest| 2 + rest.find(['/', '?']).unwrap_or(rest.len()));
    let (authority, rest) = reference.split_at(authority);
    format!("{authority}{}", percent_encode(rest, false))
}

fn percent_decode(text: &str) -> Vec<u8> {
    let bytes: Vec<u8> = text.chars().map(|c| c as u8).collect();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let hex = |at: usize| {
            bytes
                .get(at)
                .and_then(|byte| char::from(*byte).to_digit(16))
        };
        if let (b'%', Some(high), Some(low)) = (bytes[index], hex(index + 1), hex(index + 2)) {
            decoded.push((high * 16 + low) as u8);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    decoded
}

/// `user[:password]@` with everything but unreserved characters encoded.
/// Upstream leaves it out when both are empty, and the colon when the
/// password is.
fn login_text(user: &[u8], password: &[u8]) -> String {
    let encode = |bytes: &[u8]| -> String {
        let unreserved = |byte: &u8| byte.is_ascii_alphanumeric() || b"-._~".contains(byte);
        bytes
            .iter()
            .map(|byte| match unreserved(byte) {
                true => char::from(*byte).to_string(),
                false => format!("%{byte:02X}"),
            })
            .collect()
    };
    match (user.is_empty(), password.is_empty()) {
        (true, true) => String::new(),
        (_, true) => format!("{}@", encode(user)),
        _ => format!("{}:{}@", encode(user), encode(password)),
    }
}

/// How many dots a path segment consists of, if of nothing else. Upstream
/// reads `%2e` as a dot here.
fn dots(mut segment: &str) -> Option<usize> {
    let mut count = 0;
    while !segment.is_empty() {
        segment = ["%2e", "%2E", "."]
            .iter()
            .find_map(|dot| segment.strip_prefix(dot))?;
        count += 1;
    }
    Some(count)
}

/// RFC 3986 §5.2.4. An empty path is `/`.
fn remove_dot_segments(path: &str) -> String {
    let mut segments = Vec::new();
    let mut directory = true;
    for segment in path.split('/').skip(1) {
        directory = true;
        match dots(segment) {
            Some(1) => {}
            Some(2) => {
                segments.pop();
            }
            _ => {
                segments.push(segment);
                directory = false;
            }
        }
    }
    if directory {
        segments.push("");
    }
    format!("/{}", segments.join("/"))
}

fn malformed(message: impl Into<String>) -> CurlError {
    CurlError::new(CurlError::MALFORMED_URL, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dns_ipv4_and_ipv6_urls() {
        let url = HttpUrl::parse("https://Crates.IO/index?q=1").unwrap();
        assert_eq!(url.host(), "crates.io");
        assert_eq!(url.port(), 443);
        // The host is sent and reported as written, as upstream does.
        assert_eq!(url.authority(), "Crates.IO");
        assert_eq!(url.as_str(), "https://Crates.IO/index?q=1");
        assert_eq!(url.request_target(), "/index?q=1");

        let url = HttpUrl::parse("https://127.0.0.1:8443").unwrap();
        assert_eq!(url.authority(), "127.0.0.1:8443");
        assert_eq!(url.request_target(), "/");

        let url = HttpUrl::parse("https://[::1]:443/?x").unwrap();
        assert_eq!(url.host(), "::1");
        assert_eq!(url.authority(), "[::1]:443");
        assert_eq!(url.request_target(), "/?x");
    }

    #[test]
    fn rejects_unsafe_or_malformed_urls() {
        for value in [
            "example.test/no-scheme",
            "http:example.test/",
            "http:////example.test/",
            "http://example.test:0/",
            "https://",
            "https://a@b@example.test/",
            "https://example.test:0/",
            "https://bad_name.test/",
            "https://[::1/",
            "https://example.test/\n",
            "https://example.test/a b",
            "https://example.test/caf\u{e9}",
        ] {
            let error = HttpUrl::parse(value).unwrap_err();
            assert_eq!(error.code(), CurlError::MALFORMED_URL, "{value}");
        }
        let error = HttpUrl::parse("ftp://example.test/").unwrap_err();
        assert_eq!(error.code(), CurlError::UNSUPPORTED_PROTOCOL);
    }

    /// Each pair is a `--url` and what upstream curl 8.18 reports as
    /// `%{url_effective}` for it; the request target is its path and query.
    #[test]
    fn normalizes_a_url_as_upstream_does() {
        for (value, text) in [
            (
                "HTTP://LocalHost:8080/a/../b/./c?",
                "http://LocalHost:8080/b/c",
            ),
            ("http://example.test/x?#", "http://example.test/x"),
            ("http://example.test/x#frag", "http://example.test/x#frag"),
            ("http:/example.test/one", "http://example.test/one"),
            ("http:///example.test/three", "http://example.test/three"),
            (
                "http://example.test/a/%2e%2e/b/%2E/c",
                "http://example.test/b/c",
            ),
            ("http://example.test/a/.%2e/b", "http://example.test/b"),
            ("http://example.test", "http://example.test/"),
            ("http://example.test?q=1", "http://example.test/?q=1"),
            (
                "http://example.test:080/zeros",
                "http://example.test:80/zeros",
            ),
            (
                "http://example.test/a%2fb%c3%a9",
                "http://example.test/a%2fb%c3%a9",
            ),
            ("http://user:pw@example.test/x", "http://example.test/x"),
            ("https://[0:0:0:0:0:0:0:1]/x", "https://[::1]/x"),
        ] {
            let url = HttpUrl::parse(value).unwrap();
            assert_eq!(url.as_str(), text, "{value}");
            let sent = text.split('#').next().unwrap();
            assert!(sent.ends_with(url.request_target()), "{value}");
        }
    }

    /// The decoded pairs are what upstream sends as Basic credentials, and
    /// the text is how it writes them back in `%{redirect_url}`.
    #[test]
    fn reads_credentials_from_the_user_information() {
        assert_eq!(
            HttpUrl::parse("http://example.test/")
                .unwrap()
                .credentials(),
            None
        );
        for (login, user, password, text) in [
            ("user:pw", "user", "pw", "user:pw@"),
            ("user", "user", "", "user@"),
            ("user:", "user", "", "user@"),
            (":pw", "", "pw", ":pw@"),
            ("", "", "", ""),
            (":", "", "", ""),
            ("a:b:c", "a", "b:c", "a:b%3Ac@"),
            ("us%40er:p%3Aw%20x", "us@er", "p:w x", "us%40er:p%3Aw%20x@"),
            ("u%2fs:p%0a", "u/s", "p\n", "u%2Fs:p%0A@"),
            ("us%zzer:p%4", "us%zzer", "p%4", "us%25zzer:p%254@"),
            ("us~er._-:p!w$", "us~er._-", "p!w$", "us~er._-:p%21w%24@"),
        ] {
            let url = HttpUrl::parse(&format!("http://{login}@example.test/a")).unwrap();
            assert_eq!(
                url.credentials(),
                Some((user.as_bytes(), password.as_bytes())),
                "{login}"
            );
            assert_eq!(url.as_str(), "http://example.test/a", "{login}");
            assert_eq!(
                url.redirect_url("b"),
                format!("http://{text}example.test/b").as_bytes(),
                "{login}"
            );
        }
    }

    /// A relative `Location` keeps the credentials and an absolute one has
    /// its own, as in upstream.
    #[test]
    fn redirects_carry_credentials_as_upstream_does() {
        let base = HttpUrl::parse("http://user:pw@example.test/a/b").unwrap();
        let login = |location: &str| {
            let next = base.redirect(location).unwrap();
            assert!(!next.as_str().contains('@'), "{location}");
            next.credentials()
                .map(|(user, password)| [user, b":", password].concat())
        };
        assert_eq!(login("/c"), Some(b"user:pw".to_vec()));
        assert_eq!(login("c?q#f"), Some(b"user:pw".to_vec()));
        assert_eq!(login("http://example.test/c"), None);
        assert_eq!(login("//example.test/c"), None);
        assert_eq!(login("//u3@example.test/c"), Some(b"u3:".to_vec()));
        assert_eq!(
            login("http://u%20s:p\u{e9}@other.test/c"),
            Some("u s:p\u{e9}".as_bytes().to_vec())
        );
        // A space is not encoded there: upstream refuses the URL.
        let error = base.redirect("http://u s:pw@example.test/c").unwrap_err();
        assert_eq!(error.code(), CurlError::MALFORMED_URL);
    }

    /// What upstream reports as `%{redirect_url}` without `--location`.
    #[test]
    fn reports_an_unfollowed_redirect_as_upstream_does() {
        let base = HttpUrl::parse("http://example.test/dir/doc").unwrap();
        for (location, reported) in [
            // A relative reference is resolved and encoded.
            (
                &b"/p q?a b#f g"[..],
                &b"http://example.test/p%20q?a+b#f+g"[..],
            ),
            (b"/lat\xe9?q=\xe9", b"http://example.test/lat%E9?q=%E9"),
            (b"//u3@Other.Test/x y", b"http://u3@Other.Test/x%20y"),
            (b"///x", b"http://x/"),
            // An absolute one is normalized but not encoded.
            (
                b"HTTP://Other.Test:80/a/../caf\xc3\xa9?\xe9#\xe9",
                b"http://Other.Test:80/caf\xc3\xa9?\xe9#\xe9",
            ),
            (b"http://u2:p%2f@other.test", b"http://u2:p%2f@other.test/"),
            (b"http:/x", b"http://x/"),
            (b"http://other.test/x#", b"http://other.test/x"),
            // One that does not parse is reported as the server sent it.
            (b"http://other.test/p q?a b", b"http://other.test/p q?a b"),
            (b"http://other.test/a\tb", b"http://other.test/a\tb"),
            (
                b"http://user:p w@other.test/x",
                b"http://user:p w@other.test/x",
            ),
            (b"http://[bad", b"http://[bad"),
            (b"http://other.test:99999/", b"http://other.test:99999/"),
            (b"http:x", b"http:x"),
            (b"ftp://other.test/a b", b"ftp://other.test/a b"),
            (b"foo:bar", b"foo:bar"),
        ] {
            assert_eq!(
                String::from_utf8_lossy(&base.redirect_url(location)),
                String::from_utf8_lossy(reported),
                "{}",
                String::from_utf8_lossy(location)
            );
            assert_eq!(base.redirect_url(location), reported);
        }
    }

    #[test]
    fn resolves_redirect_references() {
        let base = HttpUrl::parse("https://example.test/a/b?old").unwrap();
        assert_eq!(
            base.redirect("../c?new").unwrap().as_str(),
            "https://example.test/c?new"
        );
        assert_eq!(
            base.redirect("/root").unwrap().as_str(),
            "https://example.test/root"
        );
        assert_eq!(
            base.redirect("?new").unwrap().as_str(),
            "https://example.test/a/b?new"
        );
        assert_eq!(
            base.redirect("//other.test/x").unwrap().as_str(),
            "https://other.test/x"
        );
        assert_eq!(
            base.redirect("http://other.test/").unwrap().scheme(),
            Scheme::Http
        );
    }

    #[test]
    fn resolves_redirect_paths_without_changing_queries_or_sending_fragments() {
        let base = HttpUrl::parse("https://example.test/a/b/c?old").unwrap();
        for (location, target) in [
            (".", "/a/b/"),
            ("..", "/a/"),
            ("../.?new", "/a/?new"),
            ("/a//b/..", "/a//"),
            (
                "?return=https://example.test/../x",
                "/a/b/c?return=https://example.test/../x",
            ),
            (
                "/login?return=https://example.test/account",
                "/login?return=https://example.test/account",
            ),
            (
                "path/https://example.test",
                "/a/b/path/https://example.test",
            ),
        ] {
            assert_eq!(
                base.redirect(location).unwrap().request_target(),
                target,
                "{location}"
            );
        }

        for (location, url, target) in [
            ("#part", "https://example.test/a/b/c?old#part", "/a/b/c?old"),
            ("/guide#setup", "https://example.test/guide#setup", "/guide"),
            (
                "//other.test/./dir/.#part",
                "https://other.test/dir/#part",
                "/dir/",
            ),
            (
                "http://other.test/a/../x?q#part",
                "http://other.test/x?q#part",
                "/x?q",
            ),
        ] {
            let next = base.redirect(location).unwrap();
            assert_eq!(next.as_str(), url);
            assert_eq!(next.request_target(), target);
        }
    }

    /// The expected URLs are what upstream curl 8.18 follows for each value.
    #[test]
    fn redirects_percent_encode_spaces_controls_and_non_ascii_bytes() {
        let base = HttpUrl::parse("https://example.test/dir/doc").unwrap();
        for (location, url) in [
            (&b"/p q?a b#f g"[..], "https://example.test/p%20q?a+b#f+g"),
            (
                "/caf\u{e9}?x=\u{e9}#\u{e9}".as_bytes(),
                "https://example.test/caf%C3%A9?x=%C3%A9#%C3%A9",
            ),
            // Bytes that are not UTF-8 are encoded like any other.
            (
                b"/lat\xe9?q=\xe9#\xe9\xff",
                "https://example.test/lat%E9?q=%E9#%E9%FF",
            ),
            (b"/a\tb?c\td", "https://example.test/a%09b?c%09d"),
            (b"/del\x7f?a b\x01", "https://example.test/del%7F?a+b%01"),
            (b"x y", "https://example.test/dir/x%20y"),
            (b"?a b", "https://example.test/dir/doc?a+b"),
            (b"#f g", "https://example.test/dir/doc#f%20g"),
            (b"/x?a b?c d", "https://example.test/x?a+b?c+d"),
            (b"/a b/../c d/./e", "https://example.test/c%20d/e"),
            (b"//Other.Test/x y", "https://Other.Test/x%20y"),
            // An absolute URL has its fragment encoded on its own.
            (
                b"http://other.test/p q?a b#f g",
                "http://other.test/p%20q?a+b#f%20g",
            ),
            (
                b"http://other.test/x#f g?h i",
                "http://other.test/x#f%20g?h+i",
            ),
            (b"http://other.test?a b", "http://other.test/?a+b"),
            (
                b"http://other.test/lat\xe9#\xe9",
                "http://other.test/lat%E9#%E9",
            ),
            // Existing escapes and other printable bytes pass through.
            (
                b"/pre%20enc%zz%2f?q=%41\"<>{}|^`\\[]",
                "https://example.test/pre%20enc%zz%2f?q=%41\"<>{}|^`\\[]",
            ),
            // Without a valid scheme a colon is part of a relative path.
            (b"1:2", "https://example.test/dir/1:2"),
            (b"a b:c", "https://example.test/dir/a%20b:c"),
            (b"/x?", "https://example.test/x"),
        ] {
            let next = base.redirect(location).unwrap();
            let location = String::from_utf8_lossy(location);
            assert_eq!(next.as_str(), url, "{location}");
            let sent = url.split('#').next().unwrap();
            assert!(sent.ends_with(next.request_target()), "{location}");
        }

        // Upstream encodes neither a control character in an absolute URL
        // nor anything in a host or a port, and refuses these.
        for location in [
            &b"http://other.test/a\tb"[..],
            b"http://other test/",
            b"http://b\xc3\xbccher.test/",
            b"http://other.test:80 80/",
            b"//[::1 ]/",
            b"http:x",
            b"////x",
        ] {
            let error = base.redirect(location).unwrap_err();
            let location = String::from_utf8_lossy(location);
            assert_eq!(error.code(), CurlError::MALFORMED_URL, "{location}");
        }
        for location in ["ftp://other.test/x", "foo:bar", "FILE:///etc/hostname"] {
            let error = base.redirect(location).unwrap_err();
            assert_eq!(error.code(), CurlError::UNSUPPORTED_PROTOCOL, "{location}");
        }
    }

    #[test]
    fn http_ports_and_relative_redirects_preserve_the_scheme() {
        for host in ["example.test", "192.168.4.1", "[::1]"] {
            let base = HttpUrl::parse(&format!("http://{host}/a/b")).unwrap();
            assert_eq!(base.scheme(), Scheme::Http);
            assert_eq!(base.port(), 80);
            assert_eq!(base.authority(), host);
            assert_eq!(
                base.redirect("../c").unwrap().as_str(),
                format!("http://{host}/c")
            );
            assert_eq!(
                base.redirect("//other.test/x").unwrap().as_str(),
                "http://other.test/x"
            );
            assert_eq!(base.redirect("https://other.test/x").unwrap().port(), 443);
        }
        let explicit = HttpUrl::parse("http://192.168.4.1:8080/v1").unwrap();
        assert_eq!(explicit.port(), 8080);
        assert_eq!(
            explicit.redirect("?new").unwrap().as_str(),
            "http://192.168.4.1:8080/v1?new"
        );
    }

    #[test]
    fn schemes_are_case_insensitive() {
        let url = HttpUrl::parse("HTTP://192.168.4.1:8080/v1").unwrap();
        assert_eq!(url.scheme(), Scheme::Http);
        assert_eq!(url.as_str(), "http://192.168.4.1:8080/v1");
        let url = HttpUrl::parse("Https://Example.test/").unwrap();
        assert_eq!((url.scheme(), url.port()), (Scheme::Https, 443));
        assert_eq!(url.redirect("HTTP://other.test/x").unwrap().port(), 80);
        assert!(HttpUrl::parse("FTP://example.test/").is_err());
    }
}
