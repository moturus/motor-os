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
    /// `--url`: no spaces, and (stricter than upstream) ASCII only. The
    /// scheme may be left out.
    CommandLine,
    /// A `Location` being followed: spaces and non-ASCII bytes are
    /// percent-encoded.
    Followed,
    /// A `Location` that `%{redirect_url}` only reports: nothing is encoded,
    /// and the scheme may be any.
    Reported,
}

/// An HTTP or HTTPS URL, parsed and normalized.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpUrl {
    parts: Parts,
    scheme: Scheme,
    port: u16,
    /// The URL without its credentials: `%{url_effective}`.
    text: String,
    /// The host, and the port unless it is the scheme's own: the `Host`
    /// header.
    authority: String,
}

impl HttpUrl {
    pub fn parse(value: &str) -> CurlResult<Self> {
        Self::new(Parts::parse(value, Origin::CommandLine)?)
    }

    fn new(parts: Parts) -> CurlResult<Self> {
        let scheme = Scheme::parse(&parts.scheme).ok_or_else(|| unsupported(&parts.scheme))?;
        let port = parts.port.unwrap_or(scheme.default_port());
        let authority = match port == scheme.default_port() {
            true => parts.host.text.clone(),
            false => format!("{}:{port}", parts.host.text),
        };
        Ok(Self {
            text: parts.text(false),
            parts,
            scheme,
            port,
            authority,
        })
    }

    /// The normalized URL without credentials, as `%{url_effective}` has it.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The host to look up and to compare: lowercase, and an IPv6 address
    /// without its brackets.
    pub fn host(&self) -> &str {
        &self.parts.host.name
    }

    /// The zone of an IPv6 address, as in `[fe80::1%25eth0]`.
    pub fn zone(&self) -> Option<&str> {
        self.parts.host.zone.as_deref()
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn request_target(&self) -> &str {
        &self.parts.target
    }

    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// The decoded user and password, if the URL has user information.
    pub fn credentials(&self) -> Option<(&[u8], &[u8])> {
        self.parts
            .credentials
            .as_ref()
            .map(|(user, password)| (user.as_slice(), password.as_slice()))
    }

    /// The URL a `Location` leads to when it is followed.
    pub fn redirect(&self, location: impl AsRef<[u8]>) -> CurlResult<Self> {
        Self::new(self.resolve(location.as_ref(), Origin::Followed)?)
    }

    /// What `%{redirect_url}` reports for a `Location` that is not followed.
    /// As in upstream it keeps the credentials, and a header that does not
    /// parse is reported as the server sent it.
    pub fn redirect_url(&self, location: impl AsRef<[u8]>) -> Vec<u8> {
        let location = location.as_ref();
        match self.resolve(location, Origin::Reported) {
            Ok(parts) => parts.text(true).chars().map(|c| c as u8).collect(),
            Err(_) => location.to_vec(),
        }
    }

    fn resolve(&self, location: &[u8], origin: Origin) -> CurlResult<Parts> {
        if location.is_empty() {
            return Err(malformed("invalid redirect URL"));
        }
        let location: String = location.iter().map(|byte| char::from(*byte)).collect();
        if scheme_name(&location).is_some() {
            return Parts::parse(&location, origin);
        }

        // A relative reference is always encoded, and keeps part of this
        // URL (RFC 3986 §5.2), credentials included.
        let reference = encode_reference(&location);
        let base = self.parts.text(true);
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
        Parts::parse(&format!("{}{reference}", &base[..kept]), origin)
    }
}

/// A URL of any scheme, taken apart and normalized as upstream curl does
/// it. Text that came from a `Location` holds one `char` per byte, so that
/// bytes that are not UTF-8 survive until they are percent-encoded or
/// reported as they were.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Parts {
    /// Lowercase.
    scheme: String,
    /// `user[:password]@` as the URL carries it, or empty.
    login: String,
    /// Decoded user and password. Present, though empty, for `http://@host/`.
    credentials: Option<(Vec<u8>, Vec<u8>)>,
    host: Host,
    port: Option<u16>,
    /// The path and the query.
    target: String,
    /// `#` and the fragment, or empty.
    fragment: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Host {
    /// As it is written back: decoded, a numeric IPv4 address in dotted
    /// form, an IPv6 address in brackets.
    text: String,
    /// The zone of an IPv6 address. The URL shows it; `text` does not.
    zone: Option<String>,
    /// Lowercase and without brackets.
    name: String,
}

impl Parts {
    fn parse(value: &str, origin: Origin) -> CurlResult<Self> {
        let acceptable = |c: char| match c {
            ' ' => origin == Origin::Followed,
            '!'..='~' => true,
            '\u{80}'..='\u{ff}' => origin != Origin::CommandLine,
            _ => false,
        };
        if !value.chars().all(acceptable) {
            return Err(malformed("URL contains invalid characters"));
        }
        // Only `--url` may leave the scheme out, and there a scheme is a
        // name that `:/` follows: `host:8080` has none.
        let guessing = origin == Origin::CommandLine;
        let name =
            scheme_name(value).filter(|name| !guessing || value[name.len() + 1..].starts_with('/'));
        let (scheme, rest) = match name {
            Some(name) => {
                let scheme = name.to_ascii_lowercase();
                // Any scheme can be reported, but only these are requested.
                if origin != Origin::Reported && Scheme::parse(&scheme).is_none() {
                    return Err(unsupported(&scheme));
                }
                let rest = &value[name.len() + 1..];
                if scheme == "file" {
                    return Self::file(rest);
                }
                let slashes = rest.bytes().take_while(|byte| *byte == b'/').count();
                if !(1..=3).contains(&slashes) {
                    return Err(malformed(
                        "URL scheme is not followed by one to three slashes",
                    ));
                }
                (Some(scheme), &rest[slashes..])
            }
            None if guessing => (None, value),
            None => return Err(malformed("URL has no scheme")),
        };
        let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
        let (authority, suffix) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let (login, authority) = match authority.split_once('@') {
            Some((login, authority)) => (Some(login), authority),
            None => (None, authority),
        };
        if login.is_some_and(|login| login.contains(' ')) {
            return Err(malformed("URL user information contains a space"));
        }
        let (host, port) = parse_authority(authority, scheme.is_some(), origin)?;
        let scheme = match scheme {
            Some(scheme) => scheme,
            None => match guess_scheme(&host.text) {
                "http" => "http".to_owned(),
                other => return Err(unsupported(other)),
            },
        };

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
        let (target, fragment) = tail(suffix, fragment, origin);
        Ok(Self {
            scheme,
            login,
            credentials,
            host,
            port,
            target,
            fragment,
        })
    }

    /// A `file:` URL, which this client only ever reports. It has a path
    /// and no host: upstream takes none or this machine, and leaves it out.
    fn file(rest: &str) -> CurlResult<Self> {
        let bad = || malformed("invalid file URL");
        if rest.len() < 2 {
            return Err(bad());
        }
        let path = match rest.strip_prefix("//") {
            Some(after) if !after.starts_with('/') => ["localhost/", "127.0.0.1/"]
                .iter()
                .find(|host| {
                    let start = after.get(..host.len());
                    start.is_some_and(|start| start.eq_ignore_ascii_case(host))
                })
                .map(|host| &after[host.len() - 1..])
                .ok_or_else(bad)?,
            Some(after) => after,
            None => rest,
        };
        // A drive letter is for other systems.
        let drive = path.strip_prefix('/').unwrap_or(path).as_bytes();
        if drive.len() >= 2
            && drive[0].is_ascii_alphabetic()
            && b":|".contains(&drive[1])
            && drive.get(2).is_none_or(|byte| b"/\\".contains(byte))
        {
            return Err(bad());
        }
        let (path, fragment) = path.split_once('#').unwrap_or((path, ""));
        let (target, fragment) = tail(path, fragment, Origin::Reported);
        Ok(Self {
            scheme: "file".to_owned(),
            login: String::new(),
            credentials: None,
            host: Host::default(),
            port: None,
            target,
            fragment,
        })
    }

    /// The URL, with or without its credentials.
    fn text(&self, login: bool) -> String {
        let login = if login { self.login.as_str() } else { "" };
        let mut host = self.host.text.clone();
        if let Some(zone) = &self.host.zone {
            host.insert_str(host.len() - 1, &format!("%25{zone}"));
        }
        let port = self.port.map(|port| format!(":{port}"));
        format!(
            "{}://{login}{host}{}{}{}",
            self.scheme,
            port.unwrap_or_default(),
            self.target,
            self.fragment
        )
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

/// The scheme upstream curl takes a URL without one to have, going by the
/// host.
fn guess_scheme(host: &str) -> &'static str {
    let named = |scheme: &&str| {
        let start = host.get(..scheme.len() + 1);
        start.is_some_and(|start| start.eq_ignore_ascii_case(&format!("{scheme}.")))
    };
    let other = ["ftp", "dict", "ldap", "imap", "smtp", "pop3"];
    other.into_iter().find(named).unwrap_or("http")
}

/// The path with its query, and the fragment, of a URL: encoded if the URL
/// is being followed, without dot segments, and without a query or a
/// fragment that is empty.
fn tail(suffix: &str, fragment: &str, origin: Origin) -> (String, String) {
    let encode = |text: &str, in_query| match origin {
        Origin::Followed => percent_encode(text, in_query),
        _ => text.to_owned(),
    };
    let (path, query) = suffix.split_once('?').unwrap_or((suffix, ""));
    let path = encode(path, false);
    // A path of one character, or of none, is `/` to upstream.
    let mut target = match path.chars().nth(1) {
        Some(_) => remove_dot_segments(&path),
        None => "/".to_owned(),
    };
    if !query.is_empty() {
        target.push('?');
        target.push_str(&encode(query, true));
    }
    let fragment = match fragment {
        "" => String::new(),
        fragment => format!("#{}", encode(fragment, false)),
    };
    (target, fragment)
}

/// The host and the port of an authority that has no login left in it.
fn parse_authority(
    authority: &str,
    has_scheme: bool,
    origin: Origin,
) -> CurlResult<(Host, Option<u16>)> {
    // The port follows the bracket that ends an IPv6 address, or else the
    // first colon.
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => {
            let end = rest
                .find(']')
                .ok_or_else(|| malformed("unterminated IPv6 address"))?
                + 2;
            match authority[end..].strip_prefix(':') {
                Some(port) => (&authority[..end], Some(port)),
                None if end == authority.len() => (authority, None),
                None => return Err(malformed("invalid characters after IPv6 address")),
            }
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        // A colon with nothing after it is passed over, as browsers pass
        // over it, unless the scheme has yet to be guessed.
        Some("") if has_scheme => None,
        Some(port) => {
            let port = crate::parse_decimal(port, u64::from(u16::MAX));
            Some(port.ok_or_else(|| malformed("invalid port"))? as u16)
        }
        None => None,
    };
    if host.is_empty() {
        return Err(malformed("URL has no host"));
    }
    let host = if let Some(address) = numeric_ipv4(host) {
        Host {
            text: address.to_string(),
            zone: None,
            name: address.to_string(),
        }
    } else if host.starts_with('[') {
        ipv6_host(host)?
    } else {
        named_host(host, origin)?
    };
    Ok((host, port))
}

/// The address that a host of one to four numbers stands for. Each number
/// is decimal, octal after a `0` or hexadecimal after `0x`, and the last
/// one fills the bytes that the others leave, as `inet_aton` has it.
fn numeric_ipv4(host: &str) -> Option<Ipv4Addr> {
    let number = |part: &str| {
        let (digits, radix) = match part.strip_prefix("0x") {
            Some(digits) => (digits, 16),
            None if part.starts_with('0') => (part, 8),
            None => (part, 10),
        };
        let plain = !digits.is_empty() && digits.chars().all(|digit| digit.is_digit(radix));
        u32::from_str_radix(digits, radix).ok().filter(|_| plain)
    };
    let numbers = host.split('.').map(number).collect::<Option<Vec<_>>>()?;
    let (last, leading) = numbers.split_last()?;
    if leading.len() > 3 || leading.iter().any(|number| *number > 0xff) {
        return None;
    }
    let free = 32 - 8 * leading.len();
    if u64::from(*last) >> free != 0 {
        return None;
    }
    let bytes = leading.iter().enumerate();
    let address = bytes.fold(*last, |address, (index, number)| {
        address | number << (24 - 8 * index)
    });
    Some(Ipv4Addr::from(address))
}

/// `[address]` or `[address%zone]`. The address is shown in its canonical
/// form unless that is longer than what was written, as upstream has it.
fn ipv6_host(host: &str) -> CurlResult<Host> {
    let bad = || malformed("invalid IPv6 address");
    let inner = &host[1..host.len() - 1];
    let (written, zone) = match inner.split_once('%') {
        Some((written, zone)) => {
            // In a URL the percent sign is `%25`, unless nothing follows.
            let zone = zone.strip_prefix("25").filter(|zone| !zone.is_empty());
            let zone = zone.unwrap_or(&inner[written.len() + 1..]);
            if !(1..=15).contains(&zone.chars().count()) {
                return Err(bad());
            }
            (written, Some(zone.to_owned()))
        }
        None => (inner, None),
    };
    let address = written.parse::<Ipv6Addr>().map_err(|_| bad())?;
    let canonical = ipv6_text(address);
    let shown = if canonical.len() <= written.len() {
        &canonical
    } else {
        written
    };
    Ok(Host {
        text: format!("[{shown}]"),
        zone,
        name: address.to_string(),
    })
}

/// An IPv6 address as `inet_ntop` writes it, which is how upstream shows
/// one: the first of the longest runs of zero groups is `::`, and an address
/// that holds an IPv4 one ends with it in dotted form.
fn ipv6_text(address: Ipv6Addr) -> String {
    let groups = address.segments();
    let (mut start, mut length) = (0, 0);
    let mut index = 0;
    while index < groups.len() {
        let zeros = groups[index..].iter().take_while(|group| **group == 0);
        let run = zeros.count();
        if run > length.max(1) {
            (start, length) = (index, run);
        }
        index += run.max(1);
    }
    let holds_ipv4 = start == 0 && (length == 6 || (length == 5 && groups[5] == 0xffff));
    let mut text = String::new();
    let mut index = 0;
    while index < groups.len() {
        if length != 0 && index == start {
            text.push(':');
            index += length;
            continue;
        }
        if index != 0 {
            text.push(':');
        }
        if index == 6 && holds_ipv4 {
            let [.., a, b, c, d] = address.octets();
            return format!("{text}{}", Ipv4Addr::new(a, b, c, d));
        }
        text.push_str(&format!("{:x}", groups[index]));
        index += 1;
    }
    if length != 0 && start + length == groups.len() {
        text.push(':');
    }
    text
}

/// A host name: percent-decoded, and without what upstream finds unfit for
/// one. Bytes that are not ASCII make an internationalized name, which this
/// client reports but does not look up.
fn named_host(host: &str, origin: Origin) -> CurlResult<Host> {
    const UNFIT: &[u8] = b" \r\n\t/:#?!@{}[]\\$'\"^`*<>=;,+&()%";
    let name = percent_decode(host);
    let fit = |byte: &u8| {
        *byte >= b' ' && !UNFIT.contains(byte) && (byte.is_ascii() || origin == Origin::Reported)
    };
    if !name.iter().all(fit) {
        return Err(malformed("invalid host name"));
    }
    let text: String = name.iter().map(|byte| char::from(*byte)).collect();
    Ok(Host {
        name: text.to_ascii_lowercase(),
        text,
        zone: None,
    })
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

/// Upstream's take on RFC 3986 §5.2.4, step for step. It reads `%2e` as a
/// dot, and a path that does not begin with a slash loses a dot it begins
/// with.
fn remove_dot_segments(path: &str) -> String {
    /// What follows a dot that `text` begins with.
    fn dot(text: &str) -> Option<&str> {
        let dots = ["%2e", "%2E", "."];
        dots.iter().find_map(|dot| text.strip_prefix(dot))
    }
    let mut input = path;
    let mut output = String::with_capacity(path.len());
    // A. A leading `./` or `../` goes; `.` or `..` alone is nothing.
    if let Some(rest) = dot(input) {
        input = rest;
        let rest = match rest.strip_prefix('/') {
            Some(_) => Some(rest),
            None => dot(rest),
        };
        match rest {
            Some("") => return output,
            Some(rest) if rest.starts_with('/') => input = &rest[1..],
            _ if input.is_empty() => return output,
            _ => {}
        }
    }
    while let Some(first) = input.chars().next() {
        if let Some(rest) = input.strip_prefix('/').and_then(dot) {
            // B. `/.` ends the path with a slash, and `/./` is `/`.
            if rest.is_empty() {
                output.push('/');
                break;
            }
            if rest.starts_with('/') {
                input = rest;
                continue;
            }
            // C. `/..` and `/../` also take the last segment back.
            if let Some(rest) = dot(rest).filter(|rest| rest.is_empty() || rest.starts_with('/')) {
                output.truncate(output.rfind('/').unwrap_or(output.len()));
                if rest.is_empty() {
                    output.push('/');
                    break;
                }
                input = rest;
                continue;
            }
        }
        // E. Anything else is taken as it is.
        output.push(first);
        input = &input[first.len_utf8()..];
    }
    output
}

fn malformed(message: impl Into<String>) -> CurlError {
    CurlError::new(CurlError::MALFORMED_URL, message)
}

fn unsupported(scheme: &str) -> CurlError {
    CurlError::new(
        CurlError::UNSUPPORTED_PROTOCOL,
        format!("protocol `{scheme}` is not supported"),
    )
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

        // The `Host` header leaves the scheme's own port out.
        let url = HttpUrl::parse("https://[::1]:443/?x").unwrap();
        assert_eq!(url.host(), "::1");
        assert_eq!(url.authority(), "[::1]");
        assert_eq!(url.as_str(), "https://[::1]:443/?x");
        assert_eq!(url.request_target(), "/?x");
        let url = HttpUrl::parse("http://Example.Test:443/").unwrap();
        assert_eq!(url.authority(), "Example.Test:443");
    }

    #[test]
    fn rejects_unsafe_or_malformed_urls() {
        for value in [
            "http:example.test/",
            "http:////example.test/",
            "https://",
            "https://a@b@example.test/",
            "https://[::1/",
            "https://example.test/\n",
            "https://example.test/a b",
            // Stricter than upstream: this client takes ASCII only, and
            // does not look up internationalized names.
            "https://example.test/caf\u{e9}",
            "https://b\u{fc}cher.test/",
            "https://b%c3%bccher.test/",
        ] {
            let error = HttpUrl::parse(value).unwrap_err();
            assert_eq!(error.code(), CurlError::MALFORMED_URL, "{value}");
        }
        let error = HttpUrl::parse("ftp://example.test/").unwrap_err();
        assert_eq!(error.code(), CurlError::UNSUPPORTED_PROTOCOL);
    }

    /// Each URL with what upstream curl 8.18 reports as `%{url_effective}`
    /// for it and sends as `Host`.
    #[test]
    fn reads_a_host_as_upstream_does() {
        for (value, text, header) in [
            // Numbers are an IPv4 address in any of the forms of inet_aton.
            (
                "http://0x7f.1:8080/hex",
                "http://127.0.0.1:8080/hex",
                "127.0.0.1:8080",
            ),
            ("http://0x7F.0.0.1/", "http://127.0.0.1/", "127.0.0.1"),
            ("http://0x7f.0x0.0x0.0x1/", "http://127.0.0.1/", "127.0.0.1"),
            ("http://127.0.0.0x1/", "http://127.0.0.1/", "127.0.0.1"),
            ("http://2130706433/", "http://127.0.0.1/", "127.0.0.1"),
            ("http://017700000001/", "http://127.0.0.1/", "127.0.0.1"),
            ("http://0177.0.0.1/", "http://127.0.0.1/", "127.0.0.1"),
            ("http://00000177.1/", "http://127.0.0.1/", "127.0.0.1"),
            ("http://127.1/", "http://127.0.0.1/", "127.0.0.1"),
            ("http://127.0.1/", "http://127.0.0.1/", "127.0.0.1"),
            ("http://1.2.3/", "http://1.2.0.3/", "1.2.0.3"),
            ("http://1.2.65535/", "http://1.2.255.255/", "1.2.255.255"),
            ("http://0/", "http://0.0.0.0/", "0.0.0.0"),
            ("http://00/", "http://0.0.0.0/", "0.0.0.0"),
            (
                "http://4294967295/",
                "http://255.255.255.255/",
                "255.255.255.255",
            ),
            // Anything else is a name, and a name is percent-decoded.
            ("http://0X7f.1/", "http://0X7f.1/", "0X7f.1"),
            ("http://08.1/", "http://08.1/", "08.1"),
            ("http://0x.1/", "http://0x.1/", "0x.1"),
            ("http://4294967296/", "http://4294967296/", "4294967296"),
            ("http://256.1/", "http://256.1/", "256.1"),
            ("http://1.16777216/", "http://1.16777216/", "1.16777216"),
            ("http://1.2.65536/", "http://1.2.65536/", "1.2.65536"),
            ("http://127.0.0.256/", "http://127.0.0.256/", "127.0.0.256"),
            ("http://1.2.3.4.5/", "http://1.2.3.4.5/", "1.2.3.4.5"),
            ("http://127.0.0.1./", "http://127.0.0.1./", "127.0.0.1."),
            (
                "http://loc%61lhost/pct",
                "http://localhost/pct",
                "localhost",
            ),
            ("http://LOC%41LHOST/", "http://LOCALHOST/", "LOCALHOST"),
            ("http://%31%32%37.0.0.1/", "http://127.0.0.1/", "127.0.0.1"),
            ("http://%30x7f.1/", "http://0x7f.1/", "0x7f.1"),
            ("http://h%7f/", "http://h\u{7f}/", "h\u{7f}"),
            ("http://local_host/", "http://local_host/", "local_host"),
            (
                "http://-local~host|/",
                "http://-local~host|/",
                "-local~host|",
            ),
            ("http://.a..b./", "http://.a..b./", ".a..b."),
            // A port is a number of any length, or nothing at all.
            ("http://localhost:/x", "http://localhost/x", "localhost"),
            (
                "http://localhost:0/x",
                "http://localhost:0/x",
                "localhost:0",
            ),
            (
                "http://localhost:00080/",
                "http://localhost:80/",
                "localhost",
            ),
            (
                "https://localhost:080/",
                "https://localhost:80/",
                "localhost:80",
            ),
            ("http://[::1]:/", "http://[::1]/", "[::1]"),
            // An IPv6 address is shown as inet_ntop writes it, unless
            // that is longer than what was written.
            (
                "http://[0:0:0:0:0:0:0:1]:8080/",
                "http://[::1]:8080/",
                "[::1]:8080",
            ),
            (
                "http://[01:002:0003:4:5:6:7:8]/",
                "http://[1:2:3:4:5:6:7:8]/",
                "[1:2:3:4:5:6:7:8]",
            ),
            (
                "http://[1:0:3:4:5:6:7:8]/",
                "http://[1:0:3:4:5:6:7:8]/",
                "[1:0:3:4:5:6:7:8]",
            ),
            (
                "http://[1:0:0:2:0:0:0:3]/",
                "http://[1:0:0:2::3]/",
                "[1:0:0:2::3]",
            ),
            (
                "http://[1:0:0:0:2:0:0:3]/",
                "http://[1::2:0:0:3]/",
                "[1::2:0:0:3]",
            ),
            ("http://[1::]/", "http://[1::]/", "[1::]"),
            ("http://[::]/", "http://[::]/", "[::]"),
            (
                "http://[0:0:0:0:0:FFFF:102:304]/",
                "http://[::ffff:1.2.3.4]/",
                "[::ffff:1.2.3.4]",
            ),
            (
                "http://[::FFFF:1.2.3.4]/",
                "http://[::ffff:1.2.3.4]/",
                "[::ffff:1.2.3.4]",
            ),
            (
                "http://[::FFFF:7F00:1]/",
                "http://[::FFFF:7F00:1]/",
                "[::FFFF:7F00:1]",
            ),
            (
                "http://[0:0:0:0:0:0:1:2]/",
                "http://[::0.1.0.2]/",
                "[::0.1.0.2]",
            ),
            ("http://[::1.2.3.4]/", "http://[::1.2.3.4]/", "[::1.2.3.4]"),
            // The URL shows a zone as `%25zone`; the header leaves it out.
            (
                "http://[::1%25lo]:81/x",
                "http://[::1%25lo]:81/x",
                "[::1]:81",
            ),
            ("http://[::1%lo]/", "http://[::1%25lo]/", "[::1]"),
            ("http://[::1%251]/", "http://[::1%251]/", "[::1]"),
            ("http://[::1%25]/", "http://[::1%2525]/", "[::1]"),
            ("http://[::1%2]/", "http://[::1%252]/", "[::1]"),
            ("http://[::1%25a%41]/", "http://[::1%25a%41]/", "[::1]"),
            (
                "http://[fe80::1%25eth0]:080/",
                "http://[fe80::1%25eth0]:80/",
                "[fe80::1]",
            ),
        ] {
            let url = HttpUrl::parse(value).unwrap();
            assert_eq!(url.as_str(), text, "{value}");
            assert_eq!(url.authority(), header, "{value}");
        }

        let url = HttpUrl::parse("http://LOC%41LHOST/").unwrap();
        assert_eq!(url.host(), "localhost");
        let url = HttpUrl::parse("http://[::FFFF:7F00:1]/").unwrap();
        assert_eq!(url.host(), "::ffff:127.0.0.1");
        let url = HttpUrl::parse("http://[FE80::1%25eth0]:8080/").unwrap();
        assert_eq!(
            (url.host(), url.zone(), url.port()),
            ("fe80::1", Some("eth0"), 8080)
        );
        assert_eq!(HttpUrl::parse("http://[::1]/").unwrap().zone(), None);

        // Upstream refuses each of these as well.
        for value in [
            "http://loc%00alhost/",
            "http://loc%0aalhost/",
            "http://h%1f/",
            "http://h%20/",
            "http://h%2F/",
            "http://h%zz/",
            "http://localhost%25/",
            "http://local!host/",
            "http://local*host/",
            "http://local,host/",
            "http://local+host/",
            "http://localhost:65536/",
            "http://localhost:+80/",
            "http://localhost:8a/",
            "http://localhost:80:90/",
            "http://:80/",
            "http://[::1/",
            "http://[::1]x/",
            "http://[::1].x/",
            "http://[::1]:x/",
            "http://[1.2.3.4]/",
            "http://[]/",
            "http://[::G]/",
            "http://[::ffff:01.2.3.4]/",
            "http://[::1%]/",
            "http://[::1%25abcdefghijklmnop]/",
        ] {
            let error = HttpUrl::parse(value).unwrap_err();
            assert_eq!(error.code(), CurlError::MALFORMED_URL, "{value}");
        }
    }

    /// A URL without a scheme, and the `%{url_effective}` of upstream.
    #[test]
    fn guesses_a_missing_scheme_as_upstream_does() {
        for (value, text) in [
            ("localhost:8080/noscheme", "http://localhost:8080/noscheme"),
            ("example.test", "http://example.test/"),
            ("127.0.0.1/x", "http://127.0.0.1/x"),
            ("0x7f.1:81/x", "http://127.0.0.1:81/x"),
            ("LOCALHOST:81", "http://LOCALHOST:81/"),
            ("localhost:81?q=1", "http://localhost:81/?q=1"),
            ("localhost:81#f", "http://localhost:81/#f"),
            ("[::1]:81/x", "http://[::1]:81/x"),
            ("http.localhost/x", "http://http.localhost/x"),
            ("ftp:81/x", "http://ftp:81/x"),
            ("ftpx.localhost/x", "http://ftpx.localhost/x"),
        ] {
            let url = HttpUrl::parse(value).unwrap();
            assert_eq!(url.as_str(), text, "{value}");
            assert_eq!(url.scheme(), Scheme::Http, "{value}");
        }
        let url = HttpUrl::parse("user:pw@localhost:81/x").unwrap();
        assert_eq!(url.as_str(), "http://localhost:81/x");
        assert_eq!(url.credentials(), Some((&b"user"[..], &b"pw"[..])));

        // Upstream takes these hosts for other protocols, and a name that
        // `:/` follows for a scheme.
        for value in [
            "ftp.localhost/x",
            "FTP.localhost:81/",
            "dict.localhost",
            "ldap.localhost",
            "imap.localhost",
            "smtp.localhost",
            "pop3.localhost",
            "localhost:/x",
            "foo://localhost/",
            "file:///etc/hostname",
        ] {
            let error = HttpUrl::parse(value).unwrap_err();
            assert_eq!(error.code(), CurlError::UNSUPPORTED_PROTOCOL, "{value}");
        }
        for value in [
            "//localhost/x",
            "/path/only",
            ":81/x",
            "localhost:81:1/x",
            "localhost:x",
            "http:localhost:81/zero",
            "https:localhost/",
            "localhost:81/sp ace",
            "",
        ] {
            let error = HttpUrl::parse(value).unwrap_err();
            assert_eq!(error.code(), CurlError::MALFORMED_URL, "{value}");
        }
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
            // The host is normalized like one that is requested, but may
            // hold bytes that are not ASCII.
            (b"http://1.2.3/x", b"http://1.2.0.3/x"),
            (
                b"http://user:pw@0x7f.1:080/a/../b",
                b"http://user:pw@127.0.0.1:80/b",
            ),
            (b"http://h%41:/x", b"http://hA/x"),
            (b"http://h:00000/x", b"http://h:0/x"),
            (b"http://[::1%eth0]:8/x", b"http://[::1%25eth0]:8/x"),
            (
                b"http://b\xc3\xbccher.test/x",
                b"http://b\xc3\xbccher.test/x",
            ),
            (
                b"//b\xc3\xbccher.test/x y",
                b"http://b\xc3\xbccher.test/x%20y",
            ),
            (b"//\xff\xfe.test/x", b"http://\xff\xfe.test/x"),
            (b"http://h%c3%bc/x", b"http://h\xc3\xbc/x"),
            (b"http://h%2F/x", b"http://h%2F/x"),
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

    /// A redirect to another protocol is reported as well, normalized.
    #[test]
    fn reports_an_unfollowed_redirect_to_any_scheme_as_upstream_does() {
        let base = HttpUrl::parse("http://example.test/dir/doc").unwrap();
        for (location, reported) in [
            ("FTP://H/a/../b", "ftp://H/b"),
            ("foo://h/a/./b?q#f", "foo://h/a/b?q#f"),
            ("Foo+Bar-1.x://H:0080/p/../q", "foo+bar-1.x://H:80/q"),
            ("gopher://0x7f.1:70/x", "gopher://127.0.0.1:70/x"),
            ("ftp://u:p@h/x", "ftp://u:p@h/x"),
            ("ftp://h", "ftp://h/"),
            ("ftp:///h/x", "ftp://h/x"),
            // A file URL has a path, and for a host none or this machine.
            ("file:///etc/../x", "file:///x"),
            ("file:/x", "file:///x"),
            ("file://localhost/x/./y", "file:///x/y"),
            ("FILE://LOCALHOST/x", "file:///x"),
            ("file://127.0.0.1/x", "file:///x"),
            ("file:///x?q#f", "file:///x?q#f"),
            ("file:///x?#", "file:///x"),
            ("file:///a/%2e%2e/b", "file:///b"),
            ("file:////x", "file:////x"),
            // Upstream's ways with a path that begins without a slash.
            ("file:xyzabc", "file://xyzabc"),
            ("file:a/../b", "file://a/b"),
            ("file:xy/../../z", "file://xy/z"),
            ("file:./xy", "file://xy"),
            ("file:../../x", "file://../x"),
            ("file:.hidden", "file://hidden"),
            ("file:..hidden", "file://.hidden"),
            ("file:%2ehidden/x", "file://hidden/x"),
            ("file:.../x", "file://../x"),
            // What does not parse is reported as the server sent it.
            ("ftp:////h/x", "ftp:////h/x"),
            ("ftp:h/x", "ftp:h/x"),
            ("mailto:x@y.z", "mailto:x@y.z"),
            ("file://other/x", "file://other/x"),
            ("file://localhostx/y", "file://localhostx/y"),
            ("file://localhost", "file://localhost"),
            ("file:x", "file:x"),
            ("file:", "file:"),
            ("file:///c:/x", "file:///c:/x"),
            ("file:/c:/x", "file:/c:/x"),
            ("file:c|", "file:c|"),
        ] {
            let actual = base.redirect_url(location);
            assert_eq!(String::from_utf8_lossy(&actual), reported, "{location}");
        }
        // Upstream prints `file://(nil)` for a file URL with no path left.
        assert_eq!(base.redirect_url("file://localhost/"), b"file:///");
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
