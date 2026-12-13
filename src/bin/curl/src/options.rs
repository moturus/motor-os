use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use crate::{CurlError, CurlResult, Scheme};

/// Upstream's connect timeout, which `--connect-timeout 0` also stands for.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Protocols {
    Http,
    #[default]
    Https,
    HttpAndHttps,
}

impl Protocols {
    fn parse(value: &str) -> CurlResult<Self> {
        match value {
            "=http" => Ok(Self::Http),
            "=https" => Ok(Self::Https),
            "=http,https" | "=https,http" => Ok(Self::HttpAndHttps),
            _ => Err(CurlError::usage(
                "--proto requires =http, =https, or =http,https",
            )),
        }
    }

    pub fn check(self, scheme: Scheme) -> CurlResult<()> {
        match (self, scheme) {
            (Self::Http, Scheme::Http) | (Self::Https, Scheme::Https) | (Self::HttpAndHttps, _) => {
                Ok(())
            }
            _ => Err(CurlError::new(
                CurlError::UNSUPPORTED_PROTOCOL,
                format!("{} is disabled by the protocol policy", scheme.as_str()),
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    Help,
    Version,
    Transfer(Options),
}

/// Where a request body comes from. The transfer layer needs the bytes (it
/// sends a Content-Length), so `main` resolves `Stdin` before connecting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataSource {
    Stdin,
    Literal(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Options {
    pub protocols: Protocols,
    pub verbosity: u8,
    pub follow_redirects: bool,
    /// Refuse a URL with user information, given or redirected to, instead
    /// of authenticating with it.
    pub disallow_username_in_url: bool,
    pub silent: bool,
    pub show_error: bool,
    pub include: bool,
    /// Name lookup, TCP and TLS of one connection.
    pub connect_timeout: Duration,
    /// The whole transfer, redirects included. Unbounded unless given, as in
    /// upstream curl.
    pub max_time: Option<Duration>,
    /// `--speed-limit` in bytes per second and `--speed-time` in seconds,
    /// zero when unset; see [`Options::low_speed`].
    pub speed_limit: u64,
    pub speed_time: u64,
    pub user_agent: String,
    /// Request headers as given, in order. Validated at parse time: token
    /// names, printable values, and never a header the transfer layer itself
    /// manages (Host, Connection, Content-Length).
    pub headers: Vec<(String, String)>,
    /// Lowercase names from the `--header 'Name:'` removal form: send no
    /// such header, not even the built-in default.
    pub suppressed: Vec<String>,
    /// A body makes the request a POST.
    pub data: Option<DataSource>,
    pub write_out: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub url: String,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            protocols: Protocols::default(),
            verbosity: 0,
            follow_redirects: false,
            disallow_username_in_url: false,
            silent: false,
            show_error: false,
            include: false,
            connect_timeout: CONNECT_TIMEOUT,
            max_time: None,
            speed_limit: 0,
            speed_time: 0,
            user_agent: format!("curl/{}", crate::VERSION),
            headers: Vec::new(),
            suppressed: Vec::new(),
            data: None,
            write_out: None,
            ca_cert: None,
            url: String::new(),
        }
    }
}

impl Options {
    pub fn parse<I, S>(arguments: I) -> CurlResult<Action>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut arguments = arguments.into_iter().map(Into::into).peekable();
        let mut options = Self::default();
        let mut url = None;
        // `--variable` imports, for `--expand-header`. Expansion happens as
        // the argument list is walked, the way upstream curl does it, so a
        // reference to a variable defined later is an error either way.
        let mut variables: BTreeMap<String, String> = BTreeMap::new();

        while let Some(argument) = arguments.next() {
            if let Some(count) = verbosity_count(&argument) {
                options.verbosity = options
                    .verbosity
                    .checked_add(count)
                    .filter(|level| *level <= 3)
                    .ok_or_else(|| CurlError::usage("verbosity cannot exceed -vvv"))?;
                continue;
            }
            match argument.as_str() {
                "--help" => return exclusive_action(arguments, Action::Help),
                "--version" => return exclusive_action(arguments, Action::Version),
                "--disable"
                | "--globoff"
                | "--http1.1"
                | "--no-buffer" // Output is unbuffered already.
                | "--tlsv1.2" => {}
                "--silent" => options.silent = true,
                "--show-error" => options.show_error = true,
                "--include" => options.include = true,
                "-L" | "--location" => options.follow_redirects = true,
                "--disallow-username-in-url" => options.disallow_username_in_url = true,
                "--proto" => options.protocols = Protocols::parse(&take_value(&mut arguments, "--proto")?)?,
                "--noproxy" => require_value(&mut arguments, "--noproxy", "*")?,
                "--tls-max" => require_value(&mut arguments, "--tls-max", "1.3")?,
                "--connect-timeout" => {
                    let value = take_value(&mut arguments, "--connect-timeout")?;
                    options.connect_timeout = parse_seconds(&value)?.unwrap_or(CONNECT_TIMEOUT);
                }
                "--max-time" => {
                    options.max_time = parse_seconds(&take_value(&mut arguments, "--max-time")?)?;
                }
                // Each of the two gives the other its default when that one
                // is unset, in the order they come, as in upstream.
                "--speed-limit" => {
                    let value = take_value(&mut arguments, "--speed-limit")?;
                    options.speed_limit = parse_count(&value)?;
                    if options.speed_time == 0 {
                        options.speed_time = 30;
                    }
                }
                "--speed-time" => {
                    let value = take_value(&mut arguments, "--speed-time")?;
                    options.speed_time = parse_count(&value)?;
                    if options.speed_limit == 0 {
                        options.speed_limit = 1;
                    }
                }
                "--user-agent" => {
                    options.user_agent = take_value(&mut arguments, "--user-agent")?;
                    reject_header_bytes(&options.user_agent, "--user-agent")?;
                }
                "--header" => {
                    let value = take_value(&mut arguments, "--header")?;
                    options.add_header(&value)?;
                }
                // The pair that keeps a secret off the command line: the
                // value comes in through the environment, and the argument
                // vector carries only the variable's name.
                "--variable" => {
                    let value = take_value(&mut arguments, "--variable")?;
                    let name = value.strip_prefix('%').ok_or_else(|| {
                        CurlError::usage(
                            "only environment imports (--variable %NAME) are supported",
                        )
                    })?;
                    if name.is_empty()
                        || !name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    {
                        return Err(CurlError::usage(format!("bad variable name `{name}`")));
                    }
                    let value = std::env::var(name).map_err(|_| {
                        CurlError::usage(format!("environment variable {name} is not set"))
                    })?;
                    variables.insert(name.to_owned(), value);
                }
                "--expand-header" => {
                    let value = take_value(&mut arguments, "--expand-header")?;
                    options.add_header(&expand(&value, &variables)?)?;
                }
                "--data-binary" => {
                    let value = take_value(&mut arguments, "--data-binary")?;
                    let data = match value.strip_prefix('@') {
                        Some("-") => DataSource::Stdin,
                        Some(_) => {
                            return Err(CurlError::usage(
                                "only `--data-binary @-` reads from a file (stdin)",
                            ));
                        }
                        None => DataSource::Literal(value),
                    };
                    if options.data.replace(data).is_some() {
                        return Err(CurlError::usage("only one --data-binary is supported"));
                    }
                }
                "--output" => require_value(&mut arguments, "--output", "-")?,
                "--write-out" => {
                    options.write_out = Some(take_value(&mut arguments, "--write-out")?);
                }
                "--cacert" => {
                    let value = PathBuf::from(take_value(&mut arguments, "--cacert")?);
                    if !value.is_absolute() {
                        return Err(CurlError::usage("--cacert requires an absolute path"));
                    }
                    options.ca_cert = Some(value);
                }
                "--url" => set_url(&mut url, take_value(&mut arguments, "--url")?)?,
                _ if argument.starts_with('-') => {
                    return Err(CurlError::usage(format!("unsupported option: {argument}")));
                }
                _ => set_url(&mut url, argument)?,
            }
        }

        options.url = url.ok_or_else(|| CurlError::usage("no URL specified"))?;
        Ok(Action::Transfer(options))
    }

    /// The low-speed limit in bytes per second and its period. As in upstream
    /// curl a slow transfer is aborted only when both are set; a zero given
    /// for either turns the check off.
    pub fn low_speed(&self) -> Option<(u64, Duration)> {
        (self.speed_limit != 0 && self.speed_time != 0)
            .then(|| (self.speed_limit, Duration::from_secs(self.speed_time)))
    }

    /// Record one `--header` argument: `Name: value` sets, `Name:` (empty
    /// value) suppresses. Diagnostics name the header but never repeat its
    /// value — an expanded value may be a secret.
    fn add_header(&mut self, argument: &str) -> CurlResult<()> {
        let Some((name, value)) = argument.split_once(':') else {
            return Err(CurlError::usage("a header must be `Name: value`"));
        };
        if name.is_empty() || !name.bytes().all(crate::http::is_token) {
            return Err(CurlError::usage(format!("bad header name `{name}`")));
        }
        let value = value.trim_matches([' ', '\t']);
        if value.is_empty() {
            self.suppressed.push(name.to_ascii_lowercase());
            return Ok(());
        }
        // Headers the transfer layer computes itself: accepting a caller's
        // value would silently break framing, so it is refused instead.
        for managed in [
            "host",
            "connection",
            "content-length",
            "transfer-encoding",
            "expect",
        ] {
            if name.eq_ignore_ascii_case(managed) {
                return Err(CurlError::usage(format!(
                    "the {name} header is set by curl and cannot be overridden"
                )));
            }
        }
        if !value
            .bytes()
            .all(|byte| byte == b'\t' || (0x20..0x7f).contains(&byte))
        {
            return Err(CurlError::usage(format!(
                "the value of the {name} header contains invalid bytes"
            )));
        }
        self.headers.push((name.to_owned(), value.to_owned()));
        Ok(())
    }
}

fn verbosity_count(argument: &str) -> Option<u8> {
    let suffix = argument.strip_prefix('-')?;
    if suffix.is_empty() || !suffix.bytes().all(|byte| byte == b'v') {
        return None;
    }
    u8::try_from(suffix.len()).ok()
}

/// Replace each `{{NAME}}` with the imported variable's value. Anything else
/// passes through verbatim; a `{{` that does not reference a known variable
/// is an error rather than a guess.
fn expand(text: &str, variables: &BTreeMap<String, String>) -> CurlResult<String> {
    let mut result = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        result.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find("}}")
            .ok_or_else(|| CurlError::usage("unterminated {{ in --expand-header"))?;
        let name = &after[..end];
        let value = variables.get(name).ok_or_else(|| {
            CurlError::usage(format!("unknown variable `{name}` in --expand-header"))
        })?;
        result.push_str(value);
        rest = &after[end + 2..];
    }
    result.push_str(rest);
    Ok(result)
}

fn exclusive_action(
    mut remaining: impl Iterator<Item = String>,
    action: Action,
) -> CurlResult<Action> {
    if remaining.next().is_some() {
        return Err(CurlError::usage(
            "--help and --version must be used on their own",
        ));
    }
    Ok(action)
}

fn take_value(arguments: &mut impl Iterator<Item = String>, option: &str) -> CurlResult<String> {
    arguments
        .next()
        .ok_or_else(|| CurlError::usage(format!("option {option} requires a value")))
}

fn require_value(
    arguments: &mut impl Iterator<Item = String>,
    option: &str,
    expected: &str,
) -> CurlResult<()> {
    let value = take_value(arguments, option)?;
    if value != expected {
        return Err(CurlError::usage(format!(
            "unsupported value for {option}: {value}"
        )));
    }
    Ok(())
}

/// `--max-time` and `--connect-timeout`, read as upstream reads them:
/// seconds, with decimals down to the millisecond, and whatever follows the
/// number is ignored. Zero is `None`.
fn parse_seconds(value: &str) -> CurlResult<Option<Duration>> {
    let invalid = || CurlError::usage(format!("expected a number of seconds, got `{value}`"));
    let digits = |text: &str| text.bytes().take_while(u8::is_ascii_digit).count();
    let (whole, rest) = value.split_at(digits(value));
    let seconds = crate::parse_decimal(whole, i64::MAX as u64 / 1000 - 1).ok_or_else(invalid)?;
    let mut millis = 0;
    if let Some(rest) = rest.strip_prefix('.') {
        let decimals = &rest[..digits(rest)];
        crate::parse_decimal(decimals, i64::MAX as u64).ok_or_else(invalid)?;
        let thousandths = decimals.bytes().chain(*b"000").take(3);
        millis = thousandths.fold(0, |sum, digit| sum * 10 + u64::from(digit - b'0'));
    }
    let total = Duration::from_millis(seconds * 1000 + millis);
    Ok((!total.is_zero()).then_some(total))
}

/// `--speed-limit` and `--speed-time`: a whole number, which may be zero.
fn parse_count(value: &str) -> CurlResult<u64> {
    crate::parse_decimal(value, i64::MAX as u64)
        .ok_or_else(|| CurlError::usage(format!("expected a whole number, got `{value}`")))
}

fn reject_header_bytes(value: &str, option: &str) -> CurlResult<()> {
    if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(CurlError::usage(format!(
            "{option} contains invalid header bytes"
        )));
    }
    Ok(())
}

fn set_url(url: &mut Option<String>, value: String) -> CurlResult<()> {
    if url.replace(value).is_some() {
        return Err(CurlError::usage("only one URL is supported"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_sets_are_explicit_and_https_is_the_default() {
        assert!(Options::default().protocols.check(Scheme::Http).is_err());
        assert!(Options::default().protocols.check(Scheme::Https).is_ok());
        for (value, http, https) in [
            ("=http", true, false),
            ("=https", false, true),
            ("=http,https", true, true),
            ("=https,http", true, true),
        ] {
            let Action::Transfer(options) =
                Options::parse(["--proto", value, "http://example.test/"]).unwrap()
            else {
                panic!("expected transfer")
            };
            assert_eq!(options.protocols.check(Scheme::Http).is_ok(), http);
            assert_eq!(options.protocols.check(Scheme::Https).is_ok(), https);
        }
        for value in ["http", "=all", "=http,ftp", "", "=https,"] {
            assert!(Protocols::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn parses_lorry_argument_vector() {
        let action = Options::parse([
            "--disable",
            "--silent",
            "--show-error",
            "--globoff",
            "--http1.1",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--disallow-username-in-url",
            "--tlsv1.2",
            "--tls-max",
            "1.3",
            "--connect-timeout",
            "30",
            "--max-time",
            "300",
            "--speed-limit",
            "1",
            "--speed-time",
            "30",
            "--user-agent",
            "lorry/0.1.0",
            "--header",
            "Accept-Encoding: identity",
            "--output",
            "-",
            "--write-out",
            "%{stderr}%{response_code}",
            "--cacert",
            "/tmp/ca.pem",
            "--url",
            "https://example.test/a",
        ])
        .unwrap();

        let Action::Transfer(options) = action else {
            panic!("expected a transfer");
        };
        assert!(options.silent);
        assert!(options.disallow_username_in_url);
        assert!(options.show_error);
        assert_eq!(options.user_agent, "lorry/0.1.0");
        assert_eq!(options.ca_cert, Some(PathBuf::from("/tmp/ca.pem")));
        assert_eq!(options.url, "https://example.test/a");
        assert_eq!(
            options.headers,
            [("Accept-Encoding".to_owned(), "identity".to_owned())]
        );
    }

    /// A streaming API request with an environment-expanded credential.
    #[test]
    fn parses_streaming_api_argument_vector() {
        // SAFETY: this test's variable name is unique to it.
        unsafe { std::env::set_var("CURL_TEST_STREAM_KEY", "sk-secret") };
        let action = Options::parse([
            "--disable",
            "--silent",
            "--show-error",
            "--no-buffer",
            "--include",
            "--http1.1",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--header",
            "Expect:",
            "--header",
            "Accept-Encoding: identity",
            "--connect-timeout",
            "30",
            "--max-time",
            "900",
            "--speed-limit",
            "1",
            "--speed-time",
            "90",
            "--header",
            "Content-Type: application/json",
            "--variable",
            "%CURL_TEST_STREAM_KEY",
            "--expand-header",
            "Authorization: Bearer {{CURL_TEST_STREAM_KEY}}",
            "--data-binary",
            "@-",
            "https://openrouter.ai/api/v1/chat/completions",
        ])
        .unwrap();

        let Action::Transfer(options) = action else {
            panic!("expected a transfer");
        };
        assert!(options.include);
        assert_eq!(options.data, Some(DataSource::Stdin));
        assert_eq!(options.suppressed, ["expect"]);
        assert_eq!(
            options.headers,
            [
                ("Accept-Encoding".to_owned(), "identity".to_owned()),
                ("Content-Type".to_owned(), "application/json".to_owned()),
                ("Authorization".to_owned(), "Bearer sk-secret".to_owned()),
            ]
        );
        assert_eq!(options.url, "https://openrouter.ai/api/v1/chat/completions");
    }

    #[test]
    fn header_arguments_are_validated_and_secrets_never_echoed() {
        let mut options = Options::default();
        options.add_header("X-One: 1").unwrap();
        options.add_header("Accept:").unwrap();
        assert_eq!(options.headers, [("X-One".to_owned(), "1".to_owned())]);
        assert_eq!(options.suppressed, ["accept"]);

        for (bad, mentions) in [
            ("no colon", "Name: value"),
            ("Bad Name: x", "bad header name"),
            (": empty", "bad header name"),
            ("Host: evil.test", "set by curl"),
            ("Content-Length: 4", "set by curl"),
            ("Connection: keep-alive", "set by curl"),
            ("Expect: 100-continue", "set by curl"),
            ("X-Secret: bad\u{7f}byte", "invalid bytes"),
        ] {
            let error = Options::default().add_header(bad).unwrap_err();
            assert_eq!(error.code(), CurlError::USAGE, "{bad}");
            assert!(error.message().contains(mentions), "{bad}: {error}");
            // The value may be a secret: diagnostics must not repeat it.
            let value = bad.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
            if !value.is_empty() {
                assert!(!error.message().contains(value), "{bad}: {error}");
            }
        }
    }

    #[test]
    fn variables_expand_strictly() {
        // SAFETY: this test's variable name is unique to it.
        unsafe { std::env::set_var("CURL_TEST_EXPAND", "value-7") };
        let mut variables = BTreeMap::new();
        variables.insert("CURL_TEST_EXPAND".to_owned(), "value-7".to_owned());
        assert_eq!(
            expand("Authorization: Bearer {{CURL_TEST_EXPAND}}", &variables).unwrap(),
            "Authorization: Bearer value-7"
        );
        assert_eq!(
            expand("plain text }} intact", &variables).unwrap(),
            "plain text }} intact"
        );
        for bad in ["x {{MISSING}}", "x {{CURL_TEST_EXPAND"] {
            assert_eq!(
                expand(bad, &variables).unwrap_err().code(),
                CurlError::USAGE,
                "{bad}"
            );
        }

        for arguments in [
            // An import of a variable the environment does not have.
            vec![
                "--variable",
                "%CURL_TEST_NOT_SET_ANYWHERE",
                "https://a.test",
            ],
            // Not the import form.
            vec!["--variable", "NAME=x", "https://a.test"],
            vec!["--variable", "%bad name", "https://a.test"],
            // Expansion of a variable that was never imported.
            vec![
                "--expand-header",
                "Authorization: {{CURL_TEST_NOT_SET_ANYWHERE}}",
                "https://a.test",
            ],
        ] {
            let error = Options::parse(arguments.clone()).unwrap_err();
            assert_eq!(error.code(), CurlError::USAGE, "{arguments:?}");
        }
    }

    #[test]
    fn data_binary_sources() {
        let Action::Transfer(options) =
            Options::parse(["--data-binary", "@-", "https://a.test"]).unwrap()
        else {
            panic!("expected a transfer");
        };
        assert_eq!(options.data, Some(DataSource::Stdin));

        let Action::Transfer(options) =
            Options::parse(["--data-binary", "a=b", "https://a.test"]).unwrap()
        else {
            panic!("expected a transfer");
        };
        assert_eq!(options.data, Some(DataSource::Literal("a=b".to_owned())));

        for arguments in [
            vec!["--data-binary", "@/etc/passwd", "https://a.test"],
            vec!["--data-binary", "x", "--data-binary", "y", "https://a.test"],
        ] {
            assert!(Options::parse(arguments).is_err());
        }
    }

    #[test]
    fn accepts_a_single_positional_url() {
        let Action::Transfer(options) = Options::parse(["https://example.test"]).unwrap() else {
            panic!("expected a transfer");
        };
        assert_eq!(options.url, "https://example.test");
    }

    #[test]
    fn verbosity_is_cumulative_and_bounded() {
        let Action::Transfer(options) =
            Options::parse(["-v", "-vv", "https://example.test"]).unwrap()
        else {
            panic!("expected a transfer");
        };
        assert_eq!(options.verbosity, 3);
        assert!(Options::parse(["-vvvv", "https://example.test"]).is_err());
        assert!(Options::parse(["-vv", "-vv", "https://example.test"]).is_err());
    }

    fn parse(arguments: &[&str]) -> CurlResult<Options> {
        let arguments = arguments.iter().copied().chain(["https://example.test"]);
        match Options::parse(arguments)? {
            Action::Transfer(options) => Ok(options),
            _ => panic!("expected a transfer"),
        }
    }

    /// Upstream's defaults: 300 seconds to connect, and no low-speed limit
    /// unless both of its values are set. Either option gives the other its
    /// default when that one is unset, so the order matters with a zero.
    #[test]
    fn connect_and_low_speed_limits_default_as_upstream() {
        let seconds = Duration::from_secs;
        assert_eq!(parse(&[]).unwrap().connect_timeout, seconds(300));
        for (value, timeout) in [("7", 7), ("0", 300), ("0.0009", 300)] {
            let options = parse(&["--connect-timeout", value]).unwrap();
            assert_eq!(options.connect_timeout, seconds(timeout), "{value}");
        }
        for (arguments, low_speed) in [
            (&[][..], None),
            (&["--speed-limit", "100"], Some((100, 30))),
            (&["--speed-time", "7"], Some((1, 7))),
            (
                &["--speed-limit", "100", "--speed-time", "7"],
                Some((100, 7)),
            ),
            (
                &["--speed-time", "007", "--speed-limit", "100"],
                Some((100, 7)),
            ),
            (&["--speed-limit", "0"], None),
            (&["--speed-time", "0"], None),
            (&["--speed-limit", "5", "--speed-time", "0"], None),
            (&["--speed-time", "0", "--speed-limit", "5"], Some((5, 30))),
            (&["--speed-limit", "0", "--speed-time", "9"], Some((1, 9))),
            (&["--speed-time", "9", "--speed-limit", "0"], None),
        ] {
            assert_eq!(
                parse(arguments).unwrap().low_speed(),
                low_speed.map(|(limit, period)| (limit, seconds(period))),
                "{arguments:?}"
            );
        }
    }

    /// The milliseconds are what upstream curl 8.18 makes of each value.
    #[test]
    fn timeouts_take_decimals_and_zero_means_none() {
        assert_eq!(Options::default().max_time, None);
        for (value, millis) in [
            ("300", Some(300_000)),
            ("1.5", Some(1500)),
            ("0.25", Some(250)),
            ("00012", Some(12_000)),
            ("1.0019", Some(1001)),
            ("2.000000000000000000000000000009", Some(2000)),
            ("0.001", Some(1)),
            // What follows the number is ignored.
            ("5x", Some(5000)),
            ("1.5s", Some(1500)),
            ("1.5.5", Some(1500)),
            ("1 ", Some(1000)),
            ("1e3", Some(1000)),
            ("0x10", None),
            ("0", None),
            ("0.0009", None),
            ("9223372036854774", Some(9_223_372_036_854_774_000)),
        ] {
            let options = parse(&["--max-time", value]).unwrap();
            assert_eq!(
                options.max_time,
                millis.map(Duration::from_millis),
                "{value}"
            );
        }
    }

    #[test]
    fn parses_location_flags() {
        assert!(!Options::default().follow_redirects);
        for flag in ["-L", "--location"] {
            let Action::Transfer(options) = Options::parse([flag, "https://example.test"]).unwrap()
            else {
                panic!("expected a transfer");
            };
            assert!(options.follow_redirects, "{flag}");
        }
    }

    #[test]
    fn rejects_unsupported_or_ambiguous_arguments() {
        for arguments in [
            vec!["--unknown-option"],
            vec!["--proto", "http", "--url", "https://example.test"],
            vec!["--header", "Host: other.test", "https://example.test"],
            vec!["--cacert", "relative.pem", "https://example.test"],
            vec!["https://one.test", "https://two.test"],
        ] {
            assert!(Options::parse(arguments).is_err());
        }
    }

    #[test]
    fn rejects_missing_and_invalid_values() {
        for arguments in [
            vec!["--url"],
            vec!["--speed-time", "seconds", "https://example.test"],
            vec!["--user-agent", "bad\nvalue", "https://example.test"],
        ] {
            let error = Options::parse(arguments).unwrap_err();
            assert_eq!(error.code(), CurlError::USAGE);
        }
        // Upstream refuses each of these as well.
        for value in [
            "",
            ".5",
            "1.",
            "-1",
            "+1",
            " 1",
            "x",
            "9223372036854775",
            "1.99999999999999999999",
        ] {
            for option in ["--max-time", "--connect-timeout"] {
                let error = parse(&[option, value]).unwrap_err();
                assert_eq!(error.code(), CurlError::USAGE, "{option} {value}");
            }
        }
        for value in [
            "",
            "1.5",
            "5x",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1k",
            "0x10",
            "9223372036854775808",
        ] {
            for option in ["--speed-time", "--speed-limit"] {
                let error = parse(&[option, value]).unwrap_err();
                assert_eq!(error.code(), CurlError::USAGE, "{option} {value}");
            }
        }
        let options = parse(&["--speed-limit", "9223372036854775807"]).unwrap();
        assert_eq!(options.speed_limit, i64::MAX as u64);
    }
}
