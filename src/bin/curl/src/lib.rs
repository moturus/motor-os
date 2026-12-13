mod error;
mod http;
mod options;
mod tls;
mod transfer;
mod url;
mod write_out;

use std::sync::atomic::{AtomicU8, Ordering};

pub use error::{CurlError, CurlResult};
pub use http::{Response, receive_response, write_request};
pub use options::{Action, DataSource, Options, Protocols};
pub use tls::client_config;
pub use transfer::transfer;
pub use url::{HttpUrl, Scheme};
pub use write_out::{TransferInfo, write_out};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

static VERBOSITY: AtomicU8 = AtomicU8::new(0);

#[doc(hidden)]
pub fn set_verbosity(level: u8) {
    VERBOSITY.store(level.min(3), Ordering::Relaxed);
}

#[doc(hidden)]
pub fn verbose(level: u8, message: &str) {
    if VERBOSITY.load(Ordering::Relaxed) < level {
        return;
    }
    use std::io::Write;
    if std::env::var_os("MOTOR_CURL_VERBOSE_STDERR").is_some() {
        let mut output = std::io::stderr().lock();
        let _ = writeln!(output, "curl-v{level}: {message}");
        let _ = output.flush();
    } else {
        let mut output = std::io::stdout().lock();
        let _ = writeln!(output, "curl-v{level}: {message}");
        let _ = output.flush();
    }
}

/// A decimal number of at most `max` as upstream curl reads one: digits and
/// nothing else, not even a sign.
pub(crate) fn parse_decimal(digits: &str, max: u64) -> Option<u64> {
    let plain = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
    digits.parse().ok().filter(|number| plain && *number <= max)
}

pub fn help() -> &'static str {
    "Usage: curl [OPTIONS] --url <HTTP(S)-URL>

Options:
  -L, --location                      Follow HTTP redirects
  -v, -vv, -vvv                       Print increasing detail to stdout
      --disable                       Disable curl configuration files
      --silent                        Suppress progress output
      --show-error                    Show errors when used with --silent
      --include                       Write the response head before the body
      --no-buffer                     Unbuffered output (always on)
      --globoff                       Disable URL globbing
      --http1.1                       Use HTTP/1.1
      --proto <SET>                   =https (default), =http, or =http,https
      --noproxy *                     Disable proxies
      --disallow-username-in-url      Reject URL user information
      --tlsv1.2                       Require TLS 1.2 or newer
      --tls-max 1.3                   Permit TLS 1.3 at most
      --connect-timeout <SECONDS>     Bound connection establishment
      --max-time <SECONDS>            Bound the complete transfer
      --speed-limit <BYTES>           Set the low-speed byte threshold
      --speed-time <SECONDS>          Set the low-speed interval
      --user-agent <VALUE>            Set the User-Agent header
      --header <HEADER>               Add a request header (`Name:` removes)
      --variable %NAME                Import NAME from the environment
      --expand-header <HEADER>        Add a header, expanding {{NAME}}
      --data-binary <DATA | @->       POST the data (@- reads stdin)
      --output -                      Write the response body to stdout
      --write-out <FORMAT>            Write transfer metadata
      --cacert <ABSOLUTE-PATH>        Load trust roots from a PEM file
      --url <HTTP(S)-URL>             Set the request URL
      --help                          Print help
      --version                       Print version
"
}

pub fn version() -> String {
    format!("curl {VERSION} (Motor OS) rustls\nProtocols: http https\n")
}

#[cfg(test)]
mod tests {
    /// A `\` line continuation in the literal would strip the indentation.
    #[test]
    fn help_options_are_indented_and_their_descriptions_aligned() {
        let options = super::help().split_once("Options:\n").unwrap().1;
        assert!(options.lines().count() > 20);
        for line in options.lines() {
            let (flags, description) = line.split_at(38);
            assert!(
                flags.starts_with("  -") || flags.starts_with("      --"),
                "{line:?}"
            );
            assert!(flags.ends_with("  "), "{line:?}");
            assert!(!description.starts_with(' '), "{line:?}");
        }
    }
}
