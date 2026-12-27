//! Reads and edits the bare-table TOML layout of the shipped SSH files.
//! Unsupported layouts fail instead of guessing which account a field belongs
//! to, and a user name is matched against parsed headers, not searched for.

use super::credentials::{Login, UserSecret, KEYS_DIR, USERS_FILE};
use super::invalid;
use std::collections::BTreeSet;
use std::io;
use std::ops::Range;

const SERVICE_VERSION: &str = "2";
const REGISTRY_VERSION: &str = "1";
const MAX_USER_NAME_BYTES: usize = 64;
// russhd refuses a whole registry past this, which denies every login.
const MAX_USERS: usize = 1024;
const SERVICE_FIELDS: [&str; 7] = [
    "version",
    "listen_on",
    "host_key",
    "users_file",
    "authorized_keys_dir",
    "allow_tcp_forwarding",
    "gateway_ports",
];

struct Table<'a> {
    name: &'a str,
    /// Where the table's first line would go.
    body: usize,
}

struct Field<'a> {
    table: &'a str,
    name: &'a str,
    value: Range<usize>,
}

struct Document<'a> {
    text: &'a str,
    tables: Vec<Table<'a>>,
    fields: Vec<Field<'a>>,
}

impl<'a> Document<'a> {
    fn parse(text: &'a str, version: &str) -> io::Result<Self> {
        let mut table = "";
        let mut seen = BTreeSet::new();
        let (mut tables, mut fields) = (Vec::new(), Vec::new());
        let mut offset = 0;
        while offset < text.len() {
            let rest = &text[offset..];
            let trimmed = rest.trim_start_matches([' ', '\t', '\r', '\n']);
            offset += rest.len() - trimmed.len();
            if trimmed.is_empty() {
                break;
            }
            let line_end = text[offset..]
                .find('\n')
                .map_or(text.len(), |end| offset + end);
            if trimmed.starts_with('#') {
                offset = line_end;
                continue;
            }
            if trimmed.starts_with('[') {
                let header = text[offset..line_end].split('#').next().unwrap().trim();
                table = header
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .filter(|s| s.split('.').all(bare_key))
                    .ok_or_else(|| invalid("unsupported SSH configuration table layout"))?;
                if !seen.insert((table, "")) {
                    return Err(invalid("duplicate SSH configuration table"));
                }
                tables.push(Table {
                    name: table,
                    body: (line_end + 1).min(text.len()),
                });
                offset = line_end;
                continue;
            }
            let (key, _) = text[offset..line_end]
                .split_once('=')
                .ok_or_else(|| invalid("expected an SSH configuration assignment"))?;
            let name = key.trim();
            if !bare_key(name) || !seen.insert((table, name)) {
                return Err(invalid("unsupported or duplicate SSH configuration field"));
            }
            let start = offset + key.len() + 1;
            let start =
                start + text[start..].len() - text[start..].trim_start_matches([' ', '\t']).len();
            let value = value_range(text, start)?;
            let end = text[value.end..]
                .find('\n')
                .map_or(text.len(), |end| value.end + end);
            let suffix = text[value.end..end].trim();
            if !suffix.is_empty() && !suffix.starts_with('#') {
                return Err(invalid("unsupported SSH configuration value suffix"));
            }
            fields.push(Field { table, name, value });
            offset = end;
        }
        let document = Self {
            text,
            tables,
            fields,
        };
        match document.field("", "version") {
            Some(field) if &text[field.value.clone()] == version => Ok(document),
            _ => Err(invalid("unsupported SSH configuration version")),
        }
    }

    fn field(&self, table: &str, name: &str) -> Option<&Field<'a>> {
        self.fields
            .iter()
            .find(|field| field.table == table && field.name == name)
    }

    fn table(&self, name: &str) -> Option<&Table<'a>> {
        self.tables.iter().find(|table| table.name == name)
    }

    /// A top-level string with nothing to unescape.
    fn literal(&self, name: &str) -> Option<&'a str> {
        let value = &self.text[self.field("", name)?.value.clone()];
        let inner = value
            .strip_prefix('\'')
            .and_then(|value| value.strip_suffix('\''))
            .or_else(|| {
                value
                    .strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
            })?;
        (!inner.contains(['\\', '\'', '"'])).then_some(inner)
    }

    fn apply(&self, mut edits: Vec<(Range<usize>, String)>) -> Vec<u8> {
        edits.sort_by_key(|(range, _)| range.start);
        let mut result = self.text.to_owned();
        for (range, value) in edits.into_iter().rev() {
            result.replace_range(range, &value);
        }
        result.into_bytes()
    }
}

/// Parses the version 2 `sshd.toml`, whose credential paths must be the
/// standard ones: paths read from inside an image are never followed.
fn service(text: &str) -> io::Result<Document<'_>> {
    let document = Document::parse(text, SERVICE_VERSION)?;
    if !document.tables.is_empty()
        || document
            .fields
            .iter()
            .any(|field| !SERVICE_FIELDS.contains(&field.name))
    {
        return Err(invalid("unsupported SSH service configuration schema"));
    }
    if document.field("", "listen_on").is_none()
        || document.field("", "host_key").is_none()
        || document.literal("users_file") != Some(USERS_FILE)
        || document.literal("authorized_keys_dir") != Some(KEYS_DIR)
    {
        return Err(invalid("unsupported SSH service configuration values"));
    }
    Ok(document)
}

/// Accepts a service configuration, which by its schema holds no user credentials.
pub(super) fn check_service(text: &str) -> io::Result<()> {
    service(text).map(|_| ())
}

pub(super) fn set_host_key(text: &str, key: &str) -> io::Result<Vec<u8>> {
    let document = service(text)?;
    let field = document
        .field("", "host_key")
        .ok_or_else(|| invalid("missing SSH host key field"))?;
    Ok(document.apply(vec![(field.value.clone(), quote(key))]))
}

fn registry(text: &str) -> io::Result<Document<'_>> {
    let document = Document::parse(text, REGISTRY_VERSION)?;
    if document.tables.len() > MAX_USERS {
        return Err(invalid("more than 1024 SSH users"));
    }
    for table in &document.tables {
        if !table
            .name
            .strip_prefix("users.")
            .is_some_and(valid_user_name)
        {
            return Err(invalid("unsupported SSH user table"));
        }
    }
    for field in &document.fields {
        let known = match field.table {
            "" => field.name == "version",
            _ => matches!(field.name, "salt" | "password_hash"),
        };
        if !known {
            return Err(invalid("unsupported SSH user field"));
        }
    }
    Ok(document)
}

/// Selects `login`, whose name passed `valid_user_name`, and applies `secret`
/// to its record, adding whichever verifier fields are missing. `None` means
/// the registry stays as it is. One parse decides all of it, so what gets
/// edited is what passed the checks.
pub(super) fn update_user(
    text: &str,
    login: &Login,
    secret: &UserSecret,
) -> io::Result<Option<Vec<u8>>> {
    let document = registry(text)?;
    let name = format!("users.{}", login.name());
    let verifier = match secret {
        UserSecret::Password { salt, hash } => Some([("salt", salt), ("password_hash", hash)]),
        UserSecret::PublicKey(_) => None,
    };
    match (login, document.table(&name)) {
        (Login::New(_), Some(_)) => Err(invalid("SSH user already exists")),
        (Login::Existing(_), None) => Err(invalid("no such SSH user")),
        (Login::New(_), None) if document.tables.len() == MAX_USERS => {
            Err(invalid("already 1024 SSH users"))
        }
        (Login::New(_), None) => {
            let mut result = text.to_owned();
            if !result.ends_with('\n') {
                result.push('\n');
            }
            result.push_str(&format!("\n[{name}]\n"));
            for (field, value) in verifier.into_iter().flatten() {
                result.push_str(&format!("{field} = {}\n", quote(value)));
            }
            Ok(Some(result.into_bytes()))
        }
        (Login::Existing(_), Some(table)) => {
            let Some(verifier) = verifier else {
                return Ok(None);
            };
            let mut edits = Vec::new();
            let mut missing = String::new();
            for (field, value) in verifier {
                match document.field(&name, field) {
                    Some(field) => edits.push((field.value.clone(), quote(value))),
                    None => missing.push_str(&format!("{field} = {}\n", quote(value))),
                }
            }
            if !missing.is_empty() {
                if !text[..table.body].ends_with('\n') {
                    missing.insert(0, '\n');
                }
                edits.push((table.body..table.body, missing));
            }
            Ok(Some(document.apply(edits)))
        }
    }
}

pub(crate) fn valid_user_name(name: &str) -> bool {
    name.len() <= MAX_USER_NAME_BYTES && bare_key(name)
}

fn bare_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

fn value_range(config: &str, start: usize) -> io::Result<Range<usize>> {
    let bytes = config.as_bytes();
    let Some(&quote) = bytes.get(start) else {
        return Err(invalid("missing SSH configuration value"));
    };
    if !matches!(quote, b'\'' | b'"') {
        let end = config[start..]
            .find(['#', '\n', '\r'])
            .map_or(config.len(), |end| start + end);
        let value = config[start..end].trim_end();
        // Other shipped fields are scalar strings, integers, or booleans.
        if value.is_empty()
            || !value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'+' | b'-' | b':'))
        {
            return Err(invalid("unsupported SSH configuration value layout"));
        }
        return Ok(start..start + value.len());
    }
    let width = if bytes.get(start..start + 3) == Some(&[quote; 3]) {
        3
    } else {
        1
    };
    let mut cursor = start + width;
    while cursor < bytes.len() {
        if quote == b'"' && bytes[cursor] == b'\\' {
            cursor += 2;
        } else if bytes[cursor] == quote {
            let run = bytes[cursor..].iter().take_while(|&&c| c == quote).count();
            if width == 1 {
                return Ok(start..cursor + 1);
            }
            if run >= 3 {
                if run > 5 {
                    return Err(invalid("invalid SSH configuration string delimiter"));
                }
                return Ok(start..cursor + run);
            }
            cursor += run;
        } else {
            if width == 1 && matches!(bytes[cursor], b'\n' | b'\r') {
                return Err(invalid("unterminated SSH configuration string"));
            }
            cursor += 1;
        }
    }
    Err(invalid("unterminated SSH configuration string"))
}

fn quote(value: &str) -> String {
    use std::fmt::Write;
    let mut result = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            c if c.is_control() => write!(&mut result, "\\u{:04X}", c as u32).unwrap(),
            c => result.push(c),
        }
    }
    result.push('"');
    result
}
