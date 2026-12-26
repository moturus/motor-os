use crate::atomic::AtomicFile;
use crate::cli::Verbosity;
use crate::config::{CargoCompat, Config};
use crate::diagnostic::{Error, Result};
use crate::hash::{FieldDigest, hex};
use crate::process;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Clone, Debug)]
pub struct Toolchain {
    pub environment: BTreeMap<String, std::ffi::OsString>,
    pub rustc: PathBuf,
    pub clippy: Option<ClippyDriver>,
    pub verbose_version: String,
    pub release: String,
    pub host: String,
    pub compatibility: CargoCompat,
    /// Where rustc query results are recorded, if anywhere.
    pub query_cache: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct ClippyDriver {
    pub path: PathBuf,
    pub sha256: [u8; 32],
    pub arguments: String,
}

#[derive(Clone, Debug)]
pub struct TargetInfo {
    pub triple: String,
    pub cfg: CfgSet,
}

impl Toolchain {
    pub fn discover(selector: Option<&str>, config: &Config, clippy: bool) -> Result<Self> {
        // Vendoring queries the compiler before asking about repository settings.
        let environment =
            if config.policy.trust_cargo_cache || config.unapproved_cargo_configs().is_empty() {
                config.environment.clone()
            } else {
                BTreeMap::new()
            };
        let mut rustc = if cfg!(target_os = "motor") {
            if selector.is_some() {
                return Err(Error::failure(
                    "leading `+toolchain` selection requires rustup and is unavailable on Motor",
                ));
            }
            env::var_os("RUSTC")
                .map(PathBuf::from)
                .map(|rustc| program_path(&rustc).unwrap_or(rustc))
                .or_else(|| config.rustc.clone())
                .unwrap_or_else(|| PathBuf::from("/user/bin/dev/rustc"))
        } else if let Some(selector) = selector {
            let rustup = find_program("rustup").ok_or_else(|| {
                Error::failure(format!(
                    "cannot resolve `+{selector}` because `rustup` was not found in PATH"
                ))
                .with_help("install rustup or omit the leading toolchain selector")
            })?;
            let output = process::query(
                &rustup,
                &["which", "rustc", "--toolchain", selector],
                "rustup toolchain lookup",
            )?;
            let value = String::from_utf8(output.stdout)
                .map_err(|_| Error::failure("rustup returned a non-Unicode rustc path"))?;
            let value = value.trim();
            if value.is_empty() {
                return Err(Error::failure(format!(
                    "rustup returned no rustc path for `+{selector}`"
                )));
            }
            PathBuf::from(value)
        } else {
            env::var_os("RUSTC")
                .map(PathBuf::from)
                .map(|rustc| program_path(&rustc).unwrap_or(rustc))
                .or_else(|| config.rustc.clone())
                .or_else(|| find_program("rustc"))
                .ok_or_else(|| {
                    Error::failure("rustc was not found")
                        .with_help("set RUSTC, configure toolchain.rustc, or add rustc to PATH")
                })?
        };
        if !cfg!(target_os = "motor") {
            rustc = resolve_rustup_proxy(rustc)?;
        }

        validate_program(&rustc, "rustc")?;
        let query_cache = config
            .cache_directory()
            .ok()
            .map(|cache| query_cache_directory(&cache));
        let output = cached_query(
            query_cache.as_deref(),
            &rustc,
            &["--version", "--verbose"],
            "rustc version query",
            &environment,
        )?;
        let verbose_version = String::from_utf8(output)
            .map_err(|_| Error::failure("rustc version output is not Unicode"))?;
        let fields = parse_verbose_version(&verbose_version)?;
        let release = fields["release"].clone();
        let host = fields["host"].clone();
        let inferred = infer_compatibility(&release);
        let compatibility = config.compatibility(inferred).ok_or_else(|| {
            Error::failure(format!(
                "rustc release `{release}` does not identify a supported Cargo compatibility family"
            ))
            .with_help(
                "use Rust 1.99, 1.100 or 1.101, or set `cargo-compat-version` to the matching family for a custom toolchain",
            )
        })?;
        let clippy = clippy
            .then(|| discover_clippy_driver(&rustc, &verbose_version, &environment))
            .transpose()?;

        Ok(Self {
            environment,
            rustc,
            clippy,
            verbose_version,
            release,
            host,
            compatibility,
            query_cache,
        })
    }

    pub fn report(&self, config: &Config, notes: Verbosity) {
        if notes == Verbosity::Quiet {
            return;
        }
        if config
            .cargo_compat
            .is_some_and(|setting| setting != self.compatibility)
        {
            eprintln!(
                "note: using Cargo {} with rustc {} despite the preserved Motor role setting 1.99. Set `cargo-compat-version = \"1.99\"` in the workspace lorry.toml to keep 1.99 behavior.",
                self.compatibility.as_str(),
                self.release
            );
        }
        if notes == Verbosity::Verbose {
            eprintln!(
                "Using {} (rustc {}, Cargo {} compatibility)",
                self.rustc.display(),
                self.release,
                self.compatibility.as_str()
            );
        }
    }

    pub fn target_info(&self, explicit_target: Option<&str>) -> Result<TargetInfo> {
        let mut arguments = vec!["--print", "cfg"];
        if let Some(target) = explicit_target {
            arguments.extend(["--target", target]);
        }
        let output = cached_query(
            self.query_cache.as_deref(),
            &self.rustc,
            &arguments,
            "rustc target cfg query",
            &self.environment,
        )
        .map_err(|error| {
            if error.exit_code() == 130 {
                return error;
            }
            Error::failure(format!(
                "rustc does not support target `{}`: {error}",
                explicit_target.unwrap_or(&self.host)
            ))
            .with_help("install the target's standard library or choose another target")
        })?;
        let text = String::from_utf8(output)
            .map_err(|_| Error::failure("rustc target cfg output is not Unicode"))?;
        Ok(TargetInfo {
            triple: explicit_target.unwrap_or(&self.host).to_owned(),
            cfg: CfgSet::parse(&text)?,
        })
    }
}

fn query_cache_directory(cache: &Path) -> PathBuf {
    cache.join("rustc-queries")
}

/// Runs a rustc query, or reuses its recorded output while the rustc file is
/// unchanged. Like Cargo's `target/.rustc_info.json`, a record is keyed on the
/// rustc path, size, and modification time. Cache failures only cost a query.
fn cached_query(
    cache: Option<&Path>,
    rustc: &Path,
    arguments: &[&str],
    description: &str,
    environment: &BTreeMap<String, std::ffi::OsString>,
) -> Result<Vec<u8>> {
    const MAX_RECORD_BYTES: u64 = 1024 * 1024;
    let record = cache.and_then(|cache| {
        let metadata = fs::metadata(rustc).ok()?;
        let modified = metadata.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        let mut key = FieldDigest::tagged(b"lorry-rustc-query-v2\0");
        key.field(rustc.as_os_str().as_encoded_bytes());
        key.field(&metadata.len().to_le_bytes());
        key.field(&modified.as_nanos().to_le_bytes());
        key.field(&(arguments.len() as u64).to_le_bytes());
        for argument in arguments {
            key.field(argument.as_bytes());
        }
        for (name, value) in environment {
            key.field(name.as_bytes());
            key.field(value.as_encoded_bytes());
        }
        Some(cache.join(hex(&key.finish())))
    });
    #[cfg(not(target_os = "motor"))]
    let records = record.iter().cloned().collect::<Vec<_>>();
    #[cfg(target_os = "motor")]
    let records = record.as_ref().map_or_else(Vec::new, |record| {
        [crate::role::Role::None, crate::role::Role::Interactive]
            .map(|role| {
                query_cache_directory(&role.cache_directory()).join(record.file_name().unwrap())
            })
            .to_vec()
    });
    for path in records {
        let Ok(file) = fs::File::open(path) else {
            continue;
        };
        let mut bytes = Vec::new();
        if file
            .take(MAX_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_ok_and(|read| read as u64 <= MAX_RECORD_BYTES)
        {
            return Ok(bytes);
        }
    }
    let output = process::query_rustc(rustc, arguments, description, environment)?.stdout;
    if let Some(path) = &record {
        let _ = write_record(path, &output);
    }
    Ok(output)
}

fn write_record(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| Error::failure(error.to_string()))?;
    }
    let mut record = AtomicFile::new(path)?;
    record.write_all(bytes)?;
    record.commit()
}

fn discover_clippy_driver(
    rustc: &Path,
    rustc_version: &str,
    environment: &BTreeMap<String, std::ffi::OsString>,
) -> Result<ClippyDriver> {
    let path = rustc.with_file_name(if cfg!(windows) {
        "clippy-driver.exe"
    } else {
        "clippy-driver"
    });
    validate_program(&path, "Clippy driver").map_err(|error| {
        error.with_help("install clippy-driver beside the selected rustc, from the same toolchain")
    })?;
    let output = process::query_rustc(
        &path,
        &["--rustc", "-vV"],
        "Clippy embedded compiler version query",
        environment,
    )?;
    let version = String::from_utf8(output.stdout)
        .map_err(|_| Error::failure("Clippy embedded compiler version output is not Unicode"))?;
    if version.trim() != rustc_version.trim() {
        return Err(Error::failure(format!(
            "Clippy driver `{}` does not embed the selected rustc `{}`",
            path.display(),
            rustc.display()
        ))
        .with_help("select rustc and clippy-driver from the same toolchain"));
    }
    let mut sha256 = crate::hash::sha256_file(&path)?;
    if cfg!(target_os = "motor") && path == Path::new("/user/bin/dev/clippy-driver") {
        // The shipped sibling is a TMPDIR launcher; bind the compiler payload
        // too, so a driver rebuilt from the same rustc cannot reuse old lints.
        let payload = crate::hash::sha256_file(Path::new("/user/lib/rust/bin/clippy-driver"))?;
        let mut digest = crate::hash::Sha256::new();
        digest.update(&sha256);
        digest.update(&payload);
        sha256 = digest.finish();
    }
    Ok(ClippyDriver {
        path,
        sha256,
        arguments: String::new(),
    })
}

fn resolve_rustup_proxy(rustc: PathBuf) -> Result<PathBuf> {
    let canonical = fs::canonicalize(&rustc).map_err(|error| {
        Error::failure(format!(
            "failed to resolve rustc path `{}`: {error}",
            rustc.display()
        ))
    })?;
    if canonical.file_stem().and_then(|name| name.to_str()) != Some("rustup") {
        return Ok(rustc);
    }
    let rustup = find_program("rustup").ok_or_else(|| {
        Error::failure(format!(
            "rustc `{}` is a rustup proxy, but rustup was not found",
            rustc.display()
        ))
    })?;
    let output = process::query(&rustup, &["which", "rustc"], "rustup rustc lookup")?;
    let value = String::from_utf8(output.stdout)
        .map_err(|_| Error::failure("rustup returned a non-Unicode rustc path"))?;
    let path = PathBuf::from(value.trim());
    if path.as_os_str().is_empty() {
        return Err(Error::failure("rustup returned no rustc path"));
    }
    Ok(path)
}

fn parse_verbose_version(text: &str) -> Result<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':') {
            fields.insert(key.trim().to_owned(), value.trim().to_owned());
        }
    }
    for required in ["release", "host"] {
        if !fields.contains_key(required) {
            return Err(Error::failure(format!(
                "rustc verbose version output is missing `{required}:`"
            )));
        }
    }
    Ok(fields)
}

fn infer_compatibility(release: &str) -> Option<CargoCompat> {
    let version = release.split('-').next()?;
    let (family, patch) = version.rsplit_once('.')?;
    if patch.is_empty() || !patch.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    CargoCompat::parse(family)
}

/// Where a program runs from: like `Command`, a bare name is looked up on
/// PATH, and any other path is used as given.
pub(crate) fn program_path(program: &Path) -> Option<PathBuf> {
    match program.to_str() {
        Some(name) if !name.contains('/') => find_program(name),
        _ => Some(program.to_owned()),
    }
}

fn find_program(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let path = PathBuf::from(name);
        return path.is_file().then_some(path);
    }
    env::split_paths(&env::var_os("PATH")?)
        .map(|directory| directory.join(name))
        .find(|path| is_executable(path))
}

fn validate_program(path: &Path, description: &str) -> Result<()> {
    if !is_executable(path) {
        return Err(Error::failure(format!(
            "configured {description} `{}` is not a regular executable file",
            path.display()
        )));
    }
    Ok(())
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[derive(Clone, Debug, Default)]
pub struct CfgSet {
    names: BTreeSet<String>,
    values: BTreeMap<String, BTreeSet<String>>,
}

impl CfgSet {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let mut set = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some((key, raw)) = line.split_once('=') {
                let value = raw
                    .strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
                    .ok_or_else(|| {
                        Error::failure(format!("malformed rustc cfg output `{line}`"))
                    })?;
                set.values
                    .entry(key.to_owned())
                    .or_default()
                    .insert(value.to_owned());
            } else {
                set.names.insert(line.to_owned());
            }
        }
        Ok(set)
    }

    pub fn matching_selectors<'a>(
        &self,
        selectors: impl IntoIterator<Item = &'a str>,
    ) -> Result<Vec<String>> {
        selectors
            .into_iter()
            .filter_map(|selector| match evaluate_selector(selector, self) {
                Ok(true) => Some(Ok(selector.to_owned())),
                Ok(false) => None,
                Err(error) => Some(Err(error)),
            })
            .collect()
    }

    pub fn matches_selector(&self, selector: &str) -> Result<bool> {
        evaluate_selector(selector, self)
    }

    pub(crate) fn cargo_environment(&self) -> BTreeMap<String, String> {
        let mut environment = self
            .names
            .iter()
            .map(|name| (name.clone(), String::new()))
            .collect::<BTreeMap<_, _>>();
        for (name, values) in &self.values {
            environment.insert(
                name.clone(),
                values.iter().cloned().collect::<Vec<_>>().join(","),
            );
        }
        environment
    }
}

fn evaluate_selector(selector: &str, cfg: &CfgSet) -> Result<bool> {
    Ok(parse_selector(selector, cfg, false)?.0)
}

pub(crate) fn canonical_selector(selector: &str) -> Result<String> {
    if selector.starts_with("cfg(") {
        Ok(format!(
            "cfg({})",
            parse_selector(selector, &CfgSet::default(), true)?.1
        ))
    } else {
        Ok(selector.to_owned())
    }
}

fn parse_selector(selector: &str, cfg: &CfgSet, render: bool) -> Result<(bool, String)> {
    let expression = selector
        .strip_prefix("cfg(")
        .and_then(|value| value.strip_suffix(')'))
        .ok_or_else(|| Error::failure(format!("invalid cfg selector `{selector}`")))?;
    let mut parser = CfgParser {
        source: expression.as_bytes(),
        position: 0,
        cfg,
        render,
    };
    let result = parser.expression()?;
    parser.space();
    if parser.position != parser.source.len() {
        return Err(parser.error("unexpected trailing cfg syntax"));
    }
    Ok(result)
}

struct CfgParser<'a> {
    source: &'a [u8],
    position: usize,
    cfg: &'a CfgSet,
    render: bool,
}

impl CfgParser<'_> {
    fn expression(&mut self) -> Result<(bool, String)> {
        self.space();
        let name = self.identifier()?;
        self.space();
        if self.take(b'=') {
            self.space();
            let value = self.string()?;
            let enabled = self
                .cfg
                .values
                .get(&name)
                .is_some_and(|values| values.contains(&value));
            return Ok((
                enabled,
                if self.render {
                    format!("{name} = \"{value}\"")
                } else {
                    String::new()
                },
            ));
        }
        if !self.take(b'(') {
            // Like Cargo, `true` and `false` are literals, not cfg names.
            let enabled = match name.as_str() {
                "true" => true,
                "false" => false,
                _ => self.cfg.names.contains(&name),
            };
            return Ok((enabled, name));
        }
        let mut values = Vec::new();
        loop {
            self.space();
            if self.take(b')') {
                break;
            }
            values.push(self.expression()?);
            self.space();
            if self.take(b')') {
                break;
            }
            if !self.take(b',') {
                return Err(self.error("expected `,` or `)`"));
            }
        }
        let enabled = match name.as_str() {
            "all" => values.iter().all(|value| value.0),
            "any" => values.iter().any(|value| value.0),
            "not" if values.len() == 1 => !values[0].0,
            "not" => return Err(self.error("`not` requires exactly one argument")),
            _ => return Err(self.error(format!("unknown cfg predicate `{name}`"))),
        };
        let rendered = if self.render {
            let arguments = values
                .into_iter()
                .map(|value| value.1)
                .collect::<Vec<_>>()
                .join(", ");
            format!("{name}({arguments})")
        } else {
            String::new()
        };
        Ok((enabled, rendered))
    }

    fn identifier(&mut self) -> Result<String> {
        let start = self.position;
        while self
            .source
            .get(self.position)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            self.position += 1;
        }
        if start == self.position {
            return Err(self.error("expected cfg identifier"));
        }
        Ok(String::from_utf8(self.source[start..self.position].to_vec()).unwrap())
    }

    fn string(&mut self) -> Result<String> {
        if !self.take(b'"') {
            return Err(self.error("expected quoted cfg value"));
        }
        let start = self.position;
        while self
            .source
            .get(self.position)
            .is_some_and(|byte| *byte != b'"')
        {
            if self.source[self.position] == b'\\' {
                return Err(self.error("cfg string escapes are not supported"));
            }
            self.position += 1;
        }
        if !self.take(b'"') {
            return Err(self.error("unterminated cfg value"));
        }
        Ok(String::from_utf8(self.source[start..self.position - 1].to_vec()).unwrap())
    }

    fn space(&mut self) {
        while self
            .source
            .get(self.position)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.position += 1;
        }
    }

    fn take(&mut self, byte: u8) -> bool {
        if self.source.get(self.position) == Some(&byte) {
            self.position += 1;
            true
        } else {
            false
        }
    }

    fn error(&self, message: impl std::fmt::Display) -> Error {
        Error::failure(format!(
            "invalid Cargo target cfg expression at byte {}: {message}",
            self.position
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_program_names_run_from_path() {
        let shell = program_path(Path::new("sh")).unwrap();
        assert!(shell.is_absolute() && shell.is_file());
        assert_eq!(
            program_path(Path::new("relative/tool")),
            Some(PathBuf::from("relative/tool"))
        );
        assert_eq!(program_path(Path::new("lorry-no-such-program")), None);
    }

    #[test]
    fn canonical_target_cfgs_preserve_values_and_remove_trailing_commas() {
        assert_eq!(
            canonical_selector("cfg(all( unix,not( target_os=\"motor\"), any(),))").unwrap(),
            "cfg(all(unix, not(target_os = \"motor\"), any()))"
        );
        assert_eq!(
            canonical_selector("cfg(custom=\"two words\")").unwrap(),
            "cfg(custom = \"two words\")"
        );
        assert_eq!(
            canonical_selector("x86_64-unknown-motor").unwrap(),
            "x86_64-unknown-motor"
        );
        assert!(canonical_selector("cfg(not(unix, windows))").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn clippy_discovery_requires_a_matching_executable_sibling() {
        use std::os::unix::fs::PermissionsExt;

        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let root = std::env::temp_dir().join(format!(
            "lorry-clippy-driver-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let fixture = Fixture(root);
        let rustc = fixture.0.join("rustc");
        let driver = fixture.0.join("clippy-driver");
        let version = "rustc 1.99.0-dev\ncommit-hash: selected\nhost: host\nrelease: 1.99.0-dev\n";
        // A process that forks while this one holds the driver open for writing
        // makes executing it fail with ETXTBSY, so a child process writes it.
        let install = |contents: &str, mode: u32| {
            let staged = fixture.0.join("staged-driver");
            fs::write(&staged, contents).unwrap();
            let _ = fs::remove_file(&driver);
            let status = std::process::Command::new("cp")
                .arg(&staged)
                .arg(&driver)
                .status()
                .unwrap();
            assert!(status.success());
            fs::set_permissions(&driver, fs::Permissions::from_mode(mode)).unwrap();
        };
        let environment = BTreeMap::new();
        let missing = discover_clippy_driver(&rustc, version, &environment).unwrap_err();
        assert!(missing.render().contains("beside the selected rustc"));
        install("#!/bin/sh\nprintf 'different compiler\\n'\n", 0o644);
        assert!(discover_clippy_driver(&rustc, version, &environment).is_err());
        fs::set_permissions(&driver, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            discover_clippy_driver(&rustc, version, &environment)
                .unwrap_err()
                .render()
                .contains("does not embed the selected rustc")
        );
        let script = format!(
            "#!/bin/sh\n[ \"$*\" = '--rustc -vV' ] || exit 2\ncat <<'VERSION'\n{version}VERSION\n"
        );
        install(&script, 0o755);
        let first = discover_clippy_driver(&rustc, version, &environment).unwrap();
        assert_eq!(first.path, driver);
        assert_eq!(first.sha256, crate::hash::sha256_file(&driver).unwrap());
        install(&format!("{script}# changed lint implementation\n"), 0o755);
        assert_ne!(
            first.sha256,
            discover_clippy_driver(&rustc, version, &environment)
                .unwrap()
                .sha256
        );
        assert!(
            discover_clippy_driver(&rustc, &version.replace("selected", "other"), &environment)
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn rustc_queries_are_reused_until_rustc_changes() {
        let root = std::env::temp_dir().join(format!("lorry-rustc-queries-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let rustc = root.join("rustc");
        let log = root.join("log");
        let cache = root.join("cache");
        // A child process installs the script, so no forked child holds it
        // open for writing (ETXTBSY).
        let install = |output: &str| {
            let staged = root.join("staged");
            fs::write(
                &staged,
                format!(
                    "#!/bin/sh\necho \"$*\" >>'{}'\nprintf '{output}'\n",
                    log.display()
                ),
            )
            .unwrap();
            assert!(
                std::process::Command::new("cp")
                    .arg(&staged)
                    .arg(&rustc)
                    .status()
                    .unwrap()
                    .success()
            );
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&rustc, fs::Permissions::from_mode(0o755)).unwrap();
        };
        let runs = || fs::read_to_string(&log).unwrap_or_default().lines().count();
        let query = |arguments: &[&str]| {
            cached_query(
                Some(&cache),
                &rustc,
                arguments,
                "test query",
                &BTreeMap::new(),
            )
            .unwrap()
        };
        install("first");
        assert_eq!(query(&["--print", "cfg"]), b"first");
        assert_eq!(query(&["--print", "cfg"]), b"first");
        assert_eq!(runs(), 1);
        assert_eq!(query(&["--print", "cfg", "--target", "other"]), b"first");
        assert_eq!(runs(), 2);
        // Environment names and values cannot alias trailing query arguments.
        let environment = BTreeMap::from([("--target".to_owned(), "other".into())]);
        cached_query(
            Some(&cache),
            &rustc,
            &["--print", "cfg"],
            "test query",
            &environment,
        )
        .unwrap();
        assert_eq!(runs(), 3);
        install("second, longer");
        assert_eq!(query(&["--print", "cfg"]), b"second, longer");
        assert_eq!(runs(), 4);
        assert_eq!(
            cached_query(
                None,
                &rustc,
                &["--print", "cfg"],
                "test query",
                &BTreeMap::new()
            )
            .unwrap(),
            b"second, longer"
        );
        assert_eq!(runs(), 5);
        install("'\"$LORRY_QUERY_ENV\"'");
        for value in ["first", "first", "changed"] {
            let environment = BTreeMap::from([("LORRY_QUERY_ENV".to_owned(), value.into())]);
            assert_eq!(
                cached_query(
                    Some(&cache),
                    &rustc,
                    &["--print", "cfg"],
                    "test query",
                    &environment
                )
                .unwrap(),
                value.as_bytes()
            );
        }
        assert_eq!(runs(), 7);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(not(target_os = "motor"))]
    #[test]
    fn selected_toolchains_clippy_embeds_its_rustc() {
        let toolchain = Toolchain::discover(None, &Config::default(), true).unwrap();
        let driver = toolchain.clippy.unwrap();
        assert_eq!(driver.path.parent(), toolchain.rustc.parent());
        assert_eq!(
            driver.sha256,
            crate::hash::sha256_file(&driver.path).unwrap()
        );
    }

    #[test]
    fn parses_rustc_verbose_version_and_family() {
        let fields = parse_verbose_version(
            "rustc 1.99.0-dev\nhost: x86_64-unknown-linux-gnu\nrelease: 1.99.0-dev\n",
        )
        .unwrap();
        assert_eq!(fields["host"], "x86_64-unknown-linux-gnu");
        assert_eq!(
            infer_compatibility(&fields["release"]),
            Some(CargoCompat::V1_99)
        );
        assert_eq!(infer_compatibility("1.99.0-dev"), Some(CargoCompat::V1_99));
        assert_eq!(infer_compatibility("1.99.1"), Some(CargoCompat::V1_99));
        assert_eq!(infer_compatibility("1.99.1-dev"), Some(CargoCompat::V1_99));
        assert_eq!(
            infer_compatibility("1.100.1-dev"),
            Some(CargoCompat::V1_100)
        );
        assert_eq!(infer_compatibility("1.100.0"), Some(CargoCompat::V1_100));
        assert_eq!(infer_compatibility("1.100"), None);
        assert_eq!(infer_compatibility("1.100.1.2"), None);
        assert_eq!(infer_compatibility("1.101.0"), Some(CargoCompat::V1_101));
        assert_eq!(
            infer_compatibility("1.101.0-dev"),
            Some(CargoCompat::V1_101)
        );
        assert_eq!(infer_compatibility("1.102.0"), None);
        assert_eq!(infer_compatibility("1.99."), None);
        assert_eq!(infer_compatibility("1.99.x"), None);
        assert_eq!(infer_compatibility("1.98.0"), None);
        assert_eq!(infer_compatibility("2.0.0"), None);
    }

    #[test]
    fn evaluates_nested_cfg_selectors() {
        let cfg = CfgSet::parse(
            "unix\ntarget_arch=\"x86_64\"\ntarget_feature=\"sse2\"\ntarget_feature=\"sse3\"\n",
        )
        .unwrap();
        assert!(evaluate_selector("cfg(unix)", &cfg).unwrap());
        assert!(
            evaluate_selector(
                "cfg(all(unix, target_arch = \"x86_64\", not(windows)))",
                &cfg
            )
            .unwrap()
        );
        assert!(
            evaluate_selector(
                "cfg(any(target_arch=\"aarch64\", target_feature=\"sse3\"))",
                &cfg
            )
            .unwrap()
        );
        assert!(!evaluate_selector("cfg(windows)", &cfg).unwrap());
        assert!(evaluate_selector("cfg(true)", &cfg).unwrap());
        assert!(!evaluate_selector("cfg(any(false, windows))", &cfg).unwrap());
        assert!(evaluate_selector("cfg(not(unix, windows))", &cfg).is_err());
    }
}
