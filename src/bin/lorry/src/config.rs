use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Component, Path, PathBuf};

use semver::VersionReq;
use toml_edit::{Item, Table};

use crate::diagnostic::{Error, Result};
use crate::role::Role;
use crate::toml::Document;

mod wire;

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum CargoCompat {
    V1_99,
    V1_100,
    V1_101,
}

impl CargoCompat {
    pub fn parse(family: &str) -> Option<Self> {
        match family {
            "1.99" => Some(Self::V1_99),
            "1.100" => Some(Self::V1_100),
            "1.101" => Some(Self::V1_101),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1_99 => "1.99",
            Self::V1_100 => "1.100",
            Self::V1_101 => "1.101",
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default, Eq, PartialEq)]
pub struct Config {
    pub cargo_compat: Option<CargoCompat>,
    /// Old Motor installers shipped a 1.99 pin that survives upgrades.
    legacy_motor_compat: bool,
    /// The `use-cargo-registry` setting, if any layer sets it.
    pub use_cargo_registry: Option<bool>,
    pub rustc: Option<PathBuf>,
    pub default_target: Option<String>,
    pub build_target_dir: Option<PathBuf>,
    pub environment_target_dir: Option<PathBuf>,
    pub build_rustflags: Vec<String>,
    /// Cargo `[env]` values after merging configuration and caller overrides.
    #[cfg_attr(target_os = "motor", serde(with = "wire::environment"))]
    pub environment: BTreeMap<String, OsString>,
    /// Cargo's `build.jobs` or `CARGO_BUILD_JOBS`.
    pub build_jobs: Option<crate::cli::Jobs>,
    /// Cargo settings that Lorry reads but ignores, reported as notes.
    pub ignored: Vec<String>,
    pub incompatible_rust_versions: Option<IncompatibleRustVersions>,
    #[serde(with = "wire")]
    pub targets: BTreeMap<TargetSelector, TargetOptions>,
    pub cache: CacheConfig,
    pub repositories: Repositories,
    pub vendor: VendorConfig,
    pub network: NetworkConfig,
    pub test: TestConfig,
    pub policy: Policy,
    /// Repository Cargo configuration files whose settings can run a
    /// program or write outside the workspace; each needs approval.
    pub cargo_trust: Vec<CargoTrust>,
    constraints: Vec<Constraint>,
}

/// One repository Cargo configuration file that needs the user's approval.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct CargoTrust {
    pub file: PathBuf,
    /// SHA-256 of the exact text Lorry read; any edit needs a new approval.
    pub sha256: String,
    /// The settings that need approval, as `key = value`.
    pub settings: Vec<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default, Eq, PartialEq)]
pub struct CacheConfig {
    pub directory: Option<PathBuf>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TargetSelector {
    Triple(String),
    Cfg(String),
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default, Eq, PartialEq)]
pub struct TargetOptions {
    pub linker: Option<PathBuf>,
    pub runner: Option<Vec<String>>,
    pub rustflags: Vec<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum IncompatibleRustVersions {
    Allow,
    Fallback,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct Repositories {
    pub none: Option<PathBuf>,
    pub user: Option<PathBuf>,
    pub local: Option<PathBuf>,
    pub prefer_user_vendored_sources: bool,
    pub keep_artifacts: bool,
    pub keep_sources: bool,
}

impl Default for Repositories {
    fn default() -> Self {
        Self {
            none: None,
            user: None,
            local: None,
            prefer_user_vendored_sources: false,
            keep_artifacts: true,
            keep_sources: true,
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct VendorConfig {
    pub targets: Vec<String>,
    pub include_host: bool,
}

impl Default for VendorConfig {
    fn default() -> Self {
        Self {
            targets: vec![
                #[cfg(not(target_os = "motor"))]
                "x86_64-unknown-linux-musl".to_owned(),
                "x86_64-unknown-motor".to_owned(),
            ],
            include_host: true,
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default, Eq, PartialEq)]
pub struct NetworkConfig {
    pub curl: Option<PathBuf>,
    pub ca_bundle: Option<PathBuf>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default, Eq, PartialEq)]
pub struct TestConfig {
    pub extraction_root: Option<PathBuf>,
}

impl TestConfig {
    /// Where a test bundle for `target` extracts. A Motor target uses the
    /// caller's temporary directory, which is Interactive's off Motor.
    pub fn extraction_root(&self, target: &str) -> PathBuf {
        #[cfg(target_os = "motor")]
        let role = crate::motor_child::caller_role();
        #[cfg(not(target_os = "motor"))]
        let role = Role::current();
        self.extraction_root_for(target, role)
    }

    fn extraction_root_for(&self, target: &str, role: Role) -> PathBuf {
        match &self.extraction_root {
            Some(root) => root.clone(),
            None if target.rsplit('-').next() == Some("motor") => {
                role.temp_directory().join("lorry/test-extraction")
            }
            None => PathBuf::from("/tmp/lorry-tests"),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyDefault {
    Deny,
    Allow,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub default: PolicyDefault,
    pub path_roots: Vec<PathBuf>,
    pub limits: PolicyLimits,
    pub rules: BTreeMap<String, PolicyRule>,
    /// Set for builds from Cargo's cache: like Cargo, they need no allow
    /// rules or capability grants. Deny rules and configured limits apply.
    pub trust_cargo_cache: bool,
    /// The canonical workspace root whose `[workspaces]` table applies.
    pub workspace: Option<PathBuf>,
    /// The user ran `vendor --accept-all` in this workspace: like Cargo, its
    /// build-time code needs no grants. Deny rules and limits still apply.
    pub accept_all: bool,
    /// The admission review the user last approved for this workspace.
    pub approved_review: Option<String>,
    /// Repository Cargo configuration files the user approved, by path and
    /// SHA-256.
    pub approved_cargo_configs: BTreeSet<(PathBuf, String)>,
    /// Set by an interactive `vendor`: missing build-time grants become
    /// proposals in its review instead of errors.
    pub propose_missing: bool,
}

impl Policy {
    /// Build scripts and procedural macros need no grants.
    pub fn trusts_build_code(&self) -> bool {
        self.trust_cargo_cache || self.accept_all
    }

    /// Whether the user approved this admission review.
    pub fn approves(&self, review_sha256: &str) -> bool {
        self.accept_all || self.approved_review.as_deref() == Some(review_sha256)
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            default: PolicyDefault::Deny,
            path_roots: Vec::new(),
            limits: PolicyLimits::default(),
            rules: BTreeMap::new(),
            trust_cargo_cache: false,
            workspace: None,
            accept_all: false,
            approved_review: None,
            approved_cargo_configs: BTreeSet::new(),
            propose_missing: false,
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct PolicyLimits {
    pub max_packages: u64,
    pub max_packages_source: LimitSource,
    pub max_depth: Option<u64>,
    pub max_package_bytes: u64,
    pub max_extracted_package_bytes: u64,
    pub max_package_files: u64,
    pub max_transaction_bytes: u64,
    pub max_extracted_transaction_bytes: u64,
    pub build_script_seconds: u64,
    pub build_script_output_bytes: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum LimitSource {
    Default,
    File(PathBuf),
    CommandLine,
}

impl Default for PolicyLimits {
    fn default() -> Self {
        Self {
            max_packages: 64,
            max_packages_source: LimitSource::Default,
            max_depth: None,
            max_package_bytes: 16 * 1024 * 1024,
            max_extracted_package_bytes: 128 * 1024 * 1024,
            max_package_files: 20_000,
            max_transaction_bytes: 256 * 1024 * 1024,
            max_extracted_transaction_bytes: 1024 * 1024 * 1024,
            build_script_seconds: 300,
            build_script_output_bytes: 8 * 1024 * 1024,
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyAction {
    Allow,
    Deny,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct PolicyRule {
    pub action: PolicyAction,
    pub name: Option<String>,
    pub version: Option<VersionReq>,
    pub source: Option<String>,
    pub checksum: Option<String>,
    pub source_tree_sha256: Option<String>,
    pub license: Option<String>,
    pub allow_build_script: bool,
    pub allow_proc_macro: bool,
    pub caller_env: BTreeSet<String>,
    pub provenance: PathBuf,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
struct Constraint {
    key: String,
    provenance: PathBuf,
}

/// Linux has one layer that is both system and user configuration. Motor has
/// only the user's: Lorry's paths and tools there are built in.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
enum LayerKind {
    LinuxBase,
    MotorUser,
    Local,
}

impl Config {
    pub fn compatibility(&self, inferred: Option<CargoCompat>) -> Option<CargoCompat> {
        if self.legacy_motor_compat {
            inferred.or(self.cargo_compat)
        } else {
            self.cargo_compat.or(inferred)
        }
    }

    /// Builds from Cargo's cache trust their packages as Cargo does. Lorry's
    /// default package limit does not apply; a configured limit still does.
    pub(crate) fn trust_cargo_cache(&mut self) {
        self.policy.trust_cargo_cache = true;
        if self.policy.limits.max_packages_source == LimitSource::Default {
            self.policy.limits.max_packages = u64::MAX;
        }
    }

    /// Risky repository Cargo configuration files the user has not
    /// approved. `--accept-all` honors them all.
    pub(crate) fn unapproved_cargo_configs(&self) -> Vec<&CargoTrust> {
        if self.policy.accept_all {
            return Vec::new();
        }
        self.cargo_trust
            .iter()
            .filter(|trust| {
                !self
                    .policy
                    .approved_cargo_configs
                    .contains(&(trust.file.clone(), trust.sha256.clone()))
            })
            .collect()
    }

    /// Commands that use Cargo settings stop on an unapproved risky file.
    pub(crate) fn require_approved_cargo_configs(&self) -> Result<()> {
        let Some(trust) = self.unapproved_cargo_configs().into_iter().next() else {
            return Ok(());
        };
        Err(Error::failure(format!(
            "you have not approved the repository's Cargo configuration `{}`, which sets {}",
            trust.file.display(),
            trust.settings.join("; ")
        ))
        .with_help(
            "run `lorry vendor` in a terminal to review it, \
             or `lorry vendor --accept-all` to trust this workspace",
        ))
    }

    pub(crate) fn apply_max_packages(&mut self, requested: Option<u64>) -> Result<()> {
        let Some(max) = requested else {
            return Ok(());
        };
        let key = "policy.limits.max-packages";
        if let Some(constraint) = self.constraints.iter().find(|constraint| {
            key == constraint.key || key.starts_with(&format!("{}.", constraint.key))
        }) {
            return Err(Error::failure(format!(
                "--max-packages attempts to override locked `{}` from `{}`",
                constraint.key,
                constraint.provenance.display()
            ))
            .with_help("remove --max-packages; the trusted system constraint takes precedence"));
        }
        self.policy.limits.max_packages = max;
        self.policy.limits.max_packages_source = LimitSource::CommandLine;
        Ok(())
    }

    pub fn load(current: &Path, manifest: &crate::manifest::Manifest) -> Result<Self> {
        Self::load_workspace(
            current,
            &manifest.workspace_root,
            manifest.workspace_members.values().map(PathBuf::as_path),
        )
    }

    /// Loads a source workspace's configuration with this run's package bound.
    pub(crate) fn load_source_workspace(
        current: &Path,
        workspace: &crate::manifest::SourceWorkspace,
        max_packages: Option<u64>,
    ) -> Result<Self> {
        let mut config = Self::load_workspace(
            current,
            &workspace.root,
            workspace
                .packages
                .iter()
                .map(|member| member.root.as_path()),
        )?;
        config.apply_max_packages(max_packages)?;
        Ok(config)
    }

    pub(crate) fn load_workspace<'a>(
        current: &Path,
        workspace_root: &Path,
        members: impl Iterator<Item = &'a Path>,
    ) -> Result<Self> {
        for root in members {
            let path = root.join("lorry.toml");
            if root != workspace_root && path.is_file() {
                return Err(Error::failure(format!(
                    "workspace member configuration `{}` is not supported",
                    path.display()
                ))
                .with_help(format!(
                    "move project settings to `{}`",
                    workspace_root.join("lorry.toml").display()
                )));
            }
        }
        let environment = current_environment();
        Self::load_project_with_environment(current, workspace_root, &environment, |name| {
            env::var_os(name)
        })
    }

    pub fn load_global() -> Result<Self> {
        Self::load_global_with_environment(&current_environment())
    }

    /// Notes the Cargo settings that this configuration ignores.
    pub fn report_ignored(&self, verbosity: crate::cli::Verbosity) {
        if verbosity != crate::cli::Verbosity::Quiet {
            for setting in &self.ignored {
                eprintln!("note: ignoring {setting}");
            }
        }
    }

    #[cfg(test)]
    fn load_with_environment(
        package_root: &Path,
        environment: &BTreeMap<String, String>,
    ) -> Result<Self> {
        Self::load_project_with_environment(package_root, package_root, environment, |name| {
            environment.get(name).map(OsString::from)
        })
    }

    fn load_project_with_environment(
        current: &Path,
        workspace_root: &Path,
        environment: &BTreeMap<String, String>,
        caller: impl FnMut(&str) -> Option<OsString>,
    ) -> Result<Self> {
        #[cfg(target_os = "motor")]
        if let Some(config) = crate::motor_child::configuration(workspace_root)? {
            return Ok(config);
        }
        reject_environment(environment)?;
        let mut config = Config::default();
        load_lorry_layers(workspace_root, environment, &mut config)?;
        validate_storage_layout(&config, environment)?;
        load_cargo_layers(current, workspace_root, environment, &mut config, caller)?;
        apply_cargo_environment(environment, &mut config)?;
        load_shared_source_preference(&mut config)?;
        Ok(config)
    }

    fn load_global_with_environment(environment: &BTreeMap<String, String>) -> Result<Self> {
        let mut config = Config::default();
        load_user_config(environment, None, &mut config)?;
        load_shared_source_preference(&mut config)?;
        validate_storage_layout(&config, environment)?;
        Ok(config)
    }

    pub fn cache_directory(&self) -> Result<PathBuf> {
        self.cache_directory_with_environment(&current_environment())
    }

    fn cache_directory_with_environment(
        &self,
        environment: &BTreeMap<String, String>,
    ) -> Result<PathBuf> {
        if let Some(role) = motor_role() {
            return Ok(role.cache_directory());
        }
        match &self.cache.directory {
            Some(directory) => Ok(directory.clone()),
            None => default_cache_directory(environment),
        }
    }

    pub fn selected_target(&self, command_target: Option<&str>) -> Result<Option<String>> {
        let target = command_target
            .map(str::to_owned)
            .or_else(|| self.default_target.clone());
        if let Some(target) = target.as_deref() {
            validate_target(target)?;
        }
        Ok(target)
    }

    pub fn target_directory(
        &self,
        current: &Path,
        workspace_root: &Path,
        requested: Option<&str>,
    ) -> PathBuf {
        let selected = requested
            .map(PathBuf::from)
            .or_else(|| self.environment_target_dir.clone());
        if let Some(path) = selected {
            return if path.is_absolute() {
                path
            } else {
                current.join(path)
            };
        }
        self.build_target_dir
            .clone()
            .unwrap_or_else(|| workspace_root.join("target"))
    }

    pub fn target_options(&self, target: &str, matching_cfgs: &[String]) -> Result<TargetOptions> {
        let mut result = TargetOptions::default();
        let mut matching_runners = Vec::new();
        let mut matching_linkers = Vec::new();

        for (selector, options) in &self.targets {
            let matches = match selector {
                TargetSelector::Triple(triple) => triple == target,
                TargetSelector::Cfg(expression) => matching_cfgs.contains(expression),
            };
            if !matches {
                continue;
            }
            result.rustflags.extend(options.rustflags.iter().cloned());
            if let Some(linker) = &options.linker {
                matching_linkers.push((selector, linker));
            }
            if let Some(runner) = &options.runner {
                matching_runners.push((selector, runner));
            }
        }

        if let Some(exact) = self.targets.get(&TargetSelector::Triple(target.to_owned())) {
            if exact.linker.is_some() {
                matching_linkers
                    .retain(|(selector, _)| matches!(selector, TargetSelector::Triple(_)));
            }
            if exact.runner.is_some() {
                matching_runners
                    .retain(|(selector, _)| matches!(selector, TargetSelector::Triple(_)));
            }
        }
        if matching_linkers.len() > 1 {
            return Err(Error::failure(format!(
                "target `{target}` matches more than one configured linker"
            ))
            .with_help("configure one exact target linker or make the cfg selectors disjoint"));
        }
        if matching_runners.len() > 1 {
            return Err(Error::failure(format!(
                "target `{target}` matches more than one configured runner"
            ))
            .with_help("configure one exact target runner or make the cfg selectors disjoint"));
        }
        result.linker = matching_linkers.first().map(|(_, value)| (*value).clone());
        result.runner = matching_runners.first().map(|(_, value)| (*value).clone());
        Ok(result)
    }
}

fn current_environment() -> BTreeMap<String, String> {
    env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
        .collect()
}

/// The role whose paths Lorry uses on Motor OS; none on other hosts.
fn motor_role() -> Option<Role> {
    cfg!(target_os = "motor").then(Role::current)
}

fn default_cache_directory(environment: &BTreeMap<String, String>) -> Result<PathBuf> {
    Ok(user_home(environment)?.join(".cache/lorry"))
}

fn user_home(environment: &BTreeMap<String, String>) -> Result<&Path> {
    environment
        .get("HOME")
        .map(Path::new)
        .filter(|home| home.is_absolute())
        .ok_or_else(|| {
            Error::failure("set HOME to the absolute path of the current user's home directory")
        })
}

fn reject_environment(environment: &BTreeMap<String, String>) -> Result<()> {
    for variable in environment.keys() {
        let unsupported = variable.starts_with("CARGO_UNSTABLE_")
            || (variable.starts_with("CARGO_BUILD_")
                && !matches!(
                    variable.as_str(),
                    "CARGO_BUILD_TARGET"
                        | "CARGO_BUILD_RUSTFLAGS"
                        | "CARGO_BUILD_JOBS"
                        | "CARGO_BUILD_INCREMENTAL"
                ));
        if unsupported {
            return Err(Error::failure(format!(
                "environment variable `{variable}` changes a build but is not supported"
            ))
            .with_help(format!("unset `{variable}` before invoking Lorry")));
        }
    }
    for variable in ["RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"] {
        if environment.contains_key(variable) {
            return Err(Error::failure(format!(
                "environment variable `{variable}` is not supported: Lorry does not support compiler wrappers"
            ))
            .with_help(format!("unset `{variable}` before invoking Lorry")));
        }
    }
    Ok(())
}

fn load_lorry_layers(
    workspace_root: &Path,
    environment: &BTreeMap<String, String>,
    config: &mut Config,
) -> Result<()> {
    let workspace =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let user_file = load_user_config(environment, Some(&workspace), config)?;
    if let Some(store) = crate::workspace_trust::Store::for_workspace(&workspace, environment) {
        store.load()?.apply(&mut config.policy, store.path())?;
    }
    config.policy.workspace = Some(workspace);
    // Only the workspace root's own file is project configuration.
    let local = workspace_root.join("lorry.toml");
    if local != user_file && local.is_file() {
        merge_lorry_file(&local, LayerKind::Local, None, config)?;
    }
    Ok(())
}

fn load_shared_source_preference(_config: &mut Config) -> Result<()> {
    #[cfg(target_os = "motor")]
    {
        let path = Role::Interactive.config_file();
        let preference = match fs::metadata(&path) {
            Ok(_) => {
                let document = Document::load(&path, "shared Lorry configuration")?;
                optional_bool(
                    &path,
                    &document,
                    document.root(),
                    "shared Lorry configuration",
                    "prefer-user-vendored-sources",
                )?
                .unwrap_or(false)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                return Err(Error::failure(format!(
                    "failed to read shared Lorry configuration `{}`: {error}",
                    path.display()
                )));
            }
        };
        _config.repositories.prefer_user_vendored_sources = preference;
    }
    Ok(())
}

/// The user's Lorry configuration file, as help text names it.
pub(crate) fn user_config_hint() -> String {
    match motor_role() {
        Some(role) => role.config_file().display().to_string(),
        None => "~/.config/lorry/lorry.toml".to_owned(),
    }
}

/// The TOML table key that holds one workspace's settings.
pub(crate) fn workspace_table_key(root: &Path) -> String {
    let mut key = "workspaces.".to_owned();
    crate::lockfile::write_toml_string(&mut key, &root.to_string_lossy());
    key
}

fn load_user_config(
    environment: &BTreeMap<String, String>,
    workspace: Option<&Path>,
    config: &mut Config,
) -> Result<PathBuf> {
    let (path, kind) = if let Some(role) = motor_role() {
        // Both roles search both repositories. Only the caller's config is initialized.
        config.repositories.user = Some(Role::Interactive.state_directory().join("vendor"));
        config.repositories.none = Some(Role::None.state_directory().join("vendor"));
        (role.config_file(), LayerKind::MotorUser)
    } else {
        let home = user_home(environment)?;
        let path = home.join(".config/lorry/lorry.toml");
        let vendor = home.join(".local/share/lorry/vendor");
        config.repositories.user = Some(canonical_config_path(
            &path,
            1,
            "repositories.user",
            &vendor.to_string_lossy(),
        )?);
        (path, LayerKind::LinuxBase)
    };
    match fs::metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            return Err(Error::failure(format!(
                "user configuration `{}` is not a regular file",
                path.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_default_config(&path, &config.repositories)?;
        }
        Err(error) => {
            return Err(Error::failure(format!(
                "failed to inspect user configuration `{}`: {error}",
                path.display()
            )));
        }
    }
    merge_lorry_file(&path, kind, workspace, config)?;
    Ok(path)
}

fn create_default_config(path: &Path, repositories: &Repositories) -> Result<()> {
    crate::fs_check::create_user_dir_all(path.parent().unwrap())?;
    let mut defaults = String::from("config-version = 1\n\n[repositories]\n");
    for (key, root) in [("user", &repositories.user), ("none", &repositories.none)] {
        if let Some(root) = root {
            defaults.push_str(key);
            defaults.push_str(" = ");
            crate::lockfile::write_toml_string(&mut defaults, &root.to_string_lossy());
            defaults.push('\n');
        }
    }
    let mut staged = crate::atomic::AtomicFile::new(path)?;
    staged.write_all(defaults.as_bytes())?;
    staged.commit_no_replace()
}

fn merge_lorry_file(
    path: &Path,
    kind: LayerKind,
    workspace: Option<&Path>,
    config: &mut Config,
) -> Result<()> {
    let document = Document::load(path, "Lorry configuration")?;
    validate_lorry_root(path, &document)?;
    if kind == LayerKind::Local {
        reject_project_settings(path, &document)?;
    }
    reject_locked_overrides(path, kind, &document, &config.constraints)?;

    let version = document.root().get("config-version").ok_or_else(|| {
        Error::failure(format!(
            "Lorry configuration `{}` is missing `config-version = 1`",
            path.display()
        ))
    })?;
    if version.as_integer() != Some(1) {
        return Err(Error::at(
            path,
            document.line_of_item(version),
            "unsupported Lorry configuration version",
            "set `config-version = 1`",
        ));
    }
    if let Some(item) = document.root().get("cargo-compat-version") {
        let value = item
            .as_str()
            .ok_or_else(|| type_error(path, &document, item, "cargo-compat-version", "a string"))?;
        let family = CargoCompat::parse(value).ok_or_else(|| {
            Error::at(
                path,
                document.line_of_item(item),
                format!("unsupported Cargo compatibility family `{value}`"),
                "use `1.99`, `1.100` or `1.101`",
            )
        })?;
        config.cargo_compat = Some(family);
        config.legacy_motor_compat = kind == LayerKind::MotorUser && family == CargoCompat::V1_99;
    }
    if let Some(item) = document.root().get("use-cargo-registry") {
        config.use_cargo_registry =
            Some(item.as_bool().ok_or_else(|| {
                type_error(path, &document, item, "use-cargo-registry", "a boolean")
            })?);
    }
    if let Some(item) = document.root().get("prefer-user-vendored-sources") {
        config.repositories.prefer_user_vendored_sources =
            require_bool(path, &document, item, "prefer-user-vendored-sources")?;
    }
    merge_toolchain(path, &document, config)?;
    merge_cache(path, &document, config)?;
    merge_repositories(path, kind, &document, config)?;
    merge_vendor(path, &document, config)?;
    merge_network(path, &document, config)?;
    merge_test(path, &document, config)?;
    merge_policy(path, &document, config)?;
    merge_workspaces(path, kind, &document, workspace, config)?;
    merge_constraints(path, kind, &document, config)?;
    Ok(())
}

fn validate_lorry_root(path: &Path, document: &Document) -> Result<()> {
    const ALLOWED: &[&str] = &[
        "config-version",
        "cargo-compat-version",
        "use-cargo-registry",
        "prefer-user-vendored-sources",
        "toolchain",
        "cache",
        "repositories",
        "vendor",
        "network",
        "test",
        "policy",
        "workspaces",
        "system-constraints",
    ];
    for (key, item) in document.root().iter() {
        if !ALLOWED.contains(&key) {
            return Err(Error::at(
                path,
                document.line_of_item(item),
                format!("unsupported Lorry configuration key `{key}`"),
                "remove the unknown key",
            ));
        }
    }
    Ok(())
}

/// A project's own `lorry.toml` may only shape what is vendored and kept.
/// Settings that grant trust, name a program, or choose where Lorry writes
/// belong to the user's configuration, which a cloned repo cannot change.
fn reject_project_settings(path: &Path, document: &Document) -> Result<()> {
    for (key, item) in document.root().iter() {
        let (setting, item) = match key {
            "config-version" | "cargo-compat-version" | "vendor" => continue,
            "repositories" => {
                let Some((inner, item)) = item.as_table().and_then(|table| {
                    table
                        .iter()
                        .find(|(key, _)| !matches!(*key, "keep-artifacts" | "keep-sources"))
                }) else {
                    continue;
                };
                (format!("repositories.{inner}"), item)
            }
            _ => (key.to_owned(), item),
        };
        let user = user_config_hint();
        let help = if matches!(setting.as_str(), "policy" | "repositories.local") {
            let root = path.parent().unwrap_or(Path::new("/"));
            let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
            format!(
                "put workspace rules in `{user}` under `[{}]`",
                workspace_table_key(&root)
            )
        } else {
            format!("set `{setting}` in `{user}`")
        };
        return Err(Error::at(
            path,
            document.line_of_item(item),
            format!(
                "project configuration cannot set `{setting}`: \
                 only your own configuration grants trust or chooses what Lorry runs"
            ),
            help,
        ));
    }
    Ok(())
}

/// Per-workspace settings in user configuration. Every table is checked,
/// but only the one naming this workspace applies.
fn merge_workspaces(
    path: &Path,
    kind: LayerKind,
    document: &Document,
    workspace: Option<&Path>,
    config: &mut Config,
) -> Result<()> {
    let Some(item) = document.root().get("workspaces") else {
        return Ok(());
    };
    let workspaces = require_table(path, document, item, "workspaces")?;
    for (key, item) in workspaces.iter() {
        let name = format!("workspaces.{key}");
        let root = canonical_config_path(path, document.line_of_item(item), &name, key)?;
        let table = require_table(path, document, item, &name)?;
        reject_unknown_keys(path, document, table, &name, &["policy", "repositories"])?;
        if kind != LayerKind::LinuxBase {
            let mut leaves = Vec::new();
            collect_leaf_paths(table, "", &mut leaves);
            reject_locked_leaves(path, leaves, &config.constraints)?;
        }
        let applies = workspace == Some(root.as_path());
        let mut other_rules = BTreeMap::new();
        if let Some(item) = table.get("policy") {
            let policy = require_table(path, document, item, &format!("{name}.policy"))?;
            reject_unknown_keys(
                path,
                document,
                policy,
                &format!("{name}.policy"),
                &["rules"],
            )?;
            if let Some(item) = policy.get("rules") {
                let rules = require_table(path, document, item, &format!("{name}.policy.rules"))?;
                let output = if applies {
                    &mut config.policy.rules
                } else {
                    &mut other_rules
                };
                merge_policy_rules(path, document, rules, output)?;
            }
        }
        if let Some(item) = table.get("repositories") {
            let name = format!("{name}.repositories");
            let repositories = require_table(path, document, item, &name)?;
            reject_unknown_keys(path, document, repositories, &name, &["local"])?;
            if let Some(item) = repositories.get("local") {
                let local = absolute_path(path, document, item, "repositories.local")?;
                if applies {
                    config.repositories.local = Some(local);
                }
            }
        }
    }
    Ok(())
}

fn merge_cache(path: &Path, document: &Document, config: &mut Config) -> Result<()> {
    let Some(item) = document.root().get("cache") else {
        return Ok(());
    };
    let table = require_table(path, document, item, "cache")?;
    reject_unknown_keys(path, document, table, "cache", &["directory"])?;
    if let Some(item) = table.get("directory") {
        if cfg!(target_os = "motor") {
            return Err(Error::at(
                path,
                document.line_of_item(item),
                "`cache.directory` is not supported on Motor",
                "remove the override; Motor uses /none/dev/lorry/cache and /user/dev/lorry/cache",
            ));
        }
        config.cache.directory = Some(absolute_path(path, document, item, "cache.directory")?);
    }
    Ok(())
}

fn merge_toolchain(path: &Path, document: &Document, config: &mut Config) -> Result<()> {
    let Some(item) = document.root().get("toolchain") else {
        return Ok(());
    };
    let table = require_table(path, document, item, "toolchain")?;
    reject_unknown_keys(path, document, table, "toolchain", &["rustc"])?;
    if let Some(item) = table.get("rustc") {
        config.rustc = Some(absolute_path(path, document, item, "toolchain.rustc")?);
    }
    Ok(())
}

fn merge_repositories(
    path: &Path,
    kind: LayerKind,
    document: &Document,
    config: &mut Config,
) -> Result<()> {
    let Some(item) = document.root().get("repositories") else {
        return Ok(());
    };
    let table = require_table(path, document, item, "repositories")?;
    reject_unknown_keys(
        path,
        document,
        table,
        "repositories",
        &["none", "user", "local", "keep-artifacts", "keep-sources"],
    )?;
    for (key, destination, allowed) in [
        (
            "none",
            &mut config.repositories.none,
            matches!(kind, LayerKind::LinuxBase | LayerKind::MotorUser),
        ),
        (
            "user",
            &mut config.repositories.user,
            matches!(kind, LayerKind::LinuxBase | LayerKind::MotorUser),
        ),
    ] {
        if let Some(item) = table.get(key) {
            if !allowed {
                return Err(Error::at(
                    path,
                    document.line_of_item(item),
                    format!("`repositories.{key}` is not owned by this configuration layer"),
                    "define none and user repositories only in their designated layers",
                ));
            }
            *destination = Some(absolute_path(
                path,
                document,
                item,
                &format!("repositories.{key}"),
            )?);
        }
    }
    if let Some(item) = table.get("local") {
        return Err(Error::at(
            path,
            document.line_of_item(item),
            "`repositories.local` belongs to one workspace",
            "set it under `[workspaces.\"<workspace root>\".repositories]`",
        ));
    }
    if let Some(item) = table.get("keep-artifacts") {
        config.repositories.keep_artifacts =
            require_bool(path, document, item, "repositories.keep-artifacts")?;
    }
    if let Some(item) = table.get("keep-sources") {
        config.repositories.keep_sources =
            require_bool(path, document, item, "repositories.keep-sources")?;
    }
    if !config.repositories.keep_artifacts && !config.repositories.keep_sources {
        return Err(Error::at(
            path,
            document.line_of_table(table),
            "`repositories.keep-artifacts` and `keep-sources` cannot both be false",
            "retain at least one verified dependency representation",
        ));
    }
    Ok(())
}

fn merge_vendor(path: &Path, document: &Document, config: &mut Config) -> Result<()> {
    let Some(item) = document.root().get("vendor") else {
        return Ok(());
    };
    let table = require_table(path, document, item, "vendor")?;
    reject_unknown_keys(
        path,
        document,
        table,
        "vendor",
        &["targets", "include-host"],
    )?;
    if let Some(item) = table.get("targets") {
        let targets = require_string_array(path, document, item, "vendor.targets")?;
        let mut unique = BTreeSet::new();
        for target in &targets {
            validate_target_at(path, document.line_of_item(item), target)?;
            if !unique.insert(target) {
                return Err(Error::at(
                    path,
                    document.line_of_item(item),
                    format!("duplicate vendoring target `{target}`"),
                    "list each target once",
                ));
            }
        }
        config.vendor.targets = targets;
    }
    if let Some(item) = table.get("include-host") {
        config.vendor.include_host = require_bool(path, document, item, "vendor.include-host")?;
    }
    Ok(())
}

fn merge_network(path: &Path, document: &Document, config: &mut Config) -> Result<()> {
    let Some(item) = document.root().get("network") else {
        return Ok(());
    };
    let table = require_table(path, document, item, "network")?;
    reject_unknown_keys(path, document, table, "network", &["curl", "ca-bundle"])?;
    if let Some(item) = table.get("curl") {
        config.network.curl = Some(absolute_path(path, document, item, "network.curl")?);
    }
    if let Some(item) = table.get("ca-bundle") {
        config.network.ca_bundle = Some(absolute_path(path, document, item, "network.ca-bundle")?);
    }
    Ok(())
}

fn merge_test(path: &Path, document: &Document, config: &mut Config) -> Result<()> {
    let Some(item) = document.root().get("test") else {
        return Ok(());
    };
    let table = require_table(path, document, item, "test")?;
    reject_unknown_keys(path, document, table, "test", &["extraction-root"])?;
    if let Some(item) = table.get("extraction-root") {
        config.test.extraction_root =
            Some(absolute_path(path, document, item, "test.extraction-root")?);
    }
    Ok(())
}

fn merge_policy(path: &Path, document: &Document, config: &mut Config) -> Result<()> {
    let Some(item) = document.root().get("policy") else {
        return Ok(());
    };
    let policy = require_table(path, document, item, "policy")?;
    reject_unknown_keys(
        path,
        document,
        policy,
        "policy",
        &["default", "path-roots", "limits", "rules"],
    )?;
    if let Some(item) = policy.get("default") {
        config.policy.default = match item.as_str() {
            Some("deny") => PolicyDefault::Deny,
            Some("allow") => PolicyDefault::Allow,
            Some(value) => {
                return Err(Error::at(
                    path,
                    document.line_of_item(item),
                    format!("unsupported policy default `{value}`"),
                    "choose `deny` or `allow`",
                ));
            }
            None => {
                return Err(type_error(
                    path,
                    document,
                    item,
                    "policy.default",
                    "a string",
                ));
            }
        };
    }
    if let Some(item) = policy.get("path-roots") {
        config.policy.path_roots = require_string_array(path, document, item, "policy.path-roots")?
            .into_iter()
            .map(|value| {
                canonical_config_path(
                    path,
                    document.line_of_item(item),
                    "policy.path-roots",
                    &value,
                )
            })
            .collect::<Result<Vec<_>>>()?;
    }
    if let Some(item) = policy.get("limits") {
        merge_policy_limits(
            path,
            document,
            require_table(path, document, item, "policy.limits")?,
            &mut config.policy.limits,
        )?;
    }
    if let Some(item) = policy.get("rules") {
        merge_policy_rules(
            path,
            document,
            require_table(path, document, item, "policy.rules")?,
            &mut config.policy.rules,
        )?;
    }
    Ok(())
}

fn merge_policy_limits(
    path: &Path,
    document: &Document,
    table: &Table,
    limits: &mut PolicyLimits,
) -> Result<()> {
    const KEYS: &[&str] = &[
        "max-packages",
        "max-depth",
        "max-package-bytes",
        "max-extracted-package-bytes",
        "max-package-files",
        "max-transaction-bytes",
        "max-extracted-transaction-bytes",
        "build-script-seconds",
        "build-script-output-bytes",
    ];
    reject_unknown_keys(path, document, table, "policy.limits", KEYS)?;
    for (key, item) in table.iter() {
        let value = positive_integer(path, document, item, &format!("policy.limits.{key}"))?;
        match key {
            "max-packages" => {
                limits.max_packages = value;
                limits.max_packages_source = LimitSource::File(path.to_owned());
            }
            "max-depth" => limits.max_depth = Some(value),
            "max-package-bytes" => limits.max_package_bytes = value,
            "max-extracted-package-bytes" => limits.max_extracted_package_bytes = value,
            "max-package-files" => limits.max_package_files = value,
            "max-transaction-bytes" => limits.max_transaction_bytes = value,
            "max-extracted-transaction-bytes" => {
                limits.max_extracted_transaction_bytes = value;
            }
            "build-script-seconds" => limits.build_script_seconds = value,
            "build-script-output-bytes" => limits.build_script_output_bytes = value,
            _ => unreachable!(),
        }
    }
    Ok(())
}

fn merge_policy_rules(
    path: &Path,
    document: &Document,
    rules: &Table,
    output: &mut BTreeMap<String, PolicyRule>,
) -> Result<()> {
    for (id, item) in rules.iter() {
        validate_rule_id(path, document.line_of_item(item), id)?;
        if output.contains_key(id) {
            return Err(Error::at(
                path,
                document.line_of_item(item),
                format!("policy rule ID `{id}` is already defined by another layer"),
                "use a unique rule ID; rules accumulate and cannot be replaced",
            ));
        }
        let table = require_table(path, document, item, &format!("policy.rules.{id}"))?;
        reject_unknown_keys(
            path,
            document,
            table,
            &format!("policy.rules.{id}"),
            &[
                "action",
                "name",
                "version",
                "source",
                "checksum",
                "source-tree-sha256",
                "license",
                "allow-build-script",
                "allow-proc-macro",
                "caller-env",
            ],
        )?;
        let action_item = table.get("action").ok_or_else(|| {
            Error::at(
                path,
                document.line_of_table(table),
                format!("policy rule `{id}` is missing `action`"),
                "set action to `allow` or `deny`",
            )
        })?;
        let action = match action_item.as_str() {
            Some("allow") => PolicyAction::Allow,
            Some("deny") => PolicyAction::Deny,
            Some(value) => {
                return Err(Error::at(
                    path,
                    document.line_of_item(action_item),
                    format!("unsupported policy action `{value}`"),
                    "choose `allow` or `deny`",
                ));
            }
            None => {
                return Err(type_error(
                    path,
                    document,
                    action_item,
                    &format!("policy.rules.{id}.action"),
                    "a string",
                ));
            }
        };
        let name = optional_string(path, document, table, &format!("policy.rules.{id}"), "name")?;
        if let Some(name) = &name {
            validate_package_name(path, document.line_of_table(table), name)?;
        }
        let version = optional_string(
            path,
            document,
            table,
            &format!("policy.rules.{id}"),
            "version",
        )?
        .map(|value| parse_requirement(path, document.line_of_table(table), &value))
        .transpose()?;
        let source = optional_string(
            path,
            document,
            table,
            &format!("policy.rules.{id}"),
            "source",
        )?;
        if source
            .as_deref()
            .is_some_and(|value| !matches!(value, "crates.io" | "git" | "path"))
        {
            return Err(Error::at(
                path,
                document.line_of_table(table),
                format!("unsupported policy source `{}`", source.as_deref().unwrap()),
                "choose crates.io, git, or path",
            ));
        }
        let checksum = optional_digest(path, document, table, id, "checksum")?;
        let source_tree_sha256 = optional_digest(path, document, table, id, "source-tree-sha256")?;
        let license = optional_string(
            path,
            document,
            table,
            &format!("policy.rules.{id}"),
            "license",
        )?;
        let allow_build_script = optional_bool(
            path,
            document,
            table,
            &format!("policy.rules.{id}"),
            "allow-build-script",
        )?
        .unwrap_or(false);
        let allow_proc_macro = optional_bool(
            path,
            document,
            table,
            &format!("policy.rules.{id}"),
            "allow-proc-macro",
        )?
        .unwrap_or(false);
        let mut caller_env = BTreeSet::new();
        if let Some(item) = table.get("caller-env") {
            for name in require_string_array(path, document, item, "policy rule caller-env")? {
                crate::build_script::validate_caller_environment_name(&name)?;
                if !caller_env.insert(name.clone()) {
                    return Err(Error::failure(format!(
                        "duplicate caller environment name `{name}` in policy rule `{id}`"
                    )));
                }
            }
        }
        if !caller_env.is_empty() && (!allow_build_script || name.is_none()) {
            return Err(Error::at(
                path,
                document.line_of_table(table),
                format!("policy rule `{id}` caller-env requires a named build-script grant"),
                "set name and allow-build-script = true; outside-source caller grants must be covered by portable admission",
            ));
        }
        output.insert(
            id.to_owned(),
            PolicyRule {
                action,
                name,
                version,
                source,
                checksum,
                source_tree_sha256,
                license,
                allow_build_script,
                allow_proc_macro,
                caller_env,
                provenance: path.to_path_buf(),
            },
        );
    }
    Ok(())
}

fn merge_constraints(
    path: &Path,
    kind: LayerKind,
    document: &Document,
    config: &mut Config,
) -> Result<()> {
    let Some(item) = document.root().get("system-constraints") else {
        return Ok(());
    };
    if kind != LayerKind::LinuxBase {
        return Err(Error::at(
            path,
            document.line_of_item(item),
            "`system-constraints` is allowed only in the trusted system/base layer",
            "remove it from user or repository-local configuration",
        ));
    }
    let table = require_table(path, document, item, "system-constraints")?;
    reject_unknown_keys(path, document, table, "system-constraints", &["locked"])?;
    let locked = table.get("locked").ok_or_else(|| {
        Error::at(
            path,
            document.line_of_table(table),
            "`system-constraints` is missing `locked`",
            "list the key/table prefixes protected from later layers",
        )
    })?;
    for key in require_string_array(path, document, locked, "system-constraints.locked")? {
        validate_constraint_key(path, document.line_of_item(locked), &key)?;
        if config
            .constraints
            .iter()
            .any(|constraint| constraint.key == key)
        {
            return Err(Error::at(
                path,
                document.line_of_item(locked),
                format!("system constraint `{key}` is listed more than once"),
                "list each locked prefix once",
            ));
        }
        config.constraints.push(Constraint {
            key,
            provenance: path.to_path_buf(),
        });
    }
    Ok(())
}

fn reject_locked_overrides(
    path: &Path,
    kind: LayerKind,
    document: &Document,
    constraints: &[Constraint],
) -> Result<()> {
    if kind == LayerKind::LinuxBase {
        return Ok(());
    }
    let mut leaves = Vec::new();
    collect_leaf_paths(document.root(), "", &mut leaves);
    reject_locked_leaves(path, leaves, constraints)
}

fn reject_locked_leaves(
    path: &Path,
    leaves: Vec<String>,
    constraints: &[Constraint],
) -> Result<()> {
    for leaf in leaves {
        if let Some(constraint) = constraints.iter().find(|constraint| {
            leaf == constraint.key
                || leaf.starts_with(&format!("{}.", constraint.key))
                || constraint.key.starts_with(&format!("{leaf}."))
        }) {
            return Err(Error::failure(format!(
                "configuration `{}` attempts to override locked `{}` from `{}`",
                path.display(),
                constraint.key,
                constraint.provenance.display()
            ))
            .with_help("remove the later-layer override"));
        }
    }
    Ok(())
}

fn collect_leaf_paths(table: &Table, prefix: &str, output: &mut Vec<String>) {
    for (key, item) in table.iter() {
        let path = if prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{prefix}.{key}")
        };
        match item {
            Item::Table(table) => collect_leaf_paths(table, &path, output),
            Item::ArrayOfTables(_) | Item::Value(_) | Item::None => output.push(path),
        }
    }
}

fn validate_repository_layout(repositories: &Repositories) -> Result<()> {
    let paths = [
        ("none", repositories.none.as_deref()),
        ("user", repositories.user.as_deref()),
        ("local", repositories.local.as_deref()),
    ];
    for (left_name, left) in paths {
        let Some(left) = left else {
            continue;
        };
        for (right_name, right) in paths {
            let Some(right) = right else {
                continue;
            };
            if left_name >= right_name {
                continue;
            }
            if left == right || left.starts_with(right) || right.starts_with(left) {
                return Err(Error::failure(format!(
                    "repositories.{left_name} `{}` and repositories.{right_name} `{}` overlap",
                    left.display(),
                    right.display()
                ))
                .with_help("configure distinct repositories that do not contain one another"));
            }
        }
    }
    Ok(())
}

fn validate_storage_layout(config: &Config, environment: &BTreeMap<String, String>) -> Result<()> {
    validate_repository_layout(&config.repositories)?;
    if motor_role().is_some() {
        for role in [Role::None, Role::Interactive] {
            validate_cache_layout(&role.cache_directory(), &config.repositories)?;
        }
        return Ok(());
    }
    let cache = config.cache_directory_with_environment(environment)?;
    validate_cache_layout(&cache, &config.repositories)
}

fn validate_cache_layout(cache: &Path, repositories: &Repositories) -> Result<()> {
    if cache.parent().is_none() {
        return Err(Error::failure(format!(
            "global cache directory `{}` cannot be a filesystem root",
            cache.display()
        ))
        .with_help("configure a dedicated Lorry cache directory"));
    }
    for (name, repository) in [
        ("none", repositories.none.as_deref()),
        ("user", repositories.user.as_deref()),
        ("local", repositories.local.as_deref()),
    ] {
        let Some(repository) = repository else {
            continue;
        };
        if cache == repository || cache.starts_with(repository) || repository.starts_with(cache) {
            return Err(Error::failure(format!(
                "cache.directory `{}` and repositories.{name} `{}` overlap",
                cache.display(),
                repository.display()
            ))
            .with_help("configure distinct cache and dependency repository directories"));
        }
    }
    Ok(())
}

/// Both Motor roles read the same user-owned Cargo configuration by default.
/// An explicit CARGO_HOME is resolved by the caller before this fallback.
pub(crate) fn default_cargo_home(home: Option<&OsStr>) -> Option<PathBuf> {
    if cfg!(target_os = "motor") {
        Some(PathBuf::from("/user/cfg/cargo"))
    } else {
        home.map(|home| Path::new(home).join(".cargo"))
    }
}

fn load_cargo_layers(
    package_root: &Path,
    workspace_root: &Path,
    environment: &BTreeMap<String, String>,
    config: &mut Config,
    caller: impl FnMut(&str) -> Option<OsString>,
) -> Result<()> {
    // Like Cargo, an empty CARGO_HOME is unset.
    let mut cargo_home = environment
        .get("CARGO_HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
        .or_else(|| default_cargo_home(environment.get("HOME").map(OsStr::new)));
    if let Some(home) = &mut cargo_home {
        if home.is_relative() {
            *home = env::current_dir()
                .map_err(|error| Error::failure(format!("failed to resolve Cargo home: {error}")))?
                .join(&*home);
        }
        // Cargo normalizes its home, but leaves relative [env] values intact.
        let mut normalized = PathBuf::new();
        for component in home.components() {
            match component {
                Component::CurDir => {}
                Component::ParentDir => {
                    normalized.pop();
                }
                _ => normalized.push(component.as_os_str()),
            }
        }
        *home = normalized;
    }
    // The CARGO_HOME file is the user's; every other file is the repository's.
    let mut layers = Vec::new();
    if let Some(home) = cargo_home.as_deref()
        && let Some(path) = cargo_config_in(home)
    {
        layers.push((path, None));
    }
    let mut ancestors: Vec<_> = package_root.ancestors().collect();
    ancestors.reverse();
    for ancestor in ancestors {
        let directory = ancestor.join(".cargo");
        if cargo_home
            .as_deref()
            .is_some_and(|home| same_path(home, &directory))
        {
            continue;
        }
        if let Some(path) = cargo_config_in(&directory) {
            layers.push((path, Some(workspace_root)));
        }
    }
    let mut variables = crate::cargo_env::Definitions::default();
    for (path, repository) in layers {
        merge_cargo_file(&path, repository, config, &mut variables)?;
    }
    config.environment = variables.resolve(caller)?;
    Ok(())
}

fn cargo_config_in(directory: &Path) -> Option<PathBuf> {
    let legacy = directory.join("config");
    if legacy.is_file() {
        Some(legacy)
    } else {
        let current = directory.join("config.toml");
        current.is_file().then_some(current)
    }
}

/// Cargo tables that cannot change what a build produces.
const IGNORED_CARGO_TABLES: &[&str] = &[
    "cache",
    "cargo-new",
    "credential-alias",
    "doc",
    "future-incompat-report",
    "http",
    "install",
    "net",
    "registries",
    "registry",
    "term",
];

/// Merges one Cargo configuration file. For a repository's file, given the
/// workspace root, settings that can run a program or write outside the
/// workspace are recorded for approval.
fn merge_cargo_file(
    path: &Path,
    repository: Option<&Path>,
    config: &mut Config,
    variables: &mut crate::cargo_env::Definitions,
) -> Result<()> {
    let document = Document::load(path, "Cargo configuration")?;
    let mut risky = Vec::new();
    for (key, item) in document.root().iter() {
        if IGNORED_CARGO_TABLES.contains(&key) {
            config.ignored.push(format!(
                "Cargo configuration `{key}` in `{}`; it does not change Lorry builds",
                path.display()
            ));
        } else if !matches!(key, "build" | "target" | "resolver" | "alias" | "env") {
            return Err(Error::at(
                path,
                document.line_of_item(item),
                format!("unsupported Cargo configuration table or key `{key}`"),
                "Lorry reads build, target, resolver, and env configuration and accepts aliases without executing them",
            ));
        }
    }
    if let Some(item) = document.root().get("alias") {
        require_table(path, &document, item, "alias")?;
    }
    if let Some(item) = document.root().get("env") {
        variables.merge(path, &document, item)?;
        if repository.is_some() {
            for (name, value) in item.as_table_like().unwrap().iter() {
                risky.push(format!(
                    "env.{name} = {} (shared with all child processes, including dependency build scripts; \
                     the caller's {name} value wins unless force = true)",
                    crate::toml::json(value)
                ));
            }
        }
    }
    let definition_root = path
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("/"));
    if let Some(item) = document.root().get("build") {
        let build = require_table(path, &document, item, "build")?;
        reject_unknown_keys(
            path,
            &document,
            build,
            "build",
            &[
                "target",
                "rustflags",
                "target-dir",
                "jobs",
                "incremental",
                "rustc-wrapper",
                "rustc-workspace-wrapper",
            ],
        )?;
        for (key, item) in build.iter() {
            match key {
                "jobs" => {
                    let jobs = match item {
                        Item::Value(toml_edit::Value::Integer(value)) => {
                            crate::cli::Jobs::parse(&value.value().to_string())
                        }
                        _ => item.as_str().map_or_else(
                            || Err("must be an integer or `default`".to_owned()),
                            crate::cli::Jobs::parse,
                        ),
                    };
                    config.build_jobs = Some(jobs.map_err(|error| {
                        Error::at(
                            path,
                            document.line_of_item(item),
                            format!("Cargo `build.jobs` {error}"),
                            "use a nonzero integer or `default`",
                        )
                    })?);
                }
                "incremental" => config.ignored.push(format!(
                    "Cargo `build.incremental` in `{}`; Lorry follows the profile's `incremental` setting",
                    path.display()
                )),
                "target" => {
                    let value = require_string(path, &document, item, "build.target")?;
                    validate_target_at(path, document.line_of_item(item), &value)?;
                    config.default_target = Some(value);
                }
                "rustflags" => {
                    let flags = rustflags_words(path, &document, item, "build.rustflags")?;
                    if repository.is_some() && first_unsafe_rustflag(&flags).is_some() {
                        risky.push(format!("build.rustflags = {flags:?}"));
                    }
                    config.build_rustflags.extend(flags);
                }
                "target-dir" => {
                    let value = require_string(path, &document, item, "build.target-dir")?;
                    if value.is_empty() {
                        return Err(Error::at(
                            path,
                            document.line_of_item(item),
                            "Cargo `build.target-dir` must not be empty",
                            "set it to a target directory path",
                        ));
                    }
                    let directory = PathBuf::from(value);
                    let directory = if directory.is_absolute() {
                        directory
                    } else {
                        definition_root.join(directory)
                    };
                    if let Some(root) = repository
                        && !inside_directory(root, &directory)
                    {
                        risky.push(format!("build.target-dir = {:?}", directory));
                    }
                    config.build_target_dir = Some(directory);
                }
                "rustc-wrapper" | "rustc-workspace-wrapper" => {
                    return Err(Error::at(
                        path,
                        document.line_of_item(item),
                        format!("Cargo `build.{key}` is not supported"),
                        "remove the wrapper; Lorry does not support compiler wrappers",
                    ));
                }
                _ => unreachable!(),
            }
        }
    }
    if let Some(item) = document.root().get("target") {
        let targets = require_table(path, &document, item, "target")?;
        for (written, item) in targets.iter() {
            let selector = parse_target_selector(path, document.line_of_item(item), written)?;
            let options = config.targets.entry(selector).or_default();
            let table = require_table(path, &document, item, "target selector")?;
            reject_unknown_keys(
                path,
                &document,
                table,
                "target",
                &["linker", "runner", "rustflags"],
            )?;
            for (key, item) in table.iter() {
                match key {
                    "linker" => {
                        let value = require_string(path, &document, item, "target.linker")?;
                        let linker = resolve_program_path(definition_root, &value);
                        if repository.is_some() {
                            risky.push(format!("target.{written}.linker = {linker:?}"));
                        }
                        options.linker = Some(linker);
                    }
                    "runner" => {
                        let mut value = argument_words(path, &document, item, "target.runner")?;
                        if value.is_empty() {
                            return Err(Error::at(
                                path,
                                document.line_of_item(item),
                                "target runner cannot be empty",
                                "configure an executable and optional arguments",
                            ));
                        }
                        value[0] = resolve_program_path(definition_root, &value[0])
                            .to_string_lossy()
                            .into_owned();
                        if repository.is_some() {
                            risky.push(format!("target.{written}.runner = {value:?}"));
                        }
                        options.runner = Some(value);
                    }
                    "rustflags" => {
                        let flags = rustflags_words(path, &document, item, "target.rustflags")?;
                        if repository.is_some() && first_unsafe_rustflag(&flags).is_some() {
                            risky.push(format!("target.{written}.rustflags = {flags:?}"));
                        }
                        options.rustflags.extend(flags);
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
    if let Some(item) = document.root().get("resolver") {
        let resolver = require_table(path, &document, item, "resolver")?;
        reject_unknown_keys(
            path,
            &document,
            resolver,
            "resolver",
            &["incompatible-rust-versions"],
        )?;
        if let Some(item) = resolver.get("incompatible-rust-versions") {
            config.incompatible_rust_versions = Some(parse_incompatible_rust_versions(
                path,
                &document,
                item,
                "resolver.incompatible-rust-versions",
            )?);
        }
    }
    if !risky.is_empty() {
        let mut digest = crate::hash::Sha256::new();
        digest.update(document.source().as_bytes());
        config.cargo_trust.push(CargoTrust {
            file: path.to_path_buf(),
            sha256: crate::hash::hex(&digest.finish()),
            settings: risky,
        });
    }
    Ok(())
}

/// Codegen options that cannot run a program, load code, or link files.
const SAFE_CODEGEN_OPTIONS: &[&str] = &[
    "codegen-units",
    "debug-assertions",
    "debuginfo",
    "default-linker-libraries",
    "force-frame-pointers",
    "link-self-contained",
    "opt-level",
    "overflow-checks",
    "panic",
    "target-cpu",
    "target-feature",
];

/// The first rustflag outside the short safe list: `--cfg`, lint levels,
/// path remapping, and harmless codegen options. Anything else, such as
/// `-C linker`, `-C link-arg`, `-L`, `-Z`, or `@file`, needs approval.
fn first_unsafe_rustflag(flags: &[String]) -> Option<&str> {
    let safe_codegen =
        |option: &str| SAFE_CODEGEN_OPTIONS.contains(&option.split('=').next().unwrap_or(option));
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        let safe = match flag.as_str() {
            "--cfg"
            | "--check-cfg"
            | "--cap-lints"
            | "--remap-path-prefix"
            | "-A"
            | "-W"
            | "-D"
            | "-F" => flags.next().is_some(),
            "-C" => flags.next().is_some_and(|option| safe_codegen(option)),
            other => {
                [
                    "--cfg=",
                    "--check-cfg=",
                    "--cap-lints=",
                    "--remap-path-prefix=",
                ]
                .iter()
                .any(|prefix| other.starts_with(prefix))
                    || ["-A", "-W", "-D", "-F"]
                        .iter()
                        .any(|prefix| other.len() > 2 && other.starts_with(prefix))
                    || other.strip_prefix("-C").is_some_and(safe_codegen)
            }
        };
        if !safe {
            return Some(flag);
        }
    }
    None
}

/// Whether a path stays inside a directory. The existing part of the path
/// is canonicalized, so a link inside the directory cannot lead out of it.
fn inside_directory(root: &Path, path: &Path) -> bool {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return false;
    }
    let mut existing = path;
    let mut tail = Vec::new();
    while !existing.exists() {
        let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else {
            return false;
        };
        tail.push(name);
        existing = parent;
    }
    let (Ok(mut resolved), Ok(root)) = (fs::canonicalize(existing), fs::canonicalize(root)) else {
        return false;
    };
    resolved.extend(tail.into_iter().rev());
    resolved.starts_with(root)
}

fn apply_cargo_environment(
    environment: &BTreeMap<String, String>,
    config: &mut Config,
) -> Result<()> {
    if let Some(directory) = environment.get("CARGO_TARGET_DIR") {
        if directory.is_empty() {
            return Err(Error::failure("CARGO_TARGET_DIR must not be empty"));
        }
        config.environment_target_dir = Some(PathBuf::from(directory));
    }
    if let Some(target) = environment.get("CARGO_BUILD_TARGET") {
        validate_target(target)?;
        config.default_target = Some(target.clone());
    }
    if let Some(flags) = environment.get("CARGO_BUILD_RUSTFLAGS") {
        config.build_rustflags.extend(split_config_words(flags));
    }
    if let Some(jobs) = environment.get("CARGO_BUILD_JOBS") {
        config.build_jobs = Some(crate::cli::Jobs::parse(jobs).map_err(|error| {
            Error::failure(format!(
                "invalid `CARGO_BUILD_JOBS` value `{jobs}`: {error}"
            ))
        })?);
    }
    for variable in ["CARGO_INCREMENTAL", "CARGO_BUILD_INCREMENTAL"] {
        if environment.contains_key(variable) {
            config.ignored.push(format!(
                "environment variable `{variable}`; Lorry follows the profile's `incremental` setting"
            ));
        }
    }
    if let Some(value) = environment.get("CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS") {
        config.incompatible_rust_versions = Some(match value.as_str() {
            "allow" => IncompatibleRustVersions::Allow,
            "fallback" => IncompatibleRustVersions::Fallback,
            _ => {
                return Err(Error::failure(format!(
                    "invalid `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS` value `{value}`; expected `allow` or `fallback`"
                )));
            }
        });
    }

    const PREFIX: &str = "CARGO_TARGET_";
    for (key, value) in environment {
        let Some(suffix) = key.strip_prefix(PREFIX) else {
            continue;
        };
        let (encoded, field) = if let Some(target) = suffix.strip_suffix("_LINKER") {
            (target, "linker")
        } else if let Some(target) = suffix.strip_suffix("_RUNNER") {
            (target, "runner")
        } else if let Some(target) = suffix.strip_suffix("_RUSTFLAGS") {
            (target, "rustflags")
        } else {
            continue;
        };
        let target = config
            .default_target
            .iter()
            .chain(config.targets.keys().filter_map(|selector| match selector {
                TargetSelector::Triple(target) => Some(target),
                TargetSelector::Cfg(_) => None,
            }))
            .find(|target| encode_target_environment(target) == encoded)
            .cloned()
            .unwrap_or_else(|| decode_target_environment(encoded));
        validate_target(&target)?;
        let options = config
            .targets
            .entry(TargetSelector::Triple(target))
            .or_default();
        match field {
            "linker" => options.linker = Some(PathBuf::from(value)),
            "runner" => {
                options.runner =
                    Some(split_words(value).map_err(|message| {
                        Error::failure(format!("invalid `{key}`: {message}"))
                    })?);
            }
            "rustflags" => {
                options.rustflags.extend(split_config_words(value));
            }
            _ => unreachable!(),
        }
    }
    Ok(())
}

fn parse_incompatible_rust_versions(
    path: &Path,
    document: &Document,
    item: &Item,
    name: &str,
) -> Result<IncompatibleRustVersions> {
    match item.as_str() {
        Some("allow") => Ok(IncompatibleRustVersions::Allow),
        Some("fallback") => Ok(IncompatibleRustVersions::Fallback),
        Some(value) => Err(Error::at(
            path,
            document.line_of_item(item),
            format!("unsupported `{name}` value `{value}`"),
            "choose `allow` or `fallback`",
        )),
        None => Err(type_error(path, document, item, name, "a string")),
    }
}

pub fn effective_rustflags(config: &Config, target: &TargetOptions) -> Result<Vec<String>> {
    Ok(select_effective_rustflags(
        config,
        target,
        environment_rustflags(|key| env::var_os(key))?,
    ))
}

#[cfg(test)]
fn effective_rustflags_with_environment(
    config: &Config,
    target: &TargetOptions,
    environment: &BTreeMap<String, String>,
) -> Result<Vec<String>> {
    Ok(select_effective_rustflags(
        config,
        target,
        environment_rustflags(|key| environment.get(key).map(OsString::from))?,
    ))
}

fn select_effective_rustflags(
    config: &Config,
    target: &TargetOptions,
    environment: Option<Vec<String>>,
) -> Vec<String> {
    if let Some(flags) = environment {
        return flags;
    }
    if !target.rustflags.is_empty() {
        return target.rustflags.clone();
    }
    config.build_rustflags.clone()
}

fn environment_rustflags(
    variable: impl Fn(&str) -> Option<OsString>,
) -> Result<Option<Vec<String>>> {
    if let Some(encoded) = variable("CARGO_ENCODED_RUSTFLAGS") {
        let encoded = encoded
            .into_string()
            .map_err(|_| Error::failure("`CARGO_ENCODED_RUSTFLAGS` contains non-Unicode data"))?;
        return Ok(Some(decode_encoded_rustflags(&encoded)));
    }
    if let Some(flags) = variable("RUSTFLAGS") {
        let flags = flags
            .into_string()
            .map_err(|_| Error::failure("`RUSTFLAGS` contains non-Unicode data"))?;
        return Ok(Some(split_plain_rustflags(&flags)));
    }
    Ok(None)
}

fn decode_encoded_rustflags(value: &str) -> Vec<String> {
    if value.is_empty() {
        Vec::new()
    } else {
        value.split('\u{1f}').map(str::to_owned).collect()
    }
}

fn parse_target_selector(path: &Path, line: usize, value: &str) -> Result<TargetSelector> {
    if value.starts_with("cfg(") && value.ends_with(')') {
        if value.len() <= 5 {
            return Err(Error::at(
                path,
                line,
                "empty Cargo target cfg selector",
                "use a non-empty cfg expression",
            ));
        }
        Ok(TargetSelector::Cfg(value.to_owned()))
    } else {
        validate_target_at(path, line, value)?;
        Ok(TargetSelector::Triple(value.to_owned()))
    }
}

fn validate_target(target: &str) -> Result<()> {
    validate_target_at(Path::new("<configuration>"), 1, target)
}

fn validate_target_at(path: &Path, line: usize, target: &str) -> Result<()> {
    let valid = !target.is_empty()
        && !target.ends_with(".json")
        && target
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if !valid {
        return Err(Error::at(
            path,
            line,
            format!("unsupported target `{target}`"),
            "use an installed target triple; custom JSON targets are deferred",
        ));
    }
    Ok(())
}

fn resolve_program_path(definition_root: &Path, value: &str) -> PathBuf {
    let path = Path::new(value);
    if path.is_absolute() || !value.contains('/') {
        path.to_path_buf()
    } else {
        definition_root.join(path)
    }
}

fn require_table<'a>(
    path: &Path,
    document: &Document,
    item: &'a Item,
    name: &str,
) -> Result<&'a Table> {
    item.as_table()
        .ok_or_else(|| type_error(path, document, item, name, "a TOML table"))
}

fn reject_unknown_keys(
    path: &Path,
    document: &Document,
    table: &Table,
    table_name: &str,
    allowed: &[&str],
) -> Result<()> {
    for (key, item) in table.iter() {
        if !allowed.contains(&key) {
            return Err(Error::at(
                path,
                document.line_of_item(item),
                format!("unsupported configuration key `{table_name}.{key}`"),
                "remove the unknown key",
            ));
        }
    }
    Ok(())
}

fn optional_string(
    path: &Path,
    document: &Document,
    table: &Table,
    table_name: &str,
    key: &str,
) -> Result<Option<String>> {
    table
        .get(key)
        .map(|item| require_string(path, document, item, &format!("{table_name}.{key}")))
        .transpose()
}

fn require_string(path: &Path, document: &Document, item: &Item, name: &str) -> Result<String> {
    item.as_str()
        .map(str::to_owned)
        .ok_or_else(|| type_error(path, document, item, name, "a string"))
}

fn require_bool(path: &Path, document: &Document, item: &Item, name: &str) -> Result<bool> {
    item.as_bool()
        .ok_or_else(|| type_error(path, document, item, name, "a boolean"))
}

fn optional_bool(
    path: &Path,
    document: &Document,
    table: &Table,
    table_name: &str,
    key: &str,
) -> Result<Option<bool>> {
    table
        .get(key)
        .map(|item| require_bool(path, document, item, &format!("{table_name}.{key}")))
        .transpose()
}

fn require_string_array(
    path: &Path,
    document: &Document,
    item: &Item,
    name: &str,
) -> Result<Vec<String>> {
    let array = item
        .as_array()
        .ok_or_else(|| type_error(path, document, item, name, "an array of strings"))?;
    array
        .iter()
        .map(|value| {
            value.as_str().map(str::to_owned).ok_or_else(|| {
                Error::at(
                    path,
                    document.line_of_value(value),
                    format!("`{name}` must contain only strings"),
                    "remove the non-string array item",
                )
            })
        })
        .collect()
}

fn argument_words(
    path: &Path,
    document: &Document,
    item: &Item,
    name: &str,
) -> Result<Vec<String>> {
    if item.as_array().is_some() {
        require_string_array(path, document, item, name)
    } else if let Some(value) = item.as_str() {
        split_words(value).map_err(|message| {
            Error::at(
                path,
                document.line_of_item(item),
                format!("invalid argument string for `{name}`: {message}"),
                "use an argument array when values contain complex quoting",
            )
        })
    } else {
        Err(type_error(
            path,
            document,
            item,
            name,
            "a string or string array",
        ))
    }
}

fn rustflags_words(
    path: &Path,
    document: &Document,
    item: &Item,
    name: &str,
) -> Result<Vec<String>> {
    if item.as_array().is_some() {
        require_string_array(path, document, item, name)
    } else if let Some(value) = item.as_str() {
        Ok(split_config_words(value))
    } else {
        Err(type_error(
            path,
            document,
            item,
            name,
            "a string or string array",
        ))
    }
}

fn split_config_words(value: &str) -> Vec<String> {
    value.split_whitespace().map(str::to_owned).collect()
}

fn split_plain_rustflags(value: &str) -> Vec<String> {
    value
        .split(' ')
        .map(str::trim)
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

fn absolute_path(path: &Path, document: &Document, item: &Item, name: &str) -> Result<PathBuf> {
    let value = require_string(path, document, item, name)?;
    canonical_config_path(path, document.line_of_item(item), name, &value)
}

fn canonical_config_path(path: &Path, line: usize, name: &str, value: &str) -> Result<PathBuf> {
    let candidate = Path::new(value);
    if !candidate.is_absolute()
        || candidate
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(Error::at(
            path,
            line,
            format!("configured `{name}` must be an absolute normalized path"),
            "use an absolute path without `.` or `..` components",
        ));
    }
    let mut existing = candidate;
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        existing = existing.parent().unwrap_or_else(|| Path::new("/"));
    }
    let mut result = fs::canonicalize(existing).map_err(|error| {
        Error::at(
            path,
            line,
            format!("failed to canonicalize configured `{name}`: {error}"),
            "use a path beneath an accessible existing directory",
        )
    })?;
    for component in tail.into_iter().rev() {
        result.push(component);
    }
    Ok(result)
}

fn positive_integer(path: &Path, document: &Document, item: &Item, name: &str) -> Result<u64> {
    match item.as_integer() {
        Some(value) if value > 0 => Ok(value as u64),
        _ => Err(Error::at(
            path,
            document.line_of_item(item),
            format!("`{name}` must be a positive integer"),
            "use a finite value greater than zero",
        )),
    }
}

fn optional_digest(
    path: &Path,
    document: &Document,
    table: &Table,
    id: &str,
    key: &str,
) -> Result<Option<String>> {
    optional_string(path, document, table, id, key)?
        .map(|value| {
            if is_hex(&value, 64) {
                Ok(value)
            } else {
                Err(Error::at(
                    path,
                    document.line_of_table(table),
                    format!("`{id}.{key}` must be a lowercase SHA-256 digest"),
                    "use exactly 64 lowercase hexadecimal digits",
                ))
            }
        })
        .transpose()
}

fn parse_requirement(path: &Path, line: usize, value: &str) -> Result<VersionReq> {
    VersionReq::parse(value).map_err(|error| {
        Error::at(
            path,
            line,
            format!("invalid semantic version requirement `{value}`: {error}"),
            "use a Cargo-compatible semantic version requirement",
        )
    })
}

fn validate_rule_id(path: &Path, line: usize, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Error::at(
            path,
            line,
            format!("invalid policy/patch rule ID `{value}`"),
            "use ASCII letters, digits, `-`, and `_`",
        ));
    }
    Ok(())
}

fn validate_constraint_key(path: &Path, line: usize, value: &str) -> Result<()> {
    if value.is_empty()
        || !value.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        return Err(Error::at(
            path,
            line,
            format!("invalid locked configuration prefix `{value}`"),
            "use a dotted sequence of configuration key names",
        ));
    }
    Ok(())
}

fn validate_package_name(path: &Path, line: usize, value: &str) -> Result<()> {
    if !crate::manifest::valid_package_name(value) {
        return Err(Error::at(
            path,
            line,
            format!("invalid package name `{value}`"),
            "use 1–64 ASCII letters, digits, `-`, or `_`, including at least one letter",
        ));
    }
    Ok(())
}

fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn type_error(path: &Path, document: &Document, item: &Item, name: &str, expected: &str) -> Error {
    Error::at(
        path,
        document.line_of_item(item),
        format!("configuration key `{name}` must be {expected}"),
        "use the supported TOML value type",
    )
}

fn encode_target_environment(target: &str) -> String {
    target.to_ascii_uppercase().replace('-', "_")
}

fn decode_target_environment(encoded: &str) -> String {
    if let Some(rest) = encoded.strip_prefix("X86_64_") {
        format!("x86_64-{}", rest.to_ascii_lowercase().replace('_', "-"))
    } else {
        encoded.to_ascii_lowercase().replace('_', "-")
    }
}

fn same_path(left: &Path, right: &Path) -> bool {
    fs::canonicalize(left).unwrap_or_else(|_| left.to_path_buf())
        == fs::canonicalize(right).unwrap_or_else(|_| right.to_path_buf())
}

fn split_words(value: &str) -> std::result::Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut escaped = false;
    let mut started = false;
    for character in value.chars() {
        if escaped {
            word.push(character);
            escaped = false;
            started = true;
        } else if character == '\\' && quote != Some('\'') {
            escaped = true;
            started = true;
        } else if matches!(character, '\'' | '"') {
            if quote == Some(character) {
                quote = None;
            } else if quote.is_none() {
                quote = Some(character);
                started = true;
            } else {
                word.push(character);
            }
        } else if character.is_whitespace() && quote.is_none() {
            if started {
                words.push(std::mem::take(&mut word));
                started = false;
            }
        } else {
            word.push(character);
            started = true;
        }
    }
    if escaped {
        return Err("trailing backslash".to_owned());
    }
    if let Some(quote) = quote {
        return Err(format!("unterminated `{quote}` quote"));
    }
    if started {
        words.push(word);
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(target_os = "motor")]
    include!("../tests/unit/motor-storage.rs");

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    #[test]
    fn default_vendor_targets_follow_the_host_platform() {
        let vendor = Config::default().vendor;
        #[cfg(target_os = "motor")]
        assert_eq!(vendor.targets, ["x86_64-unknown-motor"]);
        #[cfg(not(target_os = "motor"))]
        assert_eq!(
            vendor.targets,
            ["x86_64-unknown-linux-musl", "x86_64-unknown-motor"]
        );
        assert!(vendor.include_host);
    }

    #[test]
    fn default_test_extraction_root_follows_the_execution_target() {
        let defaults = TestConfig::default();
        assert_eq!(
            defaults.extraction_root("x86_64-unknown-linux-gnu"),
            Path::new("/tmp/lorry-tests")
        );
        assert_eq!(
            defaults.extraction_root_for("x86_64-unknown-motor", Role::Interactive),
            Path::new("/user/tmp/lorry/test-extraction")
        );
        assert_eq!(
            defaults.extraction_root_for("x86_64-unknown-motor", Role::None),
            Path::new("/none/tmp/lorry/test-extraction")
        );

        let configured = TestConfig {
            extraction_root: Some(PathBuf::from("/explicit")),
        };
        assert_eq!(
            configured.extraction_root_for("x86_64-unknown-motor", Role::None),
            Path::new("/explicit")
        );
    }

    #[test]
    fn rejects_unsupported_cargo_compatibility_families() {
        let temp = TempDir::new();
        let path = temp.0.join("lorry.toml");
        fs::write(
            &path,
            "config-version = 1\ncargo-compat-version = \"1.98\"\n",
        )
        .unwrap();
        let error = merge_lorry_file(&path, LayerKind::LinuxBase, None, &mut Config::default())
            .unwrap_err();
        assert!(error.render().contains("use `1.99`, `1.100` or `1.101`"));
    }

    #[test]
    fn only_the_old_motor_role_default_defers_to_the_compiler() {
        use CargoCompat::{V1_99, V1_100, V1_101};
        let temp = TempDir::new();
        let path = temp.0.join("lorry.toml");
        let merge = |config: &mut Config, kind, setting: &str| {
            fs::write(&path, format!("config-version = 1\n{setting}\n")).unwrap();
            merge_lorry_file(&path, kind, None, config).unwrap();
        };
        let old = "cargo-compat-version = \"1.99\"";
        let new = "cargo-compat-version = \"1.100\"";
        let mut config = Config::default();
        merge(&mut config, LayerKind::MotorUser, "");
        assert_eq!(config.compatibility(None), None);
        for family in [V1_99, V1_100, V1_101] {
            assert_eq!(config.compatibility(Some(family)), Some(family));
        }
        merge(&mut config, LayerKind::MotorUser, old);
        merge(&mut config, LayerKind::Local, "");
        assert_eq!(config.compatibility(Some(V1_99)), Some(V1_99));
        assert_eq!(config.compatibility(Some(V1_100)), Some(V1_100));
        assert_eq!(config.compatibility(Some(V1_101)), Some(V1_101));
        assert_eq!(config.compatibility(None), Some(V1_99));
        merge(&mut config, LayerKind::Local, old);
        assert_eq!(config.compatibility(Some(V1_100)), Some(V1_99));
        assert_eq!(config.compatibility(Some(V1_101)), Some(V1_99));
        merge(&mut config, LayerKind::MotorUser, new);
        assert_eq!(config.compatibility(Some(V1_101)), Some(V1_100));

        let mut config = Config::default();
        merge(&mut config, LayerKind::LinuxBase, old);
        assert_eq!(config.compatibility(Some(V1_100)), Some(V1_99));
        merge(&mut config, LayerKind::Local, new);
        assert_eq!(config.compatibility(Some(V1_99)), Some(V1_100));
        assert_eq!(config.compatibility(None), Some(V1_100));
    }

    #[test]
    fn later_user_layers_choose_whether_to_use_cargo_registry() {
        let temp = TempDir::new();
        let system = temp.0.join("system.toml");
        let user = temp.0.join("user.toml");
        fs::write(&system, "config-version = 1\nuse-cargo-registry = true\n").unwrap();
        fs::write(&user, "config-version = 1\nuse-cargo-registry = false\n").unwrap();
        let mut config = Config::default();
        assert_eq!(config.use_cargo_registry, None);
        merge_lorry_file(&system, LayerKind::LinuxBase, None, &mut config).unwrap();
        assert_eq!(config.use_cargo_registry, Some(true));
        merge_lorry_file(&user, LayerKind::MotorUser, None, &mut config).unwrap();
        assert_eq!(config.use_cargo_registry, Some(false));
        fs::write(&user, "config-version = 1\nuse-cargo-registry = \"no\"\n").unwrap();
        let error = merge_lorry_file(&user, LayerKind::MotorUser, None, &mut config).unwrap_err();
        assert!(error.render().contains("use-cargo-registry"));
        // A project cannot switch to Cargo-like trust.
        fs::write(&user, "config-version = 1\nuse-cargo-registry = true\n").unwrap();
        let error = merge_lorry_file(&user, LayerKind::Local, None, &mut config).unwrap_err();
        assert!(
            error
                .render()
                .contains("project configuration cannot set `use-cargo-registry`")
        );
    }

    #[test]
    fn global_cache_defaults_follow_the_host_platform() {
        let environment = BTreeMap::from([("HOME".to_owned(), "/home/test".to_owned())]);
        assert_eq!(
            default_cache_directory(&environment).unwrap(),
            Path::new("/home/test/.cache/lorry")
        );
        assert!(default_cache_directory(&BTreeMap::new()).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn first_use_creates_the_user_config_and_preserves_existing_settings() {
        let temp = TempDir::new();
        let home = temp.0.join("home with \"quotes\"");
        let environment = BTreeMap::from([("HOME".to_owned(), home.display().to_string())]);
        let path = home.join(".config/lorry/lorry.toml");
        let vendor = home.join(".local/share/lorry/vendor");
        let config = Config::load_with_environment(&temp.0, &environment).unwrap();
        assert_eq!(config.repositories.user.as_ref(), Some(&vendor));
        let document = Document::load(&path, "user configuration").unwrap();
        assert_eq!(
            document.root()["repositories"]["user"].as_str(),
            vendor.to_str()
        );
        assert!(!temp.0.join("lorry.toml").exists());

        let existing = "config-version = 1\nuse-cargo-registry = false\n";
        fs::write(&path, existing).unwrap();
        let config = Config::load_global_with_environment(&environment).unwrap();
        assert_eq!(config.repositories.user, Some(vendor));
        assert_eq!(config.use_cargo_registry, Some(false));
        assert_eq!(fs::read_to_string(&path).unwrap(), existing);
    }

    #[test]
    fn motor_writable_repository_is_owned_by_the_user_layer() {
        let temp = TempDir::new();
        let system = temp.0.join("system.toml");
        let user = temp.0.join("user.toml");
        let repository = temp.0.join("vendor");
        fs::write(
            &system,
            "config-version = 1\n[repositories]\nkeep-artifacts = true\nkeep-sources = true\n",
        )
        .unwrap();
        fs::write(
            &user,
            format!(
                "config-version = 1\n[repositories]\nuser = {:?}\n",
                repository.to_string_lossy()
            ),
        )
        .unwrap();

        let mut config = Config::default();
        merge_lorry_file(&system, LayerKind::LinuxBase, None, &mut config).unwrap();
        merge_lorry_file(&user, LayerKind::MotorUser, None, &mut config).unwrap();
        assert_eq!(config.repositories.user, Some(repository));
    }

    impl TempDir {
        fn new() -> Self {
            let path = env::temp_dir().join(format!(
                "lorry-config-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[cfg(unix)]
    fn layers_lorry_and_cargo_configuration() {
        let temp = TempDir::new();
        let home = temp.0.join("home");
        let package = temp.0.join("work/pkg");
        fs::create_dir_all(home.join(".config/lorry")).unwrap();
        fs::create_dir_all(home.join(".cargo")).unwrap();
        fs::create_dir_all(package.join(".cargo")).unwrap();
        fs::write(
            home.join(".config/lorry/lorry.toml"),
            format!(
                "config-version = 1\ncargo-compat-version = \"1.99\"\n\
                 [toolchain]\nrustc = \"/base/rustc\"\n\
                 [cache]\ndirectory = \"{}\"\n\
                 [repositories]\nnone = \"{}\"\nuser = \"{}\"\n\
                 [network]\ncurl = \"{}\"\nca-bundle = \"{}\"\n\
                 [workspaces.\"{}\".repositories]\nlocal = \"{}\"\n",
                temp.0.join("cache").display(),
                temp.0.join("system").display(),
                temp.0.join("user").display(),
                temp.0.join("curl").display(),
                temp.0.join("ca.crt").display(),
                package.display(),
                temp.0.join("local").display(),
            ),
        )
        .unwrap();
        fs::write(
            package.join("lorry.toml"),
            "config-version = 1\ncargo-compat-version = \"1.99\"\n\
             [repositories]\nkeep-sources = false\n",
        )
        .unwrap();
        fs::write(
            home.join(".cargo/config.toml"),
            "[build]\ntarget = \"x86_64-unknown-linux-musl\"\nrustflags = [\n\
             \"--cfg\",\n\"base\",\n]\n\
             [resolver]\nincompatible-rust-versions = \"fallback\"\n",
        )
        .unwrap();
        fs::write(
            package.join(".cargo/config.toml"),
            "[build]\nrustflags = \"--cfg local\"\n\
             [target.x86_64-unknown-linux-musl]\n\
             linker = \"tools/ld\"\nrunner = [\"runner\", \"--flag\"]\n",
        )
        .unwrap();

        let environment =
            BTreeMap::from([("HOME".to_owned(), home.to_string_lossy().into_owned())]);
        let global = Config::load_global_with_environment(&environment).unwrap();
        assert_eq!(global.cargo_compat, Some(CargoCompat::V1_99));
        assert_eq!(global.cache.directory, Some(temp.0.join("cache")));

        let config = Config::load_with_environment(&package, &environment).unwrap();
        assert_eq!(config.cargo_compat, Some(CargoCompat::V1_99));
        assert_eq!(config.rustc, Some(PathBuf::from("/base/rustc")));
        assert_eq!(
            config.default_target.as_deref(),
            Some("x86_64-unknown-linux-musl")
        );
        assert_eq!(config.build_rustflags, ["--cfg", "base", "--cfg", "local"]);
        assert_eq!(
            config.incompatible_rust_versions,
            Some(IncompatibleRustVersions::Fallback)
        );
        assert!(config.repositories.none.is_some());
        assert!(config.repositories.user.is_some());
        assert!(config.repositories.local.is_some());
        assert!(!config.repositories.keep_sources);
        assert!(global.repositories.local.is_none());
        assert_eq!(config.cache.directory, Some(temp.0.join("cache")));
        assert_eq!(config.network.curl, Some(temp.0.join("curl")));
        assert_eq!(config.network.ca_bundle, Some(temp.0.join("ca.crt")));
        let target = config
            .target_options("x86_64-unknown-linux-musl", &[])
            .unwrap();
        assert_eq!(target.linker, Some(package.join("tools/ld")));
        assert_eq!(target.runner.unwrap(), ["runner", "--flag"]);

        // Only the repository's file needs approval; `--cfg` is harmless.
        assert_eq!(config.cargo_trust.len(), 1);
        let trust = &config.cargo_trust[0];
        assert_eq!(trust.file, package.join(".cargo/config.toml"));
        assert_eq!(trust.settings.len(), 2);
        assert!(trust.settings[0].starts_with("target.x86_64-unknown-linux-musl.linker = "));
        assert!(config.require_approved_cargo_configs().is_err());
        let mut approved = config.clone();
        approved
            .policy
            .approved_cargo_configs
            .insert((trust.file.clone(), trust.sha256.clone()));
        approved.require_approved_cargo_configs().unwrap();
        let encoded = serde_json::to_vec(&approved).unwrap();
        assert_eq!(
            serde_json::from_slice::<Config>(&encoded).unwrap(),
            approved
        );
        let mut stale = config.clone();
        stale
            .policy
            .approved_cargo_configs
            .insert((trust.file.clone(), "0".repeat(64)));
        assert!(stale.require_approved_cargo_configs().is_err());
        let mut accepted = config;
        accepted.policy.accept_all = true;
        accepted.require_approved_cargo_configs().unwrap();
    }

    #[test]
    fn repository_target_directories_outside_the_workspace_need_approval() {
        let temp = TempDir::new();
        let package = temp.0.join("work/pkg");
        fs::create_dir_all(package.join(".cargo")).unwrap();
        let environment =
            BTreeMap::from([("HOME".to_owned(), temp.0.join("home").display().to_string())]);
        for (target_dir, risky) in [
            ("target/custom", false),
            ("../outside", true),
            ("/elsewhere", true),
        ] {
            fs::write(
                package.join(".cargo/config.toml"),
                format!("[build]\ntarget-dir = \"{target_dir}\"\n"),
            )
            .unwrap();
            let config = Config::load_with_environment(&package, &environment).unwrap();
            assert_eq!(config.cargo_trust.len(), usize::from(risky), "{target_dir}");
        }

        // Motor's shared-home fallback is covered by its native storage test.
        if cfg!(target_os = "motor") {
            return;
        }
        // Like Cargo, an empty CARGO_HOME is unset: `$HOME/.cargo` is read.
        fs::remove_file(package.join(".cargo/config.toml")).unwrap();
        fs::create_dir_all(temp.0.join("home/.cargo")).unwrap();
        fs::write(
            temp.0.join("home/.cargo/config.toml"),
            "[build]\nrustflags = [\"--cfg\", \"from_home\"]\n",
        )
        .unwrap();
        let environment = BTreeMap::from([
            ("HOME".to_owned(), temp.0.join("home").display().to_string()),
            ("CARGO_HOME".to_owned(), String::new()),
        ]);
        let config = Config::load_with_environment(&package, &environment).unwrap();
        assert_eq!(config.build_rustflags, ["--cfg", "from_home"]);
    }

    #[test]
    fn only_harmless_rustflags_skip_approval() {
        let flags = |values: &[&str]| {
            values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
        };
        for safe in [
            &["--cfg", "tokio_unstable"][..],
            &[
                "--cfg=x",
                "-Awarnings",
                "-D",
                "unused",
                "--cap-lints",
                "warn",
            ],
            &[
                "-C",
                "opt-level=3",
                "-Ctarget-cpu=native",
                "-Clink-self-contained=no",
            ],
            &[
                "-Cdefault-linker-libraries=yes",
                "--remap-path-prefix",
                "/a=/b",
            ],
        ] {
            assert_eq!(first_unsafe_rustflag(&flags(safe)), None, "{safe:?}");
        }
        for (unsafe_flags, first) in [
            (&["-C", "linker=/tmp/ld"][..], "-C"),
            (
                &["-Clink-arg=-fuse-ld=/tmp/ld"],
                "-Clink-arg=-fuse-ld=/tmp/ld",
            ),
            (&["--cfg", "x", "-L", "/tmp"], "-L"),
            (
                &["-Zcodegen-backend=/tmp/x.so"],
                "-Zcodegen-backend=/tmp/x.so",
            ),
            (&["--sysroot=/tmp/std"], "--sysroot=/tmp/std"),
            (&["@/tmp/args"], "@/tmp/args"),
            (&["--cfg"], "--cfg"),
        ] {
            assert_eq!(first_unsafe_rustflag(&flags(unsafe_flags)), Some(first));
        }
    }

    #[test]
    fn project_configuration_cannot_redirect_the_global_cache() {
        let temp = TempDir::new();
        let path = temp.0.join("lorry.toml");
        fs::write(
            &path,
            format!(
                "config-version = 1\n[cache]\ndirectory = \"{}\"\n",
                temp.0.join("cache").display()
            ),
        )
        .unwrap();
        let error =
            merge_lorry_file(&path, LayerKind::Local, None, &mut Config::default()).unwrap_err();
        assert!(
            error
                .render()
                .contains("project configuration cannot set `cache`")
        );

        let mut config = Config::default();
        #[cfg(unix)]
        {
            merge_lorry_file(&path, LayerKind::LinuxBase, None, &mut config).unwrap();
            config.repositories.user = Some(temp.0.join("cache/repository"));
            let environment = BTreeMap::from([("HOME".to_owned(), temp.0.display().to_string())]);
            assert!(validate_storage_layout(&config, &environment).is_err());
        }
        #[cfg(target_os = "motor")]
        {
            let error =
                merge_lorry_file(&path, LayerKind::MotorUser, None, &mut config).unwrap_err();
            assert!(
                error
                    .render()
                    .contains("`cache.directory` is not supported on Motor")
            );
        }
    }

    #[test]
    fn parses_complete_system_policy() {
        let temp = TempDir::new();
        let config_path = temp.0.join("lorry.toml");
        let system = temp.0.join("system");
        let user = temp.0.join("user");
        let source = format!(
            r#"
config-version = 1
cargo-compat-version = "1.99"

[repositories]
none = "{}"
user = "{}"
keep-artifacts = true
keep-sources = true

[vendor]
targets = [
  "x86_64-unknown-linux-musl",
  "x86_64-unknown-motor",
]
include-host = true

[policy]
default = "deny"
path-roots = []

[policy.limits]
max-packages = 64
max-depth = 16
max-package-bytes = 16777216
max-extracted-package-bytes = 134217728
max-package-files = 20000
max-transaction-bytes = 268435456
max-extracted-transaction-bytes = 1073741824
build-script-seconds = 300
build-script-output-bytes = 8388608

[policy.rules.allow-ring-0_17_14]
action = "allow"
name = "ring"
version = "=0.17.14"
source = "path"
source-tree-sha256 = "776e07288265b7ececb54ef5ed914c3a6093f00b49bd4d12d34764325659b351"
license = "Apache-2.0 AND ISC"
allow-build-script = true

[system-constraints]
locked = [
  "repositories.none",
  "policy.rules.allow-ring-0_17_14",
]
"#,
            system.display(),
            user.display(),
        );
        fs::write(&config_path, source).unwrap();
        let mut config = Config::default();
        merge_lorry_file(&config_path, LayerKind::LinuxBase, None, &mut config).unwrap();
        assert_eq!(config.vendor.targets.len(), 2);
        assert_eq!(config.policy.limits.max_depth, Some(16));
        assert_eq!(config.policy.rules.len(), 1);
        assert_eq!(config.constraints.len(), 2);
        assert_eq!(
            config.policy.limits.max_packages_source,
            LimitSource::File(config_path.clone())
        );
    }

    #[test]
    fn enforces_layer_ownership_constraints_and_repository_separation() {
        let temp = TempDir::new();
        let system = temp.0.join("system.toml");
        let user = temp.0.join("user.toml");
        fs::write(
            &system,
            format!(
                "config-version = 1\n[repositories]\nnone = \"{}\"\n\
                 [policy]\ndefault = \"deny\"\n\
                 [system-constraints]\nlocked = [\"policy.default\", \"policy.rules\"]\n",
                temp.0.join("repo").display()
            ),
        )
        .unwrap();
        fs::write(&user, "config-version = 1\n[policy]\ndefault = \"allow\"\n").unwrap();
        let mut config = Config::default();
        merge_lorry_file(&system, LayerKind::LinuxBase, None, &mut config).unwrap();
        let error = merge_lorry_file(&user, LayerKind::MotorUser, None, &mut config).unwrap_err();
        assert!(error.to_string().contains("locked"));

        // A workspace table cannot add rules that the system locked.
        fs::write(
            &user,
            format!(
                "config-version = 1\n[workspaces.\"{}\".policy.rules.member]\n\
                 action = \"allow\"\nname = \"member\"\nsource = \"path\"\n",
                temp.0.display()
            ),
        )
        .unwrap();
        let error = merge_lorry_file(&user, LayerKind::MotorUser, None, &mut config).unwrap_err();
        assert!(error.to_string().contains("locked `policy.rules`"));

        fs::write(
            &user,
            format!(
                "config-version = 1\n[repositories]\nsystem = \"{}\"\n",
                temp.0.join("other").display()
            ),
        )
        .unwrap();
        assert!(merge_lorry_file(&user, LayerKind::MotorUser, None, &mut config).is_err());

        config.repositories.local = Some(temp.0.join("repo/child"));
        assert!(validate_repository_layout(&config.repositories).is_err());
    }

    #[test]
    fn project_configuration_keeps_only_harmless_settings() {
        let temp = TempDir::new();
        let path = temp.0.join("lorry.toml");
        fs::write(
            &path,
            "config-version = 1\ncargo-compat-version = \"1.99\"\n\
             [vendor]\ntargets = [\"x86_64-unknown-motor\"]\ninclude-host = false\n\
             [repositories]\nkeep-artifacts = false\n",
        )
        .unwrap();
        let mut config = Config::default();
        merge_lorry_file(&path, LayerKind::Local, None, &mut config).unwrap();
        assert_eq!(config.vendor.targets, ["x86_64-unknown-motor"]);
        assert!(!config.repositories.keep_artifacts);

        for (body, setting) in [
            ("[policy]\ndefault = \"allow\"\n", "policy"),
            ("[policy.rules.x]\naction = \"allow\"\n", "policy"),
            ("[toolchain]\nrustc = \"/bin/true\"\n", "toolchain"),
            ("[network]\ncurl = \"/bin/true\"\n", "network"),
            ("[test]\nextraction-root = \"/tmp/x\"\n", "test"),
            ("[repositories]\nlocal = \"/tmp/x\"\n", "repositories.local"),
            (
                "[workspaces.\"/tmp\".policy.rules.x]\naction = \"allow\"\n",
                "workspaces",
            ),
            ("use-cargo-registry = false\n", "use-cargo-registry"),
        ] {
            fs::write(&path, format!("config-version = 1\n{body}")).unwrap();
            let error = merge_lorry_file(&path, LayerKind::Local, None, &mut Config::default())
                .unwrap_err()
                .render();
            assert!(
                error.contains(&format!("project configuration cannot set `{setting}`")),
                "{setting}: {error}"
            );
            assert!(error.contains(&user_config_hint()), "{error}");
        }
    }

    #[test]
    fn workspace_tables_apply_only_to_their_workspace() {
        let temp = TempDir::new();
        let path = temp.0.join("lorry.toml");
        let here = temp.0.join("here");
        let there = temp.0.join("there");
        fs::create_dir_all(&here).unwrap();
        let rule = "action = \"allow\"\nname = \"member\"\nsource = \"path\"\n\
                    allow-build-script = true\n";
        fs::write(
            &path,
            format!(
                "config-version = 1\n\
                 [workspaces.\"{}\".policy.rules.here-member]\n{rule}\
                 [workspaces.\"{}\".repositories]\nlocal = \"{}\"\n\
                 [workspaces.\"{}\".policy.rules.there-member]\n{rule}",
                here.display(),
                here.display(),
                temp.0.join("local").display(),
                there.display(),
            ),
        )
        .unwrap();
        let canonical = fs::canonicalize(&here).unwrap();
        let mut config = Config::default();
        merge_lorry_file(&path, LayerKind::MotorUser, Some(&canonical), &mut config).unwrap();
        assert_eq!(
            config.policy.rules.keys().collect::<Vec<_>>(),
            ["here-member"]
        );
        assert!(config.repositories.local.is_some());

        let mut global = Config::default();
        merge_lorry_file(&path, LayerKind::MotorUser, None, &mut global).unwrap();
        assert!(global.policy.rules.is_empty());
        assert!(global.repositories.local.is_none());

        // Tables for other workspaces are still checked.
        fs::write(
            &path,
            format!(
                "config-version = 1\n[workspaces.\"{}\".policy.rules.bad]\naction = \"maybe\"\n",
                there.display()
            ),
        )
        .unwrap();
        let error = merge_lorry_file(
            &path,
            LayerKind::MotorUser,
            Some(&canonical),
            &mut Config::default(),
        );
        assert!(error.is_err());
        fs::write(&path, "config-version = 1\n[workspaces.\"relative\"]\n").unwrap();
        let error = merge_lorry_file(&path, LayerKind::MotorUser, None, &mut Config::default())
            .unwrap_err();
        assert!(error.render().contains("absolute normalized path"));
    }

    #[test]
    fn environment_overrides_target_configuration() {
        let temp = TempDir::new();
        let package = temp.0.join("pkg");
        fs::create_dir_all(&package).unwrap();
        let environment = BTreeMap::from([
            ("HOME".to_owned(), temp.0.join("home").display().to_string()),
            (
                "CARGO_BUILD_TARGET".to_owned(),
                "x86_64-unknown-motor".to_owned(),
            ),
            (
                "CARGO_TARGET_X86_64_UNKNOWN_MOTOR_RUNNER".to_owned(),
                "motor-run --quiet".to_owned(),
            ),
            (
                "CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS".to_owned(),
                "allow".to_owned(),
            ),
        ]);
        let config = Config::load_with_environment(&package, &environment).unwrap();
        assert_eq!(
            config.default_target.as_deref(),
            Some("x86_64-unknown-motor")
        );
        assert_eq!(
            config
                .target_options("x86_64-unknown-motor", &[])
                .unwrap()
                .runner
                .unwrap(),
            ["motor-run", "--quiet"]
        );
        assert_eq!(
            config.incompatible_rust_versions,
            Some(IncompatibleRustVersions::Allow)
        );
    }

    #[test]
    fn package_limit_cli_override_preserves_other_limits_and_obeys_locked_prefixes() {
        let mut config = Config::default();
        let mut expected = config.policy.limits.clone();
        expected.max_packages = 384;
        expected.max_packages_source = LimitSource::CommandLine;
        config.apply_max_packages(Some(384)).unwrap();
        assert_eq!(config.policy.limits, expected);
        for key in ["policy", "policy.limits", "policy.limits.max-packages"] {
            config.constraints = vec![Constraint {
                key: key.to_owned(),
                provenance: PathBuf::from("/trusted/lorry.toml"),
            }];
            let error = config.apply_max_packages(Some(400)).unwrap_err();
            assert!(error.to_string().contains(key));
            assert!(error.to_string().contains("/trusted/lorry.toml"));
            assert_eq!(config.policy.limits, expected);
            config.apply_max_packages(None).unwrap();
        }
        config.constraints[0].key = "policy.limits.max-depth".to_owned();
        config.apply_max_packages(Some(128)).unwrap();
        assert_eq!(config.policy.limits.max_packages, 128);
    }

    #[test]
    fn selects_cargo_target_directory_by_cli_environment_and_config() {
        let temp = TempDir::new();
        let package = temp.0.join("pkg");
        fs::create_dir_all(package.join(".cargo")).unwrap();
        let home = temp.0.join("home").display().to_string();
        let current = package.join("member");
        let base_environment = BTreeMap::from([("HOME".to_owned(), home.clone())]);
        let config = Config::load_with_environment(&package, &base_environment).unwrap();
        assert_eq!(
            config.target_directory(&current, &package, None),
            package.join("target")
        );
        fs::write(
            package.join(".cargo/config.toml"),
            "[build]\ntarget-dir = \"elsewhere\"\n",
        )
        .unwrap();
        let config = Config::load_with_environment(&package, &base_environment).unwrap();
        assert_eq!(
            config.target_directory(&current, &package, None),
            package.join("elsewhere")
        );
        let environment = BTreeMap::from([
            ("HOME".to_owned(), home.clone()),
            ("CARGO_TARGET_DIR".to_owned(), "env-output".to_owned()),
        ]);
        let config = Config::load_with_environment(&package, &environment).unwrap();
        assert_eq!(
            config.target_directory(&current, &package, None),
            current.join("env-output")
        );
        assert_eq!(
            config.target_directory(&current, &package, Some("cli-output")),
            current.join("cli-output")
        );
        let environment = BTreeMap::from([
            ("HOME".to_owned(), home.clone()),
            ("CARGO_TARGET_DIR".to_owned(), String::new()),
        ]);
        assert!(Config::load_with_environment(&package, &environment).is_err());
        fs::write(
            package.join(".cargo/config.toml"),
            "[build]\ntarget-dir = \"\"\n",
        )
        .unwrap();
        assert!(Config::load_with_environment(&package, &base_environment).is_err());
    }

    #[test]
    fn accepts_harmless_cargo_tables_and_build_jobs_with_notes() {
        let temp = TempDir::new();
        let package = temp.0.join("pkg");
        fs::create_dir_all(package.join(".cargo")).unwrap();
        let environment =
            BTreeMap::from([("HOME".to_owned(), temp.0.join("home").display().to_string())]);
        fs::write(
            package.join(".cargo/config.toml"),
            "[build]\njobs = 4\nincremental = false\n[term]\ncolor = \"never\"\n\
             [net]\nretry = 3\n[http]\ntimeout = 30\n",
        )
        .unwrap();
        let config = Config::load_with_environment(&package, &environment).unwrap();
        assert_eq!(config.build_jobs, Some(crate::cli::Jobs::Number(4)));
        assert_eq!(config.ignored.len(), 4, "{:?}", config.ignored);
        for setting in ["build.incremental", "`term`", "`net`", "`http`"] {
            assert!(
                config.ignored.iter().any(|note| note.contains(setting)),
                "{setting} is not noted in {:?}",
                config.ignored
            );
        }
        for rejected in ["[build]\njobs = 0\n", "[profile.dev]\nopt-level = 1\n"] {
            fs::write(package.join(".cargo/config.toml"), rejected).unwrap();
            assert!(
                Config::load_with_environment(&package, &environment).is_err(),
                "accepted {rejected:?}"
            );
        }
    }

    #[test]
    fn cargo_env_uses_injected_caller_values_and_requires_workspace_approval() {
        let temp = TempDir::new();
        let package = temp.0.join("pkg");
        fs::create_dir_all(package.join(".cargo")).unwrap();
        let path = package.join(".cargo/config.toml");
        fs::write(&path, "[env]\nTOKEN = ''\nFORCED = { value = 'fixed', force = true }\nEMPTY = 'default'\nPATH = 'configured-path'\n").unwrap();
        let caller = BTreeMap::from([
            ("HOME".to_owned(), temp.0.join("home").display().to_string()),
            ("TOKEN".to_owned(), "private-caller-value".to_owned()),
            ("FORCED".to_owned(), "caller".to_owned()),
            ("EMPTY".to_owned(), String::new()),
        ]);
        let config = Config::load_with_environment(&package, &caller).unwrap();
        assert_eq!(config.environment["TOKEN"], "private-caller-value");
        assert_eq!(config.environment["FORCED"], "fixed");
        assert_eq!(config.environment["EMPTY"], "");
        assert_eq!(config.environment["PATH"], "configured-path");
        assert_eq!(config.cargo_trust.len(), 1);
        assert_eq!(config.cargo_trust[0].file, path);
        assert!(config.require_approved_cargo_configs().is_err());
        let settings = config.cargo_trust[0].settings.join("\n");
        assert!(settings.contains("dependency build scripts"));
        assert!(settings.contains("the caller's TOKEN value wins unless force = true"));
        assert!(!settings.contains("private-caller-value"));
    }

    #[test]
    fn rejects_compiler_wrappers() {
        let temp = TempDir::new();
        let package = temp.0.join("pkg");
        fs::create_dir_all(&package).unwrap();
        let home = temp.0.join("home").display().to_string();
        for variable in ["RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"] {
            let environment = BTreeMap::from([
                ("HOME".to_owned(), home.clone()),
                (variable.to_owned(), "".into()),
            ]);
            assert!(Config::load_with_environment(&package, &environment).is_err());
        }
    }

    #[test]
    fn rejects_unsupported_cargo_build_environment() {
        let temp = TempDir::new();
        let package = temp.0.join("pkg");
        fs::create_dir_all(&package).unwrap();
        let home = temp.0.join("home").display().to_string();
        for variable in ["CARGO_UNSTABLE_BUILD_STD", "CARGO_BUILD_TARGET_DIR"] {
            let environment = BTreeMap::from([
                ("HOME".to_owned(), home.clone()),
                (variable.to_owned(), "1".to_owned()),
            ]);
            assert!(Config::load_with_environment(&package, &environment).is_err());
        }
        let environment = BTreeMap::from([
            ("HOME".to_owned(), home.clone()),
            ("CARGO_BUILD_JOBS".to_owned(), "zero".to_owned()),
        ]);
        assert!(Config::load_with_environment(&package, &environment).is_err());
        let environment = BTreeMap::from([
            ("HOME".to_owned(), home.clone()),
            ("CARGO_BUILD_JOBS".to_owned(), "3".to_owned()),
            ("CARGO_INCREMENTAL".to_owned(), "0".to_owned()),
        ]);
        let config = Config::load_with_environment(&package, &environment).unwrap();
        assert_eq!(config.build_jobs, Some(crate::cli::Jobs::Number(3)));
        assert_eq!(config.ignored.len(), 1);
        assert!(config.ignored[0].contains("CARGO_INCREMENTAL"));
        let environment = BTreeMap::from([
            ("HOME".to_owned(), home),
            (
                "CARGO_BUILD_TARGET".to_owned(),
                "x86_64-unknown-linux-gnu".to_owned(),
            ),
            (
                "CARGO_BUILD_RUSTFLAGS".to_owned(),
                "-C debuginfo=0".to_owned(),
            ),
        ]);
        assert!(Config::load_with_environment(&package, &environment).is_ok());
    }

    #[test]
    fn splits_cargo_argument_strings_without_a_shell() {
        assert_eq!(
            split_words(r#"one "two words" 'three words' four\ five"#).unwrap(),
            ["one", "two words", "three words", "four five"]
        );
        assert!(split_words("'unterminated").is_err());
    }

    #[test]
    fn selects_cargo_compatible_rustflags() {
        let mut config = Config {
            build_rustflags: vec!["--cfg=build".to_owned()],
            ..Config::default()
        };
        config.targets.insert(
            TargetSelector::Cfg("cfg(unix)".to_owned()),
            TargetOptions {
                rustflags: vec!["--cfg=unix".to_owned()],
                ..TargetOptions::default()
            },
        );
        config.targets.insert(
            TargetSelector::Cfg("cfg(target_pointer_width = \"64\")".to_owned()),
            TargetOptions {
                rustflags: vec!["--cfg=pointer".to_owned()],
                ..TargetOptions::default()
            },
        );
        config.targets.insert(
            TargetSelector::Triple("x86_64-unknown-linux-gnu".to_owned()),
            TargetOptions {
                rustflags: vec!["--cfg=exact".to_owned()],
                ..TargetOptions::default()
            },
        );

        let target = config
            .target_options(
                "x86_64-unknown-linux-gnu",
                &[
                    "cfg(unix)".to_owned(),
                    "cfg(target_pointer_width = \"64\")".to_owned(),
                ],
            )
            .unwrap();
        assert_eq!(
            target.rustflags,
            ["--cfg=exact", "--cfg=pointer", "--cfg=unix"]
        );
        assert_eq!(
            effective_rustflags_with_environment(&config, &target, &BTreeMap::new()).unwrap(),
            target.rustflags
        );
        let mut layered = config.clone();
        apply_cargo_environment(
            &BTreeMap::from([
                (
                    "CARGO_BUILD_RUSTFLAGS".to_owned(),
                    "--cfg=build-env".to_owned(),
                ),
                (
                    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS".to_owned(),
                    "--cfg=target-env".to_owned(),
                ),
            ]),
            &mut layered,
        )
        .unwrap();
        assert_eq!(layered.build_rustflags, ["--cfg=build", "--cfg=build-env"]);
        assert_eq!(
            layered
                .target_options("x86_64-unknown-linux-gnu", &["cfg(unix)".to_owned()],)
                .unwrap()
                .rustflags,
            ["--cfg=exact", "--cfg=target-env", "--cfg=unix"]
        );
        assert_eq!(
            effective_rustflags_with_environment(
                &config,
                &TargetOptions::default(),
                &BTreeMap::new(),
            )
            .unwrap(),
            config.build_rustflags
        );

        let plain = BTreeMap::from([(
            "RUSTFLAGS".to_owned(),
            "  --cfg=plain  --cfg=quote\"literal --cfg=back\\slash --cfg=tab\tinside  ".to_owned(),
        )]);
        assert_eq!(
            effective_rustflags_with_environment(&config, &target, &plain).unwrap(),
            [
                "--cfg=plain",
                "--cfg=quote\"literal",
                "--cfg=back\\slash",
                "--cfg=tab\tinside",
            ]
        );

        let encoded = BTreeMap::from([
            ("RUSTFLAGS".to_owned(), "--cfg=ignored".to_owned()),
            (
                "CARGO_ENCODED_RUSTFLAGS".to_owned(),
                "--cfg=one\u{1f}--cfg=two words".to_owned(),
            ),
        ]);
        assert_eq!(
            effective_rustflags_with_environment(&config, &target, &encoded).unwrap(),
            ["--cfg=one", "--cfg=two words"]
        );
        assert!(
            effective_rustflags_with_environment(
                &config,
                &target,
                &BTreeMap::from([("CARGO_ENCODED_RUSTFLAGS".to_owned(), String::new())]),
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn rejects_removed_required_patches_table() {
        let temp = TempDir::new();
        let path = temp.0.join("lorry.toml");
        fs::write(
            &path,
            "config-version = 1\n\
             [required-patches.crates-io.demo]\n\
             name = \"demo\"\n",
        )
        .unwrap();
        let error = merge_lorry_file(&path, LayerKind::LinuxBase, None, &mut Config::default())
            .unwrap_err();
        assert!(error.to_string().contains("unsupported"));
        assert!(error.to_string().contains("required-patches"));
    }

    #[test]
    fn caller_env_grants_require_named_scripts_and_preserve_controlled_variables() {
        let temp = TempDir::new();
        let path = temp.0.join("lorry.toml");
        for (identity, variables, accepted) in [
            (
                "name = \"member\"\nsource = \"path\"\nallow-build-script = true",
                "\"PUBLIC\", \"EMPTY\"",
                true,
            ),
            (
                "name = \"member\"\nsource = \"crates.io\"\nallow-build-script = true",
                "\"PUBLIC\"",
                true,
            ),
            (
                "name = \"member\"\nsource = \"git\"\nallow-build-script = true",
                "\"PUBLIC\"",
                true,
            ),
            (
                "source = \"path\"\nallow-build-script = true",
                "\"PUBLIC\"",
                false,
            ),
            ("name = \"member\"\nsource = \"path\"", "\"PUBLIC\"", false),
        ] {
            fs::write(&path, format!("config-version = 1\n[policy.rules.caller]\naction = \"allow\"\n{identity}\ncaller-env = [{variables}]\n")).unwrap();
            assert_eq!(
                merge_lorry_file(&path, LayerKind::MotorUser, None, &mut Config::default()).is_ok(),
                accepted
            );
        }
        for variable in [
            "PATH",
            "RUSTC",
            "RUSTC_WRAPPER",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_PRIMARY_PACKAGE",
            "CC_x86_64_unknown_motor",
            "HOST_AR",
            "CXXSTDLIB",
            "LD_PRELOAD",
            "OUT_DIR",
            "TMPDIR",
            "INVALID-NAME",
        ] {
            fs::write(&path, format!("config-version = 1\n[policy.rules.caller]\naction = \"allow\"\nname = \"member\"\nsource = \"path\"\nallow-build-script = true\ncaller-env = [\"{variable}\"]\n")).unwrap();
            let error = merge_lorry_file(&path, LayerKind::MotorUser, None, &mut Config::default())
                .unwrap_err();
            assert!(error.render().contains(variable));
        }
    }
}
