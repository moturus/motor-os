use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::build_script::{Directive, LinkArgTarget, Output as BuildScriptOutput};
use crate::config::CargoCompat;
use crate::diagnostic::{Error, Result};
use crate::identity::{CargoDebugInfo, CargoPanicStrategy, CargoStrip, CargoUnitLto, Identity};
use crate::manifest::{Edition, LibraryTarget, Manifest, TargetKind};
use crate::resolver::{CompileKind, PackageKey, PackageSourceKey};
use crate::unit::{CompilationPlan, PlannedUnit, UnitEdgeKind, UnitKey, UnitKind, UnitMode};

pub struct CommandOptions<'a> {
    pub cargo: &'a Path,
    pub compatibility: CargoCompat,
    pub workspace_root: &'a Path,
    pub selected_packages: &'a [PackageKey],
    pub host_profile: &'a Path,
    pub target_profile: &'a Path,
    pub host_incremental: &'a Path,
    pub target_incremental: &'a Path,
    pub physical_target: Option<&'a str>,
    pub host_linker: Option<&'a Path>,
    pub target_linker: Option<&'a Path>,
    pub integration_binaries: Option<&'a BTreeMap<PackageKey, BTreeMap<String, PathBuf>>>,
    pub integration_temp_dirs: Option<&'a BTreeMap<PackageKey, PathBuf>>,
    pub verbose: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RustcInvocation {
    pub arguments: Vec<OsString>,
    pub environment: BTreeMap<String, OsString>,
    pub current_dir: PathBuf,
    pub output: RustcOutput,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RustcOutput {
    StaticLibrary {
        archive: PathBuf,
        dep_info: PathBuf,
    },
    Library {
        rlib: PathBuf,
        rmeta: PathBuf,
        archive: Option<PathBuf>,
        dep_info: PathBuf,
    },
    Binary {
        executable: PathBuf,
        dep_info: PathBuf,
    },
    Metadata {
        metadata: PathBuf,
        dep_info: PathBuf,
    },
    ProcMacro {
        dynamic_library: PathBuf,
        dep_info: PathBuf,
    },
    BuildScript {
        executable: PathBuf,
        unhashed_executable: PathBuf,
        dep_info: PathBuf,
    },
}

pub struct BuildOutput<'a> {
    pub output: &'a BuildScriptOutput,
    pub out_dir: &'a Path,
}

impl RustcOutput {
    pub(crate) fn dep_info(&self) -> &Path {
        match self {
            Self::Library { dep_info, .. }
            | Self::StaticLibrary { dep_info, .. }
            | Self::Binary { dep_info, .. }
            | Self::Metadata { dep_info, .. }
            | Self::ProcMacro { dep_info, .. }
            | Self::BuildScript { dep_info, .. } => dep_info,
        }
    }
}

impl RustcInvocation {
    /// Keep rustc's output private until the unit has succeeded and its
    /// complete directory can be published at the planned path.
    pub fn with_output_directory(&self, directory: &Path) -> Result<Self> {
        let mut staged = self.clone();
        let mut positions = self
            .arguments
            .iter()
            .enumerate()
            .filter_map(|(index, argument)| (argument == "--out-dir").then_some(index + 1));
        let index = positions
            .next()
            .ok_or_else(|| Error::failure("rustc has no output directory"))?;
        if positions.next().is_some() || index >= staged.arguments.len() {
            return Err(Error::failure("rustc has an ambiguous output directory"));
        }
        let original = PathBuf::from(&staged.arguments[index]);
        staged.arguments[index] = directory.as_os_str().to_owned();
        let paths = match &mut staged.output {
            RustcOutput::Library {
                rlib,
                rmeta,
                dep_info,
                archive,
            } => {
                let mut paths = vec![rlib, rmeta, dep_info];
                paths.extend(archive.iter_mut());
                paths
            }
            RustcOutput::Binary {
                executable,
                dep_info,
            }
            | RustcOutput::Metadata {
                metadata: executable,
                dep_info,
            }
            | RustcOutput::ProcMacro {
                dynamic_library: executable,
                dep_info,
            }
            | RustcOutput::StaticLibrary {
                archive: executable,
                dep_info,
            } => vec![executable, dep_info],
            RustcOutput::BuildScript {
                executable,
                unhashed_executable,
                dep_info,
            } => vec![executable, unhashed_executable, dep_info],
        };
        for path in paths {
            let relative = path.strip_prefix(&original).map_err(|_| {
                Error::failure("rustc output is outside its declared output directory")
            })?;
            *path = directory.join(relative);
        }
        Ok(staged)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DependencyDirectory {
    pub compile_kind: CompileKind,
    pub path: PathBuf,
    search: bool,
}

#[cfg(test)]
pub fn dependency_rustc_invocation(
    plan: &CompilationPlan,
    manifests: &BTreeMap<PackageKey, Manifest>,
    key: &UnitKey,
    options: &CommandOptions<'_>,
) -> Result<Option<RustcInvocation>> {
    dependency_rustc_invocation_with_build_output(plan, manifests, key, options, None, &[])
}

/// `build_output` is the unit's own build-script output. `linked` holds the
/// outputs of its linkable dependencies' scripts, whose link search paths
/// also reach it, as in Cargo.
pub fn dependency_rustc_invocation_with_build_output(
    plan: &CompilationPlan,
    manifests: &BTreeMap<PackageKey, Manifest>,
    key: &UnitKey,
    options: &CommandOptions<'_>,
    build_output: Option<BuildOutput<'_>>,
    linked: &[BuildOutput<'_>],
) -> Result<Option<RustcInvocation>> {
    let planned = plan.units.get(key).ok_or_else(|| {
        Error::failure(format!(
            "dependency compilation plan has no {:?} unit for `{} {}`",
            key.kind, key.package.name, key.package.version
        ))
    })?;
    if key.kind == UnitKind::BuildScriptRun {
        return Ok(None);
    }
    let requires_build_output = planned
        .unit
        .dependencies
        .iter()
        .any(|dependency| dependency.kind == UnitEdgeKind::BuildScriptOutput);
    if requires_build_output && build_output.is_none() {
        return Err(Error::failure(format!(
            "compiler unit for `{} {}` requires build-script output before its rustc command can be finalized",
            key.package.name, key.package.version
        )));
    }
    if !requires_build_output && build_output.is_some() {
        return Err(Error::failure(format!(
            "unexpected build-script output for {:?} unit `{} {}`",
            key.kind, key.package.name, key.package.version
        )));
    }
    let manifest = manifests.get(&key.package).ok_or_else(|| {
        Error::failure(format!(
            "dependency rustc command has no manifest for `{} {}`",
            key.package.name, key.package.version
        ))
    })?;
    let output_dir = unit_output_directory(planned, options);
    let binary_crate_name = if key.kind == UnitKind::BuildScriptCompile {
        manifest.build_script_name()
    } else {
        key.target.clone()
    }
    .map(|name| name.replace('-', "_"));
    let (crate_name, source, edition, crate_type, mut emit, output_dir) = match key.kind {
        UnitKind::Library | UnitKind::ProcMacro => {
            let library = manifest.library.as_ref().ok_or_else(|| {
                Error::failure(format!(
                    "dependency `{} {}` has no library target",
                    key.package.name, key.package.version
                ))
            })?;
            (
                library.name.as_str(),
                library.path.as_path(),
                library.edition,
                if key.kind == UnitKind::ProcMacro {
                    "proc-macro"
                } else {
                    "lib"
                },
                if library.requires_upstream_objects() {
                    "dep-info,link"
                } else {
                    "dep-info,metadata,link"
                },
                output_dir,
            )
        }
        UnitKind::LibraryHarness => {
            let library = manifest
                .library
                .as_ref()
                .ok_or_else(|| Error::failure("selected library harness has no library target"))?;
            (
                library.name.as_str(),
                library.path.as_path(),
                library.edition,
                "bin",
                "dep-info,link",
                output_dir,
            )
        }
        UnitKind::Binary
        | UnitKind::BinaryHarness
        | UnitKind::IntegrationHarness
        | UnitKind::Example
        | UnitKind::Bench => {
            let target = key.manifest_target(manifest).ok_or_else(|| {
                Error::failure(format!(
                    "selected target `{}` is absent",
                    key.target.as_deref().unwrap_or_default()
                ))
            })?;
            (
                binary_crate_name.as_deref().unwrap(),
                target.path.as_path(),
                target.edition,
                "bin",
                if key.is_harness()
                    || target.crate_types == ["bin"]
                    || target.crate_types.iter().any(|kind| kind == "staticlib")
                {
                    "dep-info,link"
                } else {
                    "dep-info,metadata,link"
                },
                output_dir,
            )
        }
        UnitKind::BuildScriptCompile => {
            let (Some(source), Some(name)) = (
                manifest.build_script.as_deref(),
                binary_crate_name.as_deref(),
            ) else {
                return Err(Error::failure(format!(
                    "dependency `{} {}` has no build script",
                    key.package.name, key.package.version
                )));
            };
            (
                name,
                source,
                manifest.edition,
                "bin",
                "dep-info,link",
                output_dir,
            )
        }
        UnitKind::BuildScriptRun => unreachable!(),
    };
    if matches!(key.mode, UnitMode::Check | UnitMode::CheckTest) {
        emit = "dep-info,metadata";
    }

    if key.kind == UnitKind::Library {
        let library = manifest.library.as_ref().unwrap();
        if library.dynamic() {
            let motor = match key.compile_kind {
                CompileKind::Host => cfg!(target_os = "motor"),
                CompileKind::Target => options
                    .physical_target
                    .map_or(cfg!(target_os = "motor"), |target| {
                        target == "x86_64-unknown-motor"
                    }),
            };
            if !motor {
                return Err(Error::failure(
                    "Linux `cdylib` and `dylib` execution is not yet supported",
                ));
            }
            if key.mode == UnitMode::Build
                && !library
                    .crate_types
                    .iter()
                    .any(|kind| matches!(kind.as_str(), "lib" | "rlib" | "staticlib"))
            {
                return Err(Error::failure(format!(
                    "cannot produce {} for `{}` as the target `{}` does not support these crate types",
                    library.crate_types.join(", "),
                    manifest.name,
                    "x86_64-unknown-motor"
                )));
            }
        }
    }
    let mut arguments = Vec::new();
    push(&mut arguments, "--crate-name");
    push(&mut arguments, crate_name);
    push(
        &mut arguments,
        &format!("--edition={}", edition_name(edition)),
    );
    let source_argument = if matches!(key.package.source, PackageSourceKey::Path(_))
        && planned.source_remap.is_none()
    {
        source
            .strip_prefix(options.workspace_root)
            .unwrap_or(source)
    } else {
        source
    };
    arguments.push(source_argument.as_os_str().to_owned());
    push(&mut arguments, "--error-format=json");
    push(
        &mut arguments,
        match options.compatibility {
            CargoCompat::V1_99 => "--json=diagnostic-rendered-ansi,artifacts,future-incompat",
            CargoCompat::V1_100 | CargoCompat::V1_101 => {
                "--json=diagnostic-rendered-ansi,artifacts,future-incompat,unused-externs-silent"
            }
        },
    );
    if key.is_harness() {
        let harness = match key.kind {
            UnitKind::LibraryHarness => manifest.library.as_ref().unwrap().harness,
            _ => key.manifest_target(manifest).unwrap().harness,
        };
        if harness {
            push(&mut arguments, "--test");
        } else {
            push(&mut arguments, "--cfg");
            push(&mut arguments, "test");
        }
    } else if let Some(types) = key.library_types(manifest) {
        for crate_type in types {
            push(&mut arguments, "--crate-type");
            push(&mut arguments, crate_type);
        }
    } else {
        push(&mut arguments, "--crate-type");
        push(&mut arguments, crate_type);
    }
    push(&mut arguments, &format!("--emit={emit}"));
    let proc_macro = key.kind == UnitKind::ProcMacro
        || (key.kind == UnitKind::LibraryHarness
            && manifest
                .library
                .as_ref()
                .is_some_and(|library| library.proc_macro));
    if proc_macro {
        codegen(&mut arguments, "prefer-dynamic");
    }
    profile_arguments(&mut arguments, planned, manifest);
    if unhashed_library_output(key, manifest) {
        codegen(
            &mut arguments,
            &format!("metadata={}", planned.identity.metadata),
        );
    } else {
        identity_arguments(&mut arguments, &planned.identity);
    }
    push(&mut arguments, "--out-dir");
    arguments.push(output_dir.as_os_str().to_owned());
    if key.compile_kind == CompileKind::Target
        && let Some(target) = options.physical_target
    {
        push(&mut arguments, "--target");
        push(&mut arguments, target);
    }
    let linker = match key.compile_kind {
        CompileKind::Host => options.host_linker,
        CompileKind::Target => options.target_linker,
    };
    if let Some(linker) = linker {
        codegen(&mut arguments, &format!("linker={}", linker.display()));
    }
    if planned.settings.profile.incremental {
        let incremental = match key.compile_kind {
            CompileKind::Host => options.host_incremental,
            CompileKind::Target => options.target_incremental,
        };
        codegen(
            &mut arguments,
            &format!("incremental={}", incremental.display()),
        );
    }
    if let CargoStrip::Named(strip) = planned.settings.profile.strip {
        codegen(&mut arguments, &format!("strip={strip}"));
    }
    let dependency_directories =
        dependency_arguments(&mut arguments, plan, manifests, planned, options)?;
    if proc_macro {
        push(&mut arguments, "--extern");
        push(&mut arguments, "proc_macro");
    }
    if matches!(
        key.package.source,
        PackageSourceKey::CratesIo | PackageSourceKey::Git(_)
    ) {
        push(&mut arguments, "--cap-lints");
        push(
            &mut arguments,
            if options.verbose { "warn" } else { "allow" },
        );
    }
    arguments.extend(planned.settings.rustflags.iter().map(OsString::from));
    if options.compatibility == CargoCompat::V1_101 && key.kind == UnitKind::LibraryHarness {
        push(&mut arguments, "-Adead_code_pub_in_binary");
    }
    if let Some(remap) = &planned.source_remap {
        push(&mut arguments, "--remap-path-prefix");
        arguments.push(remap.rustc_argument());
    }
    if options.compatibility != CargoCompat::V1_99 {
        push(&mut arguments, "--force-warn=unused_crate_dependencies");
    }
    let mut environment =
        rustc_environment(options.cargo, manifest, crate_name, &dependency_directories)?;
    if matches!(key.kind, UnitKind::Binary | UnitKind::BinaryHarness)
        || key.kind == UnitKind::Example
            && key.manifest_target(manifest).unwrap().crate_types == ["bin"]
    {
        value(
            &mut environment,
            "CARGO_BIN_NAME",
            key.target.as_deref().unwrap(),
        );
    }
    if matches!(key.kind, UnitKind::IntegrationHarness | UnitKind::Bench) {
        let binaries = options
            .integration_binaries
            .and_then(|packages| packages.get(&key.package))
            .ok_or_else(|| Error::failure("integration harness has no program environment"))?;
        for binary in manifest.targets_of(TargetKind::Bin) {
            let path = binaries.get(&binary.name).ok_or_else(|| {
                Error::failure(format!(
                    "integration harness has no path for program `{}`",
                    binary.name
                ))
            })?;
            value(
                &mut environment,
                &format!("CARGO_BIN_EXE_{}", binary.name),
                path,
            );
        }
        value(
            &mut environment,
            "CARGO_TARGET_TMPDIR",
            options
                .integration_temp_dirs
                .and_then(|packages| packages.get(&key.package))
                .ok_or_else(|| Error::failure("integration harness has no temporary directory"))?,
        );
    }
    if options.selected_packages.contains(&key.package) {
        value(&mut environment, "CARGO_PRIMARY_PACKAGE", "1");
    }
    apply_build_outputs(
        &mut arguments,
        &mut environment,
        build_output.as_ref(),
        linked,
        manifest.library.is_none()
            || matches!(
                key.kind,
                UnitKind::Library | UnitKind::ProcMacro | UnitKind::LibraryHarness
            ),
        |target| link_arg_applies(target, key, manifest),
    );
    if options.verbose {
        push(&mut arguments, "--verbose");
    }

    let output = expected_output(key, manifest, crate_name, &planned.identity, &output_dir);
    Ok(Some(RustcInvocation {
        arguments,
        environment,
        current_dir: options.workspace_root.to_owned(),
        output,
    }))
}

/// Which units a `rustc-link-arg-*` argument reaches, as in Cargo.
fn link_arg_applies(target: &LinkArgTarget, key: &UnitKey, manifest: &Manifest) -> bool {
    let binary = matches!(key.kind, UnitKind::Binary | UnitKind::BinaryHarness);
    match target {
        LinkArgTarget::Cdylib => {
            key.kind == UnitKind::Library
                && manifest
                    .library
                    .as_ref()
                    .is_some_and(|library| library.crate_types.iter().any(|kind| kind == "cdylib"))
        }
        LinkArgTarget::Bins => binary,
        LinkArgTarget::Bin(name) => binary && key.target.as_deref() == Some(name.as_str()),
        LinkArgTarget::Tests => key.kind == UnitKind::IntegrationHarness,
        LinkArgTarget::Benches => key.kind == UnitKind::Bench,
        LinkArgTarget::Examples => {
            key.kind == UnitKind::Example
                && manifest
                    .target(
                        TargetKind::Example,
                        key.target.as_deref().unwrap_or_default(),
                    )
                    .is_some_and(|example| example.crate_types.iter().any(|kind| kind == "bin"))
        }
    }
}

/// Applies build-script outputs in Cargo's order: every link search path,
/// then the unit's own libraries and link arguments, then `cdylib` link
/// arguments from dependencies, then its own cfgs and environment.
fn apply_build_outputs(
    arguments: &mut Vec<OsString>,
    environment: &mut BTreeMap<String, OsString>,
    own: Option<&BuildOutput<'_>>,
    linked: &[BuildOutput<'_>],
    link_libs: bool,
    link_arg_applies: impl Fn(&LinkArgTarget) -> bool,
) {
    for build in own.into_iter().chain(linked) {
        for directive in &build.output.directives {
            if let Directive::RustcLinkSearch { kind, path } = directive {
                push(arguments, "-L");
                arguments.push(match kind {
                    Some(kind) => format!("{kind}={}", path.display()).into(),
                    None => path.as_os_str().to_owned(),
                });
            }
        }
    }
    let Some(build) = own else {
        add_cdylib_link_arguments(arguments, linked, &link_arg_applies);
        return;
    };
    value(environment, "OUT_DIR", build.out_dir);
    for directive in &build.output.directives {
        if link_libs && let Directive::RustcLinkLib(library) = directive {
            push(arguments, "-l");
            push(arguments, library);
        }
    }
    // Cargo's common link-arg instruction reaches every target of this
    // package; the `rustc-link-arg-*` forms reach only the targets they name.
    for directive in &build.output.directives {
        let argument = match directive {
            Directive::RustcLinkArg(argument) => argument,
            Directive::RustcLinkArgFor { target, value } if link_arg_applies(target) => value,
            _ => continue,
        };
        codegen(arguments, &format!("link-arg={argument}"));
    }
    add_cdylib_link_arguments(arguments, linked, &link_arg_applies);
    for directive in &build.output.directives {
        if let Directive::RustcCfg(cfg) = directive {
            push(arguments, "--cfg");
            push(arguments, cfg);
        }
    }
    for directive in &build.output.directives {
        if let Directive::RustcCheckCfg(cfg) = directive {
            push(arguments, "--check-cfg");
            push(arguments, cfg);
        }
    }
    for directive in &build.output.directives {
        if let Directive::RustcEnv {
            name,
            value: setting,
        } = directive
        {
            value(environment, name, setting);
        }
    }
}

/// Cargo still lets a dependency's `rustc-link-arg-cdylib` reach a cdylib.
fn add_cdylib_link_arguments(
    arguments: &mut Vec<OsString>,
    linked: &[BuildOutput<'_>],
    link_arg_applies: &impl Fn(&LinkArgTarget) -> bool,
) {
    for build in linked {
        for directive in &build.output.directives {
            if let Directive::RustcLinkArgFor {
                target: target @ LinkArgTarget::Cdylib,
                value,
            } = directive
                && link_arg_applies(target)
            {
                codegen(arguments, &format!("link-arg={value}"));
            }
        }
    }
}

fn profile_arguments(arguments: &mut Vec<OsString>, planned: &PlannedUnit, manifest: &Manifest) {
    let profile = &planned.settings.profile;
    if profile.opt_level != "0" {
        codegen(arguments, &format!("opt-level={}", profile.opt_level));
    }
    match profile.panic {
        CargoPanicStrategy::Unwind => {}
        CargoPanicStrategy::Abort => codegen(arguments, "panic=abort"),
    }
    match planned.settings.lto {
        CargoUnitLto::Run(None) => codegen(arguments, "lto"),
        CargoUnitLto::Run(Some(mode)) => codegen(arguments, &format!("lto={mode}")),
        CargoUnitLto::Off => {
            codegen(arguments, "lto=off");
            codegen(arguments, "embed-bitcode=no");
        }
        CargoUnitLto::OnlyBitcode => codegen(arguments, "linker-plugin-lto"),
        CargoUnitLto::ObjectAndBitcode => {}
        CargoUnitLto::OnlyObject => codegen(arguments, "embed-bitcode=no"),
    }
    if let Some(units) = profile.codegen_units {
        codegen(arguments, &format!("codegen-units={units}"));
    }
    match profile.debuginfo {
        CargoDebugInfo::None => {}
        CargoDebugInfo::LineDirectivesOnly => codegen(arguments, "debuginfo=line-directives-only"),
        CargoDebugInfo::LineTablesOnly => codegen(arguments, "debuginfo=line-tables-only"),
        CargoDebugInfo::Limited => codegen(arguments, "debuginfo=1"),
        CargoDebugInfo::Full => codegen(arguments, "debuginfo=2"),
    }
    arguments.extend(lint_arguments(manifest));
    if profile.opt_level != "0" {
        if profile.debug_assertions {
            codegen(arguments, "debug-assertions=on");
            if !profile.overflow_checks {
                codegen(arguments, "overflow-checks=off");
            }
        } else if profile.overflow_checks {
            codegen(arguments, "overflow-checks=on");
        }
    } else if !profile.debug_assertions {
        codegen(arguments, "debug-assertions=off");
        if profile.overflow_checks {
            codegen(arguments, "overflow-checks=on");
        }
    } else if !profile.overflow_checks {
        codegen(arguments, "overflow-checks=off");
    }
    for feature in &planned.unit.key.features {
        push(arguments, "--cfg");
        push(arguments, &format!("feature=\"{feature}\""));
    }
    push(arguments, "--check-cfg");
    push(arguments, "cfg(docsrs,test)");
    push(arguments, "--check-cfg");
    push(
        arguments,
        &format!(
            "cfg(feature, values({}))",
            declared_features(manifest)
                .iter()
                .map(|feature| format!("\"{feature}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
}

fn identity_arguments(arguments: &mut Vec<OsString>, identity: &Identity) {
    codegen(arguments, &format!("metadata={}", identity.metadata));
    codegen(
        arguments,
        &format!("extra-filename={}", identity.extra_filename),
    );
}

fn dependency_arguments(
    arguments: &mut Vec<OsString>,
    plan: &CompilationPlan,
    manifests: &BTreeMap<PackageKey, Manifest>,
    planned: &PlannedUnit,
    options: &CommandOptions<'_>,
) -> Result<Vec<DependencyDirectory>> {
    let directories = dependency_directories(plan, planned, options)?;
    let paths = directories
        .iter()
        .filter(|dir| dir.search)
        .map(|dir| dir.path.as_os_str())
        .collect::<BTreeSet<_>>();
    // Cargo also searches the host layout for reexported proc macros.
    let host = (options.physical_target.is_some()
        && planned.unit.key.compile_kind == CompileKind::Target)
        .then(|| unit_directory(planned, options.host_profile).join("deps"));
    for path in paths
        .into_iter()
        .chain(host.iter().map(|dir| dir.as_os_str()))
    {
        push(arguments, "-L");
        let mut argument = OsString::from("dependency=");
        argument.push(path);
        arguments.push(argument);
    }

    for dependency in planned
        .unit
        .dependencies
        .iter()
        .filter(|dependency| dependency.kind == UnitEdgeKind::RustDependency)
    {
        let child = plan.units.get(&dependency.unit).ok_or_else(|| {
            Error::failure(format!(
                "dependency rustc command references absent unit `{} {}`",
                dependency.unit.package.name, dependency.unit.package.version
            ))
        })?;
        let child_manifest = manifests.get(&dependency.unit.package).ok_or_else(|| {
            Error::failure(format!(
                "dependency rustc command has no manifest for child `{} {}`",
                dependency.unit.package.name, dependency.unit.package.version
            ))
        })?;
        let child_library = child_manifest.library.as_ref().ok_or_else(|| {
            Error::failure(format!(
                "dependency rustc command child `{} {}` has no library target",
                dependency.unit.package.name, dependency.unit.package.version
            ))
        })?;
        if !child_library
            .crate_types
            .iter()
            .any(|kind| matches!(kind.as_str(), "lib" | "rlib" | "dylib" | "proc-macro"))
        {
            continue;
        }
        let alias = dependency
            .alias
            .as_deref()
            .unwrap_or(&dependency.unit.package.name)
            .replace('-', "_");
        let stem = output_stem(
            &dependency.unit,
            child_manifest,
            &child_library.name,
            &child.identity,
        );
        let filename = if dependency.unit.kind == UnitKind::ProcMacro {
            proc_macro_filename(&stem)
        } else {
            let extension =
                if uses_dependency_metadata(manifests, planned, &dependency.unit, child_library) {
                    "rmeta"
                } else {
                    "rlib"
                };
            format!("lib{stem}.{extension}")
        };
        let path = unit_output_directory(child, options).join(filename);
        push(arguments, "--extern");
        arguments.push(format!("{alias}={}", path.display()).into());
    }
    Ok(directories)
}

/// Whether `parent` reads a library dependency's metadata alone, as when Cargo
/// pipelines. Linking needs the full library.
pub(crate) fn uses_dependency_metadata(
    manifests: &BTreeMap<PackageKey, Manifest>,
    parent: &PlannedUnit,
    dependency: &UnitKey,
    library: &LibraryTarget,
) -> bool {
    let parent_links_objects = manifests[&parent.unit.key.package]
        .library
        .as_ref()
        .is_some_and(|library| library.requires_upstream_objects());
    matches!(dependency.mode, UnitMode::Check | UnitMode::CheckTest)
        || ((matches!(parent.unit.key.mode, UnitMode::Check | UnitMode::CheckTest)
            || (parent.unit.key.kind == UnitKind::Library && !parent_links_objects))
            && !library.requires_upstream_objects())
}

pub(crate) fn dependency_directories(
    plan: &CompilationPlan,
    planned: &PlannedUnit,
    options: &CommandOptions<'_>,
) -> Result<Vec<DependencyDirectory>> {
    // Keep the full closure for the loader and build scripts. A stronger
    // route to a unit can make it visible to rustc even after a prior visit.
    #[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
    enum Reach {
        BehindMacro,
        Direct,
        Indirect,
    }
    let mut selected = BTreeMap::new();
    let mut pending = planned
        .unit
        .dependencies
        .iter()
        .filter(|edge| edge.kind == UnitEdgeKind::RustDependency)
        .map(|edge| (&edge.unit, Reach::Direct))
        .collect::<Vec<_>>();
    while let Some((key, reach)) = pending.pop() {
        if selected.get(key).is_some_and(|previous| *previous >= reach) {
            continue;
        }
        selected.insert(key, reach);
        let dependency = plan.units.get(key).ok_or_else(|| {
            Error::failure(format!(
                "dependency search path references absent unit `{} {}`",
                key.package.name, key.package.version
            ))
        })?;
        let children = if key.kind == UnitKind::ProcMacro || reach == Reach::BehindMacro {
            Reach::BehindMacro
        } else {
            Reach::Indirect
        };
        pending.extend(
            dependency
                .unit
                .dependencies
                .iter()
                .filter(|edge| edge.kind == UnitEdgeKind::RustDependency)
                .map(|edge| (&edge.unit, children)),
        );
    }
    Ok(plan
        .order
        .iter()
        .filter_map(|key| {
            let reach = *selected.get(key)?;
            let dependency = &plan.units[key];
            Some(DependencyDirectory {
                compile_kind: key.compile_kind,
                path: unit_output_directory(dependency, options),
                search: reach == Reach::Indirect
                    || (reach == Reach::Direct && options.compatibility == CargoCompat::V1_99),
            })
        })
        .collect())
}

fn unit_directory(planned: &PlannedUnit, profile: &Path) -> PathBuf {
    profile
        .join("build")
        .join(&planned.unit.key.package.name)
        .join(planned.identity.extra_filename.trim_start_matches('-'))
}

pub(crate) fn unit_output_directory(
    planned: &PlannedUnit,
    options: &CommandOptions<'_>,
) -> PathBuf {
    let unit = unit_directory(planned, profile_dir(planned.unit.key.compile_kind, options));
    match planned.unit.key.kind {
        UnitKind::Library
        | UnitKind::Binary
        | UnitKind::LibraryHarness
        | UnitKind::BinaryHarness
        | UnitKind::IntegrationHarness
        | UnitKind::Example
        | UnitKind::Bench
        | UnitKind::ProcMacro => unit.join("deps"),
        UnitKind::BuildScriptCompile => unit.join("build-script"),
        UnitKind::BuildScriptRun => unit.join("build-script-execution/out"),
    }
}

fn unhashed_library_output(key: &UnitKey, manifest: &Manifest) -> bool {
    key.kind == UnitKind::Library
        && key.mode == UnitMode::Build
        && manifest.library.as_ref().unwrap().dynamic()
}

fn output_stem(key: &UnitKey, manifest: &Manifest, name: &str, identity: &Identity) -> String {
    if unhashed_library_output(key, manifest) {
        name.to_owned()
    } else {
        format!("{name}{}", identity.extra_filename)
    }
}

fn expected_output(
    key: &UnitKey,
    manifest: &Manifest,
    crate_name: &str,
    identity: &Identity,
    output_dir: &Path,
) -> RustcOutput {
    let stem = output_stem(key, manifest, crate_name, identity);
    if matches!(key.mode, UnitMode::Check | UnitMode::CheckTest) {
        return RustcOutput::Metadata {
            metadata: output_dir.join(format!("lib{stem}.rmeta")),
            dep_info: output_dir.join(format!("{stem}.d")),
        };
    }
    if let Some(types) = key.library_types(manifest) {
        if !types
            .iter()
            .any(|kind| matches!(kind.as_str(), "lib" | "rlib"))
        {
            return RustcOutput::StaticLibrary {
                archive: output_dir.join(format!("lib{stem}.a")),
                dep_info: output_dir.join(format!("{stem}.d")),
            };
        }
        return RustcOutput::Library {
            rlib: output_dir.join(format!("lib{stem}.rlib")),
            rmeta: output_dir.join(format!(
                "lib{stem}.{}",
                if types.iter().any(|kind| {
                    matches!(
                        kind.as_str(),
                        "staticlib" | "dylib" | "cdylib" | "proc-macro"
                    )
                }) {
                    "rlib"
                } else {
                    "rmeta"
                }
            )),
            archive: types
                .iter()
                .any(|kind| kind == "staticlib")
                .then(|| output_dir.join(format!("lib{stem}.a"))),
            dep_info: output_dir.join(format!("{stem}.d")),
        };
    }
    match key.kind {
        UnitKind::Library => unreachable!(),
        UnitKind::Binary
        | UnitKind::LibraryHarness
        | UnitKind::BinaryHarness
        | UnitKind::IntegrationHarness
        | UnitKind::Example
        | UnitKind::Bench => RustcOutput::Binary {
            executable: output_dir.join(&stem),
            dep_info: output_dir.join(format!("{stem}.d")),
        },
        UnitKind::ProcMacro => RustcOutput::ProcMacro {
            dynamic_library: output_dir.join(proc_macro_filename(&stem)),
            dep_info: output_dir.join(format!("{stem}.d")),
        },
        UnitKind::BuildScriptCompile => RustcOutput::BuildScript {
            executable: output_dir.join(&stem),
            unhashed_executable: output_dir.join(manifest.build_script_name().unwrap_or_default()),
            dep_info: output_dir.join(format!("{stem}.d")),
        },
        UnitKind::BuildScriptRun => unreachable!(),
    }
}

#[cfg(target_os = "motor")]
fn proc_macro_filename(stem: &str) -> String {
    // Motor has no dynamic-library convention, but rustc deliberately retains
    // the conventional proc-macro name for its executable host artifact.
    format!("lib{stem}.so")
}

#[cfg(not(target_os = "motor"))]
fn proc_macro_filename(stem: &str) -> String {
    format!(
        "{}{}.{}",
        std::env::consts::DLL_PREFIX,
        stem,
        std::env::consts::DLL_EXTENSION
    )
}

fn rustc_environment(
    cargo: &Path,
    manifest: &Manifest,
    crate_name: &str,
    dependency_directories: &[DependencyDirectory],
) -> Result<BTreeMap<String, OsString>> {
    let mut values = package_environment(cargo, manifest);
    value(&mut values, "CARGO_CRATE_NAME", crate_name);
    let dynamic = std::env::join_paths(
        dependency_directories
            .iter()
            .filter(|directory| directory.compile_kind == CompileKind::Host)
            .map(|directory| &directory.path),
    )
    .map_err(|error| {
        Error::failure(format!(
            "failed to construct rustc dynamic-library search path: {error}"
        ))
    })?;
    value(&mut values, dynamic_library_path_variable(), dynamic);
    Ok(values)
}

pub(crate) fn package_environment(cargo: &Path, manifest: &Manifest) -> BTreeMap<String, OsString> {
    let mut values = BTreeMap::new();
    value(&mut values, "CARGO", cargo.as_os_str());
    value(&mut values, "CARGO_MANIFEST_DIR", manifest.root.as_os_str());
    value(
        &mut values,
        "CARGO_MANIFEST_PATH",
        manifest.path.as_os_str(),
    );
    let metadata = &manifest.metadata;
    value(&mut values, "CARGO_PKG_AUTHORS", metadata.authors.join(":"));
    value(&mut values, "CARGO_PKG_DESCRIPTION", &metadata.description);
    value(&mut values, "CARGO_PKG_HOMEPAGE", &metadata.homepage);
    value(&mut values, "CARGO_PKG_LICENSE", &metadata.license);
    value(
        &mut values,
        "CARGO_PKG_LICENSE_FILE",
        &metadata.license_file,
    );
    value(&mut values, "CARGO_PKG_NAME", &manifest.name);
    value(&mut values, "CARGO_PKG_README", &metadata.readme);
    value(&mut values, "CARGO_PKG_REPOSITORY", &metadata.repository);
    value(
        &mut values,
        "CARGO_PKG_RUST_VERSION",
        &metadata.rust_version,
    );
    let version = &manifest.version;
    value(&mut values, "CARGO_PKG_VERSION", &version.original);
    value(
        &mut values,
        "CARGO_PKG_VERSION_MAJOR",
        version.major.to_string(),
    );
    value(
        &mut values,
        "CARGO_PKG_VERSION_MINOR",
        version.minor.to_string(),
    );
    value(
        &mut values,
        "CARGO_PKG_VERSION_PATCH",
        version.patch.to_string(),
    );
    value(&mut values, "CARGO_PKG_VERSION_PRE", &version.pre);
    values
}

pub(crate) fn runtime_environment(
    cargo: &Path,
    manifest: &Manifest,
    library_paths: &[PathBuf],
    build_output: Option<&BuildOutput<'_>>,
) -> Result<BTreeMap<String, OsString>> {
    let mut environment = BTreeMap::new();
    if let Some(build_output) = build_output {
        value(&mut environment, "OUT_DIR", build_output.out_dir);
        for directive in &build_output.output.directives {
            if let Directive::RustcEnv {
                name,
                value: contents,
            } = directive
            {
                value(&mut environment, name, contents);
            }
        }
    }
    environment.extend(package_environment(cargo, manifest));
    let variable = dynamic_library_path_variable();
    let inherited = std::env::var_os(variable)
        .filter(|value| !value.is_empty())
        .map(|value| std::env::split_paths(&value).collect::<Vec<_>>())
        .unwrap_or_default();
    let mut paths = if inherited.starts_with(library_paths) {
        inherited.clone()
    } else {
        library_paths
            .iter()
            .cloned()
            .chain(inherited.iter().cloned())
            .collect()
    };
    if cfg!(target_os = "macos") && inherited.is_empty() {
        if let Some(home) = std::env::var_os("HOME") {
            paths.push(PathBuf::from(home).join("lib"));
        }
        paths.extend([PathBuf::from("/usr/local/lib"), PathBuf::from("/usr/lib")]);
    }
    environment.insert(
        variable.to_owned(),
        std::env::join_paths(paths).map_err(|error| {
            Error::failure(format!(
                "failed to construct runtime library search path: {error}"
            ))
        })?,
    );
    Ok(environment)
}

pub(crate) fn lint_arguments(manifest: &Manifest) -> Vec<OsString> {
    let mut lints = manifest
        .rust_lints
        .iter()
        .map(|(name, lint)| ("rust", name, lint))
        .chain(
            manifest
                .clippy_lints
                .iter()
                .map(|(name, lint)| ("clippy", name, lint)),
        )
        .chain(
            manifest
                .rustdoc_lints
                .iter()
                .map(|(name, lint)| ("rustdoc", name, lint)),
        )
        .map(|(namespace, name, lint)| {
            let flag = match lint.level.as_str() {
                "forbid" => "--forbid",
                "deny" => "--deny",
                "warn" => "--warn",
                "allow" => "--allow",
                _ => unreachable!("manifest lint level was validated"),
            };
            let option = if namespace == "rust" {
                format!("{flag}={name}")
            } else {
                format!("{flag}={namespace}::{name}")
            };
            (lint.priority, std::cmp::Reverse(name.as_str()), option)
        })
        .collect::<Vec<_>>();
    lints.sort();
    let mut arguments = lints
        .into_iter()
        .map(|(_, _, argument)| OsString::from(argument))
        .collect::<Vec<_>>();
    if let Some(lint) = manifest.rust_lints.get("unexpected_cfgs") {
        for check in &lint.check_cfg {
            arguments.push("--check-cfg".into());
            arguments.push(check.into());
        }
    }
    arguments
}

pub(crate) fn declared_features(manifest: &Manifest) -> BTreeSet<String> {
    let mut features = manifest.features.keys().cloned().collect::<BTreeSet<_>>();
    let namespaced = manifest
        .features
        .values()
        .flatten()
        .filter_map(|feature| feature.strip_prefix("dep:"))
        .collect::<BTreeSet<_>>();
    for dependency in &manifest.dependencies {
        if dependency.optional && !namespaced.contains(dependency.alias.as_str()) {
            features.insert(dependency.alias.clone());
        }
    }
    features
}

fn profile_dir<'a>(compile_kind: CompileKind, options: &'a CommandOptions<'_>) -> &'a Path {
    match compile_kind {
        CompileKind::Host => options.host_profile,
        CompileKind::Target => options.target_profile,
    }
}

fn edition_name(edition: Edition) -> &'static str {
    match edition {
        Edition::E2015 => "2015",
        Edition::E2018 => "2018",
        Edition::E2021 => "2021",
        Edition::E2024 => "2024",
    }
}

fn dynamic_library_path_variable() -> &'static str {
    if cfg!(target_os = "macos") {
        "DYLD_FALLBACK_LIBRARY_PATH"
    } else if cfg!(windows) {
        "PATH"
    } else {
        "LD_LIBRARY_PATH"
    }
}

fn value(values: &mut BTreeMap<String, OsString>, key: &str, value: impl AsRef<OsStr>) {
    values.insert(key.to_owned(), value.as_ref().to_owned());
}

fn push(arguments: &mut Vec<OsString>, value: &str) {
    arguments.push(value.into());
}

fn codegen(arguments: &mut Vec<OsString>, value: &str) {
    push(arguments, "-C");
    push(arguments, value);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Lto, Profile, Strip};
    use crate::resolver::{
        FeatureContext, PackageSourceKey, Resolution, ResolvedEdge, ResolvedPackage, ResolvedSource,
    };
    use crate::sparse::DependencyKind;
    use crate::toolchain::Toolchain;
    use crate::unit::{PlanOptions, UnitEdge, dependency_units, plan_dependency_units};
    use semver::Version;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("lorry-compile-command-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn package(&self, directory: &str, manifest: &str, build_script: bool) {
            let root = self.0.join(directory);
            fs::create_dir_all(root.join("src")).unwrap();
            fs::write(root.join("Cargo.toml"), manifest).unwrap();
            fs::write(root.join("src/lib.rs"), "pub fn library() {}\n").unwrap();
            if build_script {
                fs::write(root.join("build.rs"), "fn main() {}\n").unwrap();
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn runtime_script_environment_retains_owner_package_metadata() {
        let fixture = Fixture::new();
        fixture.package(
            "owner",
            "[package]\nname = \"owner\"\nversion = \"1.0.0\"\nedition = \"2024\"\n",
            true,
        );
        let manifest = Manifest::load_path_dependency(&fixture.0.join("owner")).unwrap();
        let output = BuildScriptOutput {
            directives: vec![
                Directive::RustcEnv {
                    name: "SCRIPT_VALUE".into(),
                    value: "generated".into(),
                },
                Directive::RustcEnv {
                    name: "CARGO_PKG_NAME".into(),
                    value: "foreign".into(),
                },
            ],
            diagnostics: Vec::new(),
            stdout: String::new(),
            stderr: String::new(),
            out_dir: crate::source_tree::Tree::scan(
                &fixture.0,
                crate::source_tree::DEFAULT_LIMITS,
                crate::source_tree::Exclusions::None,
            )
            .unwrap(),
        };
        let out_dir = fixture.0.join("output");
        let environment = runtime_environment(
            Path::new("/lorry"),
            &manifest,
            &[],
            Some(&BuildOutput {
                output: &output,
                out_dir: &out_dir,
            }),
        )
        .unwrap();
        assert_eq!(environment["OUT_DIR"], out_dir);
        assert_eq!(environment["SCRIPT_VALUE"], "generated");
        assert_eq!(environment["CARGO_PKG_NAME"], "owner");
        assert_eq!(environment["CARGO_MANIFEST_DIR"], manifest.root);
        let ordinary = runtime_environment(Path::new("/lorry"), &manifest, &[], None).unwrap();
        assert!(!ordinary.contains_key("OUT_DIR"));
        assert!(!ordinary.contains_key("SCRIPT_VALUE"));
    }

    fn toolchain() -> Toolchain {
        Toolchain {
            rustc: "/rustc".into(),
            clippy: None,
            verbose_version: "rustc 1.98.0-nightly (bc2112ed5 2026-06-18)\n\
                              binary: rustc\n\
                              commit-hash: bc2112ed56c99fa649e09ab3ab286afab3d9059a\n\
                              commit-date: 2026-06-18\n\
                              host: x86_64-unknown-linux-gnu\n\
                              release: 1.98.0-nightly\n\
                              LLVM version: 22.1.7\n"
                .to_owned(),
            release: "1.98.0-nightly".to_owned(),
            host: "x86_64-unknown-linux-gnu".to_owned(),
            compatibility: CargoCompat::V1_99,
            query_cache: None,
            environment: BTreeMap::new(),
        }
    }

    fn key(name: &str, version: &str) -> PackageKey {
        PackageKey {
            name: name.to_owned(),
            version: Version::parse(version).unwrap(),
            source: PackageSourceKey::CratesIo,
        }
    }

    fn package(
        key: PackageKey,
        compile_kind: CompileKind,
        edges: Vec<ResolvedEdge>,
    ) -> ResolvedPackage {
        ResolvedPackage {
            key,
            source: ResolvedSource::CratesIo { checksum: [0; 32] },
            local_manifest: None,
            feature_sets: BTreeMap::new(),
            compile_kinds: [compile_kind].into(),
            target_features: BTreeSet::new(),
            host_features: BTreeSet::new(),
            lock_edges: edges.clone(),
            edges,
        }
    }

    fn string_arguments(invocation: &RustcInvocation) -> Vec<String> {
        invocation
            .arguments
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn lint_priorities_apply_across_rust_and_clippy_namespaces() {
        let manifest = Manifest::parse(
            Path::new("/fixture"),
            Path::new("/fixture/Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
             [lints.rust]\nwarnings = { level = \"deny\", priority = -1 }\n\
             unused = \"warn\"\n\
             [lints.clippy]\nall = { level = \"deny\", priority = -2 }\n\
             unused = \"allow\"\nneedless_return = { level = \"allow\", priority = 1 }\n",
        )
        .unwrap();
        assert_eq!(
            lint_arguments(&manifest),
            [
                "--deny=clippy::all",
                "--deny=warnings",
                "--allow=clippy::unused",
                "--warn=unused",
                "--allow=clippy::needless_return",
            ]
            .map(OsString::from)
        );
    }

    #[test]
    fn staging_changes_only_the_compiler_unit_output() {
        let final_dir = PathBuf::from("/target/build/package/hash/build-script");
        let private_dir = PathBuf::from("/target/build/package/.hash.staging/build-script");
        let invocation = RustcInvocation {
            arguments: vec![
                OsString::from("--out-dir"),
                final_dir.as_os_str().to_owned(),
                OsString::from("--extern"),
                OsString::from("dep=/target/build/other/deps/libdep.rlib"),
            ],
            environment: BTreeMap::new(),
            current_dir: PathBuf::from("/workspace"),
            output: RustcOutput::BuildScript {
                executable: final_dir.join("build_script_build-hash"),
                unhashed_executable: final_dir.join("build-script-build"),
                dep_info: final_dir.join("build_script_build-hash.d"),
            },
        };
        let staged = invocation.with_output_directory(&private_dir).unwrap();
        assert_eq!(staged.arguments[1], private_dir.as_os_str());
        assert_eq!(staged.arguments[3], invocation.arguments[3]);
        assert_eq!(
            staged.output,
            RustcOutput::BuildScript {
                executable: private_dir.join("build_script_build-hash"),
                unhashed_executable: private_dir.join("build-script-build"),
                dep_info: private_dir.join("build_script_build-hash.d"),
            }
        );
        assert_eq!(
            invocation.arguments[1],
            final_dir.as_os_str(),
            "cache identity retains the planned published path"
        );
    }

    #[test]
    fn renders_cargo_oracle_library_and_build_script_compile_commands() {
        let fixture = Fixture::new();
        fixture.package(
            "version_check",
            "[package]\nname = \"version_check\"\nversion = \"0.9.5\"\nedition = \"2015\"\n",
            false,
        );
        fixture.package(
            "typenum",
            "[package]\nname = \"typenum\"\nversion = \"1.20.0\"\nedition = \"2018\"\n",
            false,
        );
        fixture.package(
            "generic-array",
            "[package]\nname = \"generic-array\"\nversion = \"0.14.7\"\nedition = \"2015\"\n\
             build = \"build.rs\"\n\
             [dependencies]\ntypenum = \"=1.20.0\"\n\
             [build-dependencies]\nversion_check = \"=0.9.5\"\n",
            true,
        );
        let version_check = key("version_check", "0.9.5");
        let typenum = key("typenum", "1.20.0");
        let generic_array = key("generic-array", "0.14.7");
        let resolution = Resolution {
            root_edges: Vec::new(),
            packages: vec![
                package(version_check.clone(), CompileKind::Host, Vec::new()),
                package(typenum.clone(), CompileKind::Target, Vec::new()),
                package(
                    generic_array.clone(),
                    CompileKind::Target,
                    vec![
                        ResolvedEdge {
                            dependency_index: 0,
                            alias: "typenum".to_owned(),
                            target: None,
                            kind: DependencyKind::Normal,
                            parent_compile_kind: Some(CompileKind::Target),
                            compile_kind: CompileKind::Target,
                            context: FeatureContext::Target("x86_64-unknown-linux-gnu".to_owned()),
                            package: typenum.clone(),
                        },
                        ResolvedEdge {
                            dependency_index: 1,
                            alias: "version_check".to_owned(),
                            target: None,
                            kind: DependencyKind::Build,
                            parent_compile_kind: Some(CompileKind::Target),
                            compile_kind: CompileKind::Host,
                            context: FeatureContext::Host,
                            package: version_check.clone(),
                        },
                    ],
                ),
            ],
        };
        let manifests = [
            version_check.clone(),
            typenum.clone(),
            generic_array.clone(),
        ]
        .into_iter()
        .map(|key| {
            let manifest = Manifest::load_path_dependency(&fixture.0.join(&key.name)).unwrap();
            (key, manifest)
        })
        .collect::<BTreeMap<_, _>>();
        let graph = dependency_units(&resolution, &manifests).unwrap();
        let plan = plan_dependency_units(
            &graph,
            &manifests,
            &PlanOptions {
                workspace_root: &fixture.0,
                release: true,
                panic_abort: true,
                profile: &Profile {
                    panic_abort: true,
                    lto: Lto::Fat,
                    strip: Strip::Symbols,
                    codegen_units: Some(1),
                    ..Profile::release()
                },
                rustc: &toolchain(),
                logical_target: None,
                physical_target: None,
                rustflags: &[],
            },
        )
        .unwrap();
        let host = Path::new("/target/release");
        let command_options = CommandOptions {
            cargo: Path::new("/cargo"),
            compatibility: CargoCompat::V1_99,
            workspace_root: &fixture.0,
            selected_packages: &[],
            host_profile: host,
            target_profile: host,
            host_incremental: Path::new("/incremental/host"),
            target_incremental: Path::new("/incremental/target"),
            physical_target: None,
            host_linker: None,
            target_linker: None,
            integration_binaries: None,
            integration_temp_dirs: None,
            verbose: true,
        };

        let version_key = plan
            .order
            .iter()
            .find(|key| key.package == version_check && key.kind == UnitKind::Library)
            .unwrap();
        let selected = [version_check.clone(), typenum.clone()];
        for selected_packages in [selected.as_slice(), &[]] {
            let options = CommandOptions {
                selected_packages,
                ..command_options
            };
            for (package, kind) in [
                (&version_check, UnitKind::Library),
                (&typenum, UnitKind::Library),
                (&generic_array, UnitKind::BuildScriptCompile),
            ] {
                let key = plan
                    .order
                    .iter()
                    .find(|key| &key.package == package && key.kind == kind)
                    .unwrap();
                let invocation = dependency_rustc_invocation(&plan, &manifests, key, &options)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    invocation.environment.get("CARGO_PRIMARY_PACKAGE"),
                    selected_packages
                        .contains(package)
                        .then_some(&OsString::from("1")),
                    "primary-package environment for {}",
                    package.name
                );
            }
        }
        let invocation =
            dependency_rustc_invocation(&plan, &manifests, version_key, &command_options)
                .unwrap()
                .unwrap();
        assert_eq!(
            string_arguments(&invocation),
            [
                "--crate-name",
                "version_check",
                "--edition=2015",
                manifests[&version_check]
                    .root
                    .join("src/lib.rs")
                    .to_str()
                    .unwrap(),
                "--error-format=json",
                "--json=diagnostic-rendered-ansi,artifacts,future-incompat",
                "--crate-type",
                "lib",
                "--emit=dep-info,metadata,link",
                "-C",
                "embed-bitcode=no",
                "-C",
                "debug-assertions=off",
                "--check-cfg",
                "cfg(docsrs,test)",
                "--check-cfg",
                "cfg(feature, values())",
                "-C",
                "metadata=9d0f88734f8d0ba0",
                "-C",
                "extra-filename=-a52364eda26712a9",
                "--out-dir",
                "/target/release/build/version_check/a52364eda26712a9/deps",
                "-C",
                "strip=symbols",
                "--cap-lints",
                "warn",
                "--verbose",
            ]
        );
        assert_eq!(
            invocation.environment["CARGO_CRATE_NAME"],
            OsString::from("version_check")
        );
        assert_eq!(
            invocation.environment[dynamic_library_path_variable()],
            OsString::new()
        );

        let compile_key = plan
            .order
            .iter()
            .find(|key| key.package == generic_array && key.kind == UnitKind::BuildScriptCompile)
            .unwrap();
        let invocation =
            dependency_rustc_invocation(&plan, &manifests, compile_key, &command_options)
                .unwrap()
                .unwrap();
        assert_eq!(
            string_arguments(&invocation),
            [
                "--crate-name",
                "build_script_build",
                "--edition=2015",
                manifests[&generic_array]
                    .root
                    .join("build.rs")
                    .to_str()
                    .unwrap(),
                "--error-format=json",
                "--json=diagnostic-rendered-ansi,artifacts,future-incompat",
                "--crate-type",
                "bin",
                "--emit=dep-info,link",
                "-C",
                "embed-bitcode=no",
                "-C",
                "debug-assertions=off",
                "--check-cfg",
                "cfg(docsrs,test)",
                "--check-cfg",
                "cfg(feature, values())",
                "-C",
                "metadata=c0310cdf423fd5fb",
                "-C",
                "extra-filename=-54bde9ff4b0e1354",
                "--out-dir",
                "/target/release/build/generic-array/54bde9ff4b0e1354/build-script",
                "-C",
                "strip=symbols",
                "-L",
                "dependency=/target/release/build/version_check/a52364eda26712a9/deps",
                "--extern",
                "version_check=/target/release/build/version_check/a52364eda26712a9/deps/libversion_check-a52364eda26712a9.rlib",
                "--cap-lints",
                "warn",
                "--verbose",
            ]
        );
        assert_eq!(
            invocation.output,
            RustcOutput::BuildScript {
                executable: Path::new(
                    "/target/release/build/generic-array/54bde9ff4b0e1354/build-script/build_script_build-54bde9ff4b0e1354"
                )
                .to_owned(),
                unhashed_executable: Path::new(
                    "/target/release/build/generic-array/54bde9ff4b0e1354/build-script/build-script-build"
                )
                .to_owned(),
                dep_info: Path::new(
                    "/target/release/build/generic-array/54bde9ff4b0e1354/build-script/build_script_build-54bde9ff4b0e1354.d"
                )
                .to_owned(),
            }
        );

        let run_key = plan
            .order
            .iter()
            .find(|key| key.package == generic_array && key.kind == UnitKind::BuildScriptRun)
            .unwrap();
        assert_eq!(
            unit_output_directory(&plan.units[run_key], &command_options),
            host.join("build")
                .join("generic-array")
                .join(
                    plan.units[run_key]
                        .identity
                        .extra_filename
                        .trim_start_matches('-'),
                )
                .join("build-script-execution/out")
        );
        assert!(
            dependency_rustc_invocation(&plan, &manifests, run_key, &command_options,)
                .unwrap()
                .is_none()
        );
        let library_key = plan
            .order
            .iter()
            .find(|key| key.package == generic_array && key.kind == UnitKind::Library)
            .unwrap();
        assert!(
            dependency_rustc_invocation(&plan, &manifests, library_key, &command_options,)
                .unwrap_err()
                .to_string()
                .contains("requires build-script output")
        );
        let script_out = fixture.0.join("script-out");
        fs::create_dir(&script_out).unwrap();
        let output = crate::build_script::Output {
            directives: vec![
                Directive::RustcEnv {
                    name: "GENERATED".to_owned(),
                    value: "yes".to_owned(),
                },
                Directive::RustcLinkLib("static=fixture".to_owned()),
                Directive::RustcLinkArg("-Wl,--gc-sections".to_owned()),
                Directive::RustcLinkArgFor {
                    target: LinkArgTarget::Bins,
                    value: "-Wl,--bins-only".to_owned(),
                },
                Directive::RustcLinkArg("-Wl,--as-needed".to_owned()),
                Directive::RustcCfg("generated_cfg".to_owned()),
                Directive::RustcLinkSearch {
                    kind: Some("native".to_owned()),
                    path: script_out.clone(),
                },
                Directive::RustcCheckCfg("cfg(generated_cfg)".to_owned()),
            ],
            diagnostics: Vec::new(),
            stdout: String::new(),
            stderr: String::new(),
            out_dir: crate::source_tree::Tree {
                entries: Vec::new(),
                file_count: 0,
                directory_count: 0,
                total_bytes: 0,
                sha256: [0; 32],
            },
        };
        let invocation = dependency_rustc_invocation_with_build_output(
            &plan,
            &manifests,
            library_key,
            &command_options,
            Some(BuildOutput {
                output: &output,
                out_dir: &script_out,
            }),
            &[],
        )
        .unwrap()
        .unwrap();
        let arguments = string_arguments(&invocation);
        assert!(arguments.ends_with(&[
            "-L".to_owned(),
            format!("native={}", script_out.display()),
            "-l".to_owned(),
            "static=fixture".to_owned(),
            "-C".to_owned(),
            "link-arg=-Wl,--gc-sections".to_owned(),
            "-C".to_owned(),
            "link-arg=-Wl,--as-needed".to_owned(),
            "--cfg".to_owned(),
            "generated_cfg".to_owned(),
            "--check-cfg".to_owned(),
            "cfg(generated_cfg)".to_owned(),
            "--verbose".to_owned(),
        ]));
        assert_eq!(invocation.environment["OUT_DIR"], script_out);
        assert_eq!(invocation.environment["GENERATED"], "yes");

        // Linkable dependencies' link search paths follow the unit's own; their
        // libraries and other link arguments stay with them.
        let dependency_out = fixture.0.join("dependency-out");
        fs::create_dir(&dependency_out).unwrap();
        let dependency_output = crate::build_script::Output {
            directives: vec![
                Directive::RustcLinkSearch {
                    kind: Some("native".to_owned()),
                    path: dependency_out.clone(),
                },
                Directive::RustcLinkLib("static:-bundle=dependency".to_owned()),
                Directive::RustcLinkArg("-Wl,--dependency-only".to_owned()),
            ],
            ..output.clone()
        };
        let invocation = dependency_rustc_invocation_with_build_output(
            &plan,
            &manifests,
            library_key,
            &command_options,
            Some(BuildOutput {
                output: &output,
                out_dir: &script_out,
            }),
            &[BuildOutput {
                output: &dependency_output,
                out_dir: &dependency_out,
            }],
        )
        .unwrap()
        .unwrap();
        let linked_arguments = string_arguments(&invocation);
        let own = format!("native={}", script_out.display());
        let start = linked_arguments
            .iter()
            .position(|argument| *argument == own)
            .unwrap();
        assert_eq!(
            linked_arguments[start + 1..start + 3],
            [
                "-L".to_owned(),
                format!("native={}", dependency_out.display())
            ]
        );
        assert_eq!(linked_arguments.len(), arguments.len() + 2);
        assert!(
            !linked_arguments
                .iter()
                .any(|argument| argument.contains("dependency-only")
                    || argument.contains("static:-bundle=dependency"))
        );

        // `rustc-link-arg-*` arguments reach only the targets they name.
        let manifest = &manifests[&generic_array];
        let unit = |kind, target: Option<&str>| UnitKey {
            kind,
            target: target.map(str::to_owned),
            ..library_key.clone()
        };
        let applies = |target, key: &UnitKey| link_arg_applies(&target, key, manifest);
        let binary = unit(UnitKind::Binary, Some("tool"));
        assert!(applies(LinkArgTarget::Bins, &binary));
        assert!(applies(LinkArgTarget::Bin("tool".to_owned()), &binary));
        assert!(!applies(LinkArgTarget::Bin("other".to_owned()), &binary));
        assert!(applies(
            LinkArgTarget::Bins,
            &unit(UnitKind::BinaryHarness, Some("tool"))
        ));
        assert!(!applies(LinkArgTarget::Tests, &binary));
        assert!(applies(
            LinkArgTarget::Tests,
            &unit(UnitKind::IntegrationHarness, Some("it"))
        ));
        assert!(applies(
            LinkArgTarget::Benches,
            &unit(UnitKind::Bench, Some("speed"))
        ));
        assert!(!applies(LinkArgTarget::Cdylib, library_key));
        let mut cdylib = manifest.clone();
        cdylib.library.as_mut().unwrap().crate_types = vec!["cdylib".to_owned()];
        assert!(link_arg_applies(
            &LinkArgTarget::Cdylib,
            library_key,
            &cdylib
        ));
        assert!(!link_arg_applies(
            &LinkArgTarget::Cdylib,
            &unit(UnitKind::LibraryHarness, None),
            &cdylib
        ));

        let mut transitive_plan = plan.clone();
        let typenum_key = transitive_plan
            .order
            .iter()
            .find(|key| key.package == typenum && key.kind == UnitKind::Library)
            .unwrap()
            .clone();
        transitive_plan
            .units
            .get_mut(&typenum_key)
            .unwrap()
            .unit
            .dependencies
            .insert(UnitEdge {
                unit: version_key.clone(),
                kind: UnitEdgeKind::RustDependency,
                alias: Some("version_check".to_owned()),
            });
        let invocation = dependency_rustc_invocation_with_build_output(
            &transitive_plan,
            &manifests,
            library_key,
            &command_options,
            Some(BuildOutput {
                output: &output,
                out_dir: &script_out,
            }),
            &[],
        )
        .unwrap()
        .unwrap();
        let arguments = string_arguments(&invocation);
        let version_directory =
            unit_output_directory(&transitive_plan.units[version_key], &command_options);
        let typenum_directory =
            unit_output_directory(&transitive_plan.units[&typenum_key], &command_options);
        let own_directory =
            unit_output_directory(&transitive_plan.units[library_key], &command_options);
        let search_paths = arguments
            .windows(2)
            .filter(|arguments| arguments[0] == "-L")
            .map(|arguments| arguments[1].clone())
            .filter(|argument| argument.starts_with("dependency="))
            .collect::<Vec<_>>();
        assert_eq!(
            search_paths,
            [
                format!("dependency={}", typenum_directory.display()),
                format!("dependency={}", version_directory.display()),
            ]
        );
        assert!(!search_paths.contains(&format!("dependency={}", own_directory.display())));
        assert!(arguments.iter().any(|argument| {
            argument.starts_with("typenum=")
                && argument.contains(&typenum_directory.display().to_string())
        }));

        // version_check is indirect through typenum. Adding a direct edge
        // visits it first, but it must still appear exactly once in -L.
        for shared in [false, true] {
            if shared {
                transitive_plan
                    .units
                    .get_mut(library_key)
                    .unwrap()
                    .unit
                    .dependencies
                    .insert(UnitEdge {
                        unit: version_key.clone(),
                        kind: UnitEdgeKind::RustDependency,
                        alias: Some("version_check".to_owned()),
                    });
            }
            let mut args = Vec::new();
            let directories = dependency_arguments(
                &mut args,
                &transitive_plan,
                &manifests,
                &transitive_plan.units[library_key],
                &CommandOptions {
                    compatibility: CargoCompat::V1_100,
                    ..command_options
                },
            )
            .unwrap();
            assert_eq!(directories.len(), 2);
            assert_eq!(args[0], "-L");
            assert_eq!(
                args[1],
                OsString::from(format!("dependency={}", version_directory.display()))
            );
            assert_eq!(args.iter().filter(|arg| *arg == "-L").count(), 1);
            assert!(
                args.iter()
                    .any(|arg| arg.to_string_lossy().starts_with("typenum="))
            );
            assert_eq!(
                args.iter()
                    .any(|arg| arg.to_string_lossy().starts_with("version_check=")),
                shared
            );
        }

        let cross_flags = vec!["--cfg=cross_oracle".to_owned()];
        let cross_plan = plan_dependency_units(
            &graph,
            &manifests,
            &PlanOptions {
                workspace_root: &fixture.0,
                release: true,
                panic_abort: true,
                profile: &Profile {
                    panic_abort: true,
                    lto: Lto::Fat,
                    strip: Strip::Symbols,
                    codegen_units: Some(1),
                    ..Profile::release()
                },
                rustc: &toolchain(),
                logical_target: Some("x86_64-unknown-motor"),
                physical_target: Some("x86_64-unknown-motor"),
                rustflags: &cross_flags,
            },
        )
        .unwrap();
        let cross_options = CommandOptions {
            cargo: Path::new("/cargo"),
            compatibility: CargoCompat::V1_99,
            workspace_root: &fixture.0,
            selected_packages: &[],
            host_profile: Path::new("/target/release"),
            target_profile: Path::new("/target/x86_64-unknown-motor/release"),
            host_incremental: Path::new("/incremental/host"),
            target_incremental: Path::new("/incremental/motor"),
            physical_target: Some("x86_64-unknown-motor"),
            host_linker: Some(Path::new("/host-cc")),
            target_linker: Some(Path::new("/target-cc")),
            integration_binaries: None,
            integration_temp_dirs: None,
            verbose: true,
        };
        let target_key = cross_plan
            .order
            .iter()
            .find(|key| key.package == typenum && key.kind == UnitKind::Library)
            .unwrap();
        let target = string_arguments(
            &dependency_rustc_invocation(&cross_plan, &manifests, target_key, &cross_options)
                .unwrap()
                .unwrap(),
        );
        assert!(
            target
                .windows(2)
                .any(|args| args == ["--target", "x86_64-unknown-motor"])
        );
        assert!(
            target
                .windows(2)
                .any(|args| args == ["-C", "linker=/target-cc"])
        );
        let host_search =
            unit_directory(&cross_plan.units[target_key], cross_options.host_profile).join("deps");
        assert!(target.windows(2).any(|args| {
            args[0] == "-L" && args[1] == format!("dependency={}", host_search.display())
        }));
        assert!(target.contains(&"--cfg=cross_oracle".to_owned()));

        let host_key = cross_plan
            .order
            .iter()
            .find(|key| key.package == version_check && key.kind == UnitKind::Library)
            .unwrap();
        let host = string_arguments(
            &dependency_rustc_invocation(&cross_plan, &manifests, host_key, &cross_options)
                .unwrap()
                .unwrap(),
        );
        assert!(!host.contains(&"--target".to_owned()));
        assert!(!host.contains(&"--cfg=cross_oracle".to_owned()));
        assert!(
            host.windows(2)
                .any(|args| args == ["-C", "linker=/host-cc"])
        );

        let remap = crate::unit::SourceRemap::registry(
            &fixture.0,
            &[1; 32],
            &manifests[&version_check].root,
        )
        .unwrap();
        let expected_remap = remap.rustc_argument().into_string().unwrap();
        let mut remapped_plan = plan.clone();
        remapped_plan
            .units
            .get_mut(version_key)
            .unwrap()
            .source_remap = Some(remap);
        let remapped =
            dependency_rustc_invocation(&remapped_plan, &manifests, version_key, &command_options)
                .unwrap()
                .unwrap();
        let arguments = string_arguments(&remapped);
        assert!(
            arguments
                .windows(2)
                .any(|arguments| { arguments == ["--remap-path-prefix", expected_remap.as_str()] })
        );
        assert_eq!(remapped.current_dir, fixture.0);
        assert_eq!(
            remapped.environment["CARGO_MANIFEST_DIR"],
            manifests[&version_check].root
        );
    }

    #[test]
    fn proc_macro_extern_path_matches_its_declared_output() {
        let fixture = Fixture::new();
        fixture.package(
            "helper",
            "[package]\nname = \"helper\"\nversion = \"1.0.0\"\nedition = \"2024\"\n",
            false,
        );
        fixture.package(
            "derive",
            "[package]\nname = \"derive\"\nversion = \"1.0.0\"\nedition = \"2024\"\n\
             [lib]\nproc-macro = true\n[dependencies]\nhelper = \"=1.0.0\"\n",
            false,
        );
        fixture.package(
            "consumer",
            "[package]\nname = \"consumer\"\nversion = \"1.0.0\"\nedition = \"2024\"\n\
             [dependencies]\nderive = \"=1.0.0\"\n",
            false,
        );
        let helper = key("helper", "1.0.0");
        let derive = key("derive", "1.0.0");
        let consumer = key("consumer", "1.0.0");
        let resolution = Resolution {
            root_edges: Vec::new(),
            packages: vec![
                package(helper.clone(), CompileKind::Host, Vec::new()),
                package(
                    derive.clone(),
                    CompileKind::Host,
                    vec![ResolvedEdge {
                        dependency_index: 0,
                        alias: "helper".to_owned(),
                        target: None,
                        kind: DependencyKind::Normal,
                        parent_compile_kind: Some(CompileKind::Host),
                        compile_kind: CompileKind::Host,
                        context: FeatureContext::Host,
                        package: helper.clone(),
                    }],
                ),
                package(
                    consumer.clone(),
                    CompileKind::Target,
                    vec![ResolvedEdge {
                        dependency_index: 0,
                        alias: "derive".to_owned(),
                        target: None,
                        kind: DependencyKind::Normal,
                        parent_compile_kind: Some(CompileKind::Target),
                        compile_kind: CompileKind::Host,
                        context: FeatureContext::Host,
                        package: derive.clone(),
                    }],
                ),
            ],
        };
        let manifests = [helper, derive.clone(), consumer.clone()]
            .into_iter()
            .map(|key| {
                let manifest = Manifest::load_path_dependency(&fixture.0.join(&key.name)).unwrap();
                (key, manifest)
            })
            .collect::<BTreeMap<_, _>>();
        let graph = dependency_units(&resolution, &manifests).unwrap();
        let plan = plan_dependency_units(
            &graph,
            &manifests,
            &PlanOptions {
                workspace_root: &fixture.0,
                release: false,
                panic_abort: false,
                profile: &Profile::default(),
                rustc: &toolchain(),
                logical_target: Some("x86_64-unknown-motor"),
                physical_target: Some("x86_64-unknown-motor"),
                rustflags: &[],
            },
        )
        .unwrap();
        let options = CommandOptions {
            cargo: Path::new("/cargo"),
            compatibility: CargoCompat::V1_99,
            workspace_root: &fixture.0,
            selected_packages: &[],
            host_profile: Path::new("/target/debug/.host"),
            target_profile: Path::new("/target/debug"),
            host_incremental: Path::new("/incremental/host"),
            target_incremental: Path::new("/incremental/motor"),
            physical_target: Some("x86_64-unknown-motor"),
            host_linker: None,
            target_linker: None,
            integration_binaries: None,
            integration_temp_dirs: None,
            verbose: false,
        };
        let derive_key = plan
            .order
            .iter()
            .find(|key| key.package == derive && key.kind == UnitKind::ProcMacro)
            .unwrap();
        let derive_output = dependency_rustc_invocation(&plan, &manifests, derive_key, &options)
            .unwrap()
            .unwrap()
            .output;
        let RustcOutput::ProcMacro {
            dynamic_library, ..
        } = derive_output
        else {
            panic!("derive unit did not declare a proc-macro output");
        };
        let consumer_key = plan
            .order
            .iter()
            .find(|key| key.package == consumer && key.kind == UnitKind::Library)
            .unwrap();
        for compatibility in [CargoCompat::V1_99, CargoCompat::V1_100, CargoCompat::V1_101] {
            let options = CommandOptions {
                compatibility,
                ..options
            };
            let unit = &plan.units[consumer_key];
            let directories = dependency_directories(&plan, unit, &options).unwrap();
            assert_eq!(directories.len(), 2, "the loader still needs helper");
            let invocation = dependency_rustc_invocation(&plan, &manifests, consumer_key, &options)
                .unwrap()
                .unwrap();
            let args = string_arguments(&invocation);
            assert!(args.contains(&format!("derive={}", dynamic_library.display())));
            assert_eq!(
                args.iter()
                    .any(|arg| arg.ends_with(",unused-externs-silent")),
                compatibility != CargoCompat::V1_99
            );
            assert_eq!(
                args.iter()
                    .any(|arg| arg == "--force-warn=unused_crate_dependencies"),
                compatibility != CargoCompat::V1_99
            );
            let mut expected = Vec::new();
            if compatibility == CargoCompat::V1_99 {
                expected.push(format!(
                    "dependency={}",
                    dynamic_library.parent().unwrap().display()
                ));
            }
            let host = unit_directory(unit, options.host_profile).join("deps");
            expected.push(format!("dependency={}", host.display()));
            let search = args
                .into_iter()
                .filter(|arg| arg.starts_with("dependency="))
                .collect::<Vec<_>>();
            assert_eq!(search, expected);
        }
    }
}
