use moto_sdk::async_fs::{AccessPermissions, RolePermissions};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileClass {
    Regular,
    Script,
    Elf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageEntryKind {
    Directory,
    File(FileClass),
}

#[derive(Debug)]
pub struct ImageEntry {
    pub path: PathBuf,
    pub kind: ImageEntryKind,
}

#[derive(Clone, Copy, Debug)]
struct PermissionProfile {
    directory: RolePermissions,
    file: RolePermissions,
    script: RolePermissions,
    elf: RolePermissions,
}

impl PermissionProfile {
    fn file(self, class: FileClass) -> RolePermissions {
        match class {
            FileClass::Regular => self.file,
            FileClass::Script => self.script,
            FileClass::Elf => self.elf,
        }
    }
}

#[derive(Debug)]
struct TreeRule {
    path: PathBuf,
    profile: PermissionProfile,
}

#[derive(Debug)]
pub struct PermissionPolicy {
    source: PathBuf,
    default: PermissionProfile,
    trees: Vec<TreeRule>,
    entries: BTreeMap<PathBuf, RolePermissions>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    default: RawProfile,
    trees: Vec<RawTreeRule>,
    entries: Vec<RawEntryRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    directory: String,
    file: String,
    script: String,
    elf: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTreeRule {
    path: String,
    directory: String,
    file: String,
    script: String,
    elf: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntryRule {
    path: String,
    mode: String,
}

impl PermissionPolicy {
    pub fn load(config_path: &Path, reference: &str) -> Result<Self, String> {
        let parent = config_path.parent().unwrap_or_else(|| Path::new("."));
        let policy_path = parent.join(reference);
        let contents = fs::read_to_string(&policy_path).map_err(|error| {
            format!(
                "image config '{}': cannot read permission policy '{}': {error}",
                config_path.display(),
                policy_path.display()
            )
        })?;
        Self::parse(&contents, policy_path)
            .map_err(|error| format!("image config '{}': {error}", config_path.display()))
    }

    /// The policy of the shipped images, which offline edits apply.
    pub(crate) fn builtin() -> Result<Self, String> {
        Self::parse(
            include_str!("../motor-os-permissions.yaml"),
            PathBuf::from("motor-os-permissions.yaml"),
        )
    }

    fn parse(contents: &str, source: PathBuf) -> Result<Self, String> {
        let raw: RawPolicy = serde_yaml::from_str(contents)
            .map_err(|error| format!("permission policy '{}': {error}", source.display()))?;
        let default = parse_profile(&raw.default, "default", &source)?;

        let mut tree_paths = BTreeSet::new();
        let mut trees = Vec::with_capacity(raw.trees.len());
        for rule in raw.trees {
            let path = parse_path(&rule.path, "tree", &source)?;
            if !tree_paths.insert(path.clone()) {
                return Err(format!(
                    "permission policy '{}': duplicate tree '{}'",
                    source.display(),
                    path.display()
                ));
            }
            let profile = parse_profile(
                &RawProfile {
                    directory: rule.directory,
                    file: rule.file,
                    script: rule.script,
                    elf: rule.elf,
                },
                &format!("tree '{}'", path.display()),
                &source,
            )?;
            for mode in [profile.directory, profile.file, profile.script, profile.elf] {
                validate_path_mode(&path, mode).map_err(|reason| {
                    format!(
                        "permission policy '{}': tree '{}' mode '{}': {reason}",
                        source.display(),
                        path.display(),
                        mode_string(mode)
                    )
                })?;
            }
            trees.push(TreeRule { path, profile });
        }

        let mut entries = BTreeMap::new();
        for rule in raw.entries {
            let path = parse_path(&rule.path, "entry", &source)?;
            let mode = parse_mode(&rule.mode, &format!("entry '{}'", path.display()), &source)?;
            validate_path_mode(&path, mode).map_err(|reason| {
                format!(
                    "permission policy '{}': entry '{}' mode '{}': {reason}",
                    source.display(),
                    path.display(),
                    mode_string(mode)
                )
            })?;
            if entries.insert(path.clone(), mode).is_some() {
                return Err(format!(
                    "permission policy '{}': duplicate entry '{}'",
                    source.display(),
                    path.display()
                ));
            }
        }

        Ok(Self {
            source,
            default,
            trees,
            entries,
        })
    }

    pub fn directory_permissions(&self, path: &Path) -> RolePermissions {
        self.entries
            .get(path)
            .copied()
            .unwrap_or_else(|| self.profile(path).directory)
    }

    pub fn file_permissions(&self, path: &Path, class: FileClass) -> RolePermissions {
        self.entries
            .get(path)
            .copied()
            .unwrap_or_else(|| self.profile(path).file(class))
    }

    pub fn validate_image(&self, image_entries: &[ImageEntry]) -> Result<(), String> {
        let mut entries = BTreeMap::new();
        for entry in image_entries {
            if let Some(previous) = entries.insert(entry.path.clone(), entry.kind) {
                if previous != entry.kind {
                    return Err(format!(
                        "permission policy '{}': image path '{}' is both a file and a directory",
                        self.source.display(),
                        entry.path.display()
                    ));
                }
            }
        }

        for path in self.entries.keys() {
            if !entries.contains_key(path) {
                return Err(format!(
                    "permission policy '{}': exact entry '{}' does not exist in the image",
                    self.source.display(),
                    path.display()
                ));
            }
        }

        for (path, kind) in entries {
            let mode = match kind {
                ImageEntryKind::Directory => self.directory_permissions(&path),
                ImageEntryKind::File(class) => self.file_permissions(&path, class),
            };
            validate_entry_mode(kind, mode)
                .and_then(|()| validate_path_mode(&path, mode))
                .map_err(|reason| {
                    format!(
                        "permission policy '{}': '{}' resolves to '{}': {reason}",
                        self.source.display(),
                        path.display(),
                        mode_string(mode)
                    )
                })?;

            if path.starts_with("/system/logs")
                && matches!(
                    kind,
                    ImageEntryKind::File(FileClass::Script | FileClass::Elf)
                )
            {
                return Err(format!(
                    "permission policy '{}': executable '{}' may not be shipped under /system/logs",
                    self.source.display(),
                    path.display()
                ));
            }
        }
        Ok(())
    }

    fn profile(&self, path: &Path) -> PermissionProfile {
        let mut result = self.default;
        let mut depth = 0;
        for rule in &self.trees {
            let rule_depth = rule.path.components().count();
            if rule_depth > depth && path.starts_with(&rule.path) {
                result = rule.profile;
                depth = rule_depth;
            }
        }
        result
    }
}

pub fn classify_source(source: &Path) -> Result<FileClass, String> {
    let metadata = fs::metadata(source).map_err(|error| {
        format!(
            "cannot read metadata for source '{}': {error}",
            source.display()
        )
    })?;
    if metadata.permissions().mode() & 0o111 == 0 {
        return Ok(FileClass::Regular);
    }

    let mut file = File::open(source).map_err(|error| {
        format!(
            "cannot open executable source '{}': {error}",
            source.display()
        )
    })?;
    let mut prefix = [0_u8; 64];
    let length = file.read(&mut prefix).map_err(|error| {
        format!(
            "cannot read executable source '{}': {error}",
            source.display()
        )
    })?;
    let prefix = &prefix[..length];
    if prefix.starts_with(b"#!") {
        return Ok(FileClass::Script);
    }
    if is_executable_elf(prefix) {
        return Ok(FileClass::Elf);
    }
    Err(format!(
        "host-executable source '{}' is neither a shebang script nor an ET_EXEC/ET_DYN ELF",
        source.display()
    ))
}

fn is_executable_elf(prefix: &[u8]) -> bool {
    if prefix.len() < 18
        || &prefix[..4] != b"\x7fELF"
        || !matches!(prefix[4], 1 | 2)
        || !matches!(prefix[5], 1 | 2)
        || prefix[6] != 1
    {
        return false;
    }
    let elf_type = match prefix[5] {
        1 => u16::from_le_bytes([prefix[16], prefix[17]]),
        2 => u16::from_be_bytes([prefix[16], prefix[17]]),
        _ => unreachable!(),
    };
    matches!(elf_type, 2 | 3)
}

fn parse_profile(
    raw: &RawProfile,
    context: &str,
    source: &Path,
) -> Result<PermissionProfile, String> {
    let profile = PermissionProfile {
        directory: parse_mode(&raw.directory, &format!("{context} directory"), source)?,
        file: parse_mode(&raw.file, &format!("{context} file"), source)?,
        script: parse_mode(&raw.script, &format!("{context} script"), source)?,
        elf: parse_mode(&raw.elf, &format!("{context} elf"), source)?,
    };
    for (kind, mode) in [
        (ImageEntryKind::Directory, profile.directory),
        (ImageEntryKind::File(FileClass::Regular), profile.file),
        (ImageEntryKind::File(FileClass::Script), profile.script),
        (ImageEntryKind::File(FileClass::Elf), profile.elf),
    ] {
        validate_entry_mode(kind, mode).map_err(|reason| {
            format!(
                "permission policy '{}': {context} mode '{}': {reason}",
                source.display(),
                mode_string(mode)
            )
        })?;
    }
    Ok(profile)
}

fn parse_mode(value: &str, context: &str, source: &Path) -> Result<RolePermissions, String> {
    super::chmod::parse_mode(value).ok_or_else(|| {
        format!(
            "permission policy '{}': invalid {context} mode '{value}'",
            source.display()
        )
    })
}

fn parse_path(value: &str, kind: &str, source: &Path) -> Result<PathBuf, String> {
    if !normalized_absolute_path(value) {
        return Err(format!(
            "permission policy '{}': {kind} path '{value}' must be normalized and absolute",
            source.display()
        ));
    }
    Ok(PathBuf::from(value))
}

pub(crate) fn normalized_absolute_path(value: &str) -> bool {
    value == "/"
        || (value.starts_with('/')
            && !value.ends_with('/')
            && value[1..]
                .split('/')
                .all(|component| !component.is_empty() && !matches!(component, "." | "..")))
}

pub(crate) fn validate_entry_mode(
    kind: ImageEntryKind,
    mode: RolePermissions,
) -> Result<(), &'static str> {
    match kind {
        ImageEntryKind::Directory if mode.system != AccessPermissions::Rwx => {
            Err("directory modes must grant System rwx")
        }
        ImageEntryKind::File(FileClass::Regular)
            if mode.interactive.can_execute() || mode.none.can_execute() =>
        {
            Err("regular-file modes may grant execute to System alone")
        }
        ImageEntryKind::File(FileClass::Script) if !mode.system.can_execute() => {
            Err("script modes must grant System execute")
        }
        ImageEntryKind::File(FileClass::Elf)
            if !mode.system.can_execute()
                || [mode.system, mode.interactive, mode.none]
                    .into_iter()
                    .any(AccessPermissions::can_write) =>
        {
            Err("ELF modes must grant System execute and deny write to every role")
        }
        _ => Ok(()),
    }
}

pub(crate) fn validate_path_mode(path: &Path, mode: RolePermissions) -> Result<(), &'static str> {
    if (path.starts_with("/system") || path.starts_with("/user")) && mode.none.can_write() {
        Err("paths under /system and /user must deny None write access")
    } else {
        Ok(())
    }
}

pub fn mode_string(mode: RolePermissions) -> String {
    fn access(value: AccessPermissions) -> &'static str {
        match value {
            AccessPermissions::Rwx => "rwx",
            AccessPermissions::Rx => "r-x",
            AccessPermissions::Rw => "rw-",
            AccessPermissions::R => "r--",
            AccessPermissions::None => "---",
        }
    }
    format!(
        "{}{}{}",
        access(mode.system),
        access(mode.interactive),
        access(mode.none)
    )
}
