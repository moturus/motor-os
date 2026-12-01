use crate::invalid;
use moto_sdk::async_fs::{AccessPermissions, RolePermissions, perms_monotonic, validate_filename};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io;

pub const MANIFEST: &str = "package.toml";
pub const HOOK: &str = "install";
pub const MAX_FILES: usize = 100_000;
pub const MAX_MANIFEST: usize = 16 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub install: bool,
    #[serde(default)]
    pub files: Vec<InstalledFile>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledFile {
    pub destination: String,
    pub mode: String,
}

/// Validate the original spelling before any Path or filesystem normalization.
pub fn check_path(name: &str) -> io::Result<()> {
    if name.len() > 1023 || name.contains('\0') {
        return Err(invalid(format!("invalid package path {name:?}")));
    }
    for part in name.split('/') {
        if part.is_empty() || part == "." || validate_filename(part).is_err() {
            return Err(invalid(format!("invalid package path {name:?}")));
        }
    }
    Ok(())
}

pub fn permissions(mode: &str) -> io::Result<RolePermissions> {
    use AccessPermissions::*;
    let triplet = |s: &[u8]| match s {
        b"rwx" => Ok(Rwx),
        b"r-x" => Ok(Rx),
        b"rw-" => Ok(Rw),
        b"r--" => Ok(R),
        b"---" => Ok(None),
        _ => Err(invalid(format!("invalid Motor FS mode {mode:?}"))),
    };
    let bytes = mode.as_bytes();
    if bytes.len() == 9 {
        let perms = RolePermissions::new(
            triplet(&bytes[..3])?,
            triplet(&bytes[3..6])?,
            triplet(&bytes[6..])?,
        );
        if perms_monotonic(perms) {
            return Ok(perms);
        }
    }
    Err(invalid(format!("invalid Motor FS mode {mode:?}")))
}

impl Manifest {
    pub fn validate(&self) -> io::Result<()> {
        if self.version != "1" || self.files.len() > MAX_FILES {
            return Err(invalid("unsupported package version or too many files"));
        }
        let mut names = BTreeSet::from([MANIFEST, HOOK]);
        for file in &self.files {
            let name = file.destination.strip_prefix('/').ok_or_else(|| {
                invalid(format!(
                    "expected absolute destination: {:?}",
                    file.destination
                ))
            })?;
            check_path(name)?;
            permissions(&file.mode)?;
            if !names.insert(name) {
                return Err(invalid(format!(
                    "duplicate or reserved destination: {name}"
                )));
            }
        }
        for name in &names {
            for (index, _) in name.match_indices('/') {
                if names.contains(&name[..index]) {
                    return Err(invalid(format!("file used as directory: {name}")));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_checks_expanded_destinations_and_motor_modes() {
        let manifest = |dest: &str, mode: &str| Manifest {
            version: "1".into(),
            install: false,
            files: ["/user/bin/app", dest]
                .map(|name| InstalledFile {
                    destination: name.into(),
                    mode: mode.into(),
                })
                .into(),
        };
        assert!(manifest("/none/data", "rwxrw-rw-").validate().is_ok());
        for name in [
            "/install/x",
            "/package.toml",
            "/user/bin/app",
            "/user/bin",
            "/a//b",
            "/a/../b",
            "/a/ b",
            "relative",
        ] {
            assert!(manifest(name, "rwxr-x---").validate().is_err(), "{name}");
        }
        assert!(manifest("/none/data", "r--rwx---").validate().is_err());
    }
}
