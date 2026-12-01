use crate::format::MAX_MANIFEST;
use crate::invalid;

use serde::Deserialize;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub version: String,
    pub install: Option<Source>,
    #[serde(default)]
    pub files: Vec<FileSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSpec {
    pub source: Source,
    pub destination: String,
    pub mode: String,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Source {
    Local {
        local: PathBuf,
    },
    #[cfg(feature = "git")]
    Git(GitSpec),
}

#[cfg(feature = "git")]
pub use git::{GitSpec, Revision};

#[cfg(feature = "git")]
mod git {
    use super::*;
    use crate::format::check_path;
    use gix_hash::ObjectId;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct GitSpec {
        pub git: String,
        pub branch: Option<String>,
        pub commit: Option<String>,
        pub tag: Option<String>,
        pub path: Option<String>,
    }

    #[derive(Clone, Ord, PartialOrd, Eq, PartialEq)]
    pub enum Revision {
        Head,
        Branch(String),
        Commit(ObjectId),
        Tag(String),
    }

    impl GitSpec {
        pub fn revision(&self) -> io::Result<Revision> {
            if let Some(path) = &self.path {
                check_path(path)?;
            }
            match (&self.commit, &self.tag, &self.branch) {
                (Some(_), Some(_), _) => Err(invalid("choose one Git commit or tag")),
                (Some(id), _, _) => ObjectId::from_hex(id.as_bytes())
                    .map(Revision::Commit)
                    .map_err(|_| invalid(format!("invalid Git commit {id:?}"))),
                (_, Some(tag), _) => Ok(Revision::Tag(tag.clone())),
                (_, _, Some(branch)) => Ok(Revision::Branch(branch.clone())),
                _ => Ok(Revision::Head),
            }
        }
    }
}

pub fn read(path: &Path) -> io::Result<Spec> {
    let mut text = String::new();
    File::open(path)?
        .take(MAX_MANIFEST as u64 + 1)
        .read_to_string(&mut text)?;
    if text.len() > MAX_MANIFEST {
        return Err(invalid("package spec is too large"));
    }
    let spec: Spec =
        toml::from_str(&text).map_err(|e| invalid(format!("{}: {e}", path.display())))?;
    if spec.version != "1" {
        return Err(invalid("unsupported package spec version"));
    }
    Ok(spec)
}
