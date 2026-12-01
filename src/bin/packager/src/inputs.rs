use crate::archive::MAX_INNER;
use crate::format::{MAX_FILES, check_path};
use crate::invalid;
use crate::spec::Source;
use crate::temp::{Scratch, output_path};
use motor_os_tar::archive::Writer;
#[cfg(feature = "git")]
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[cfg(feature = "git")]
mod git;

/// File identity catches hard links to excluded inputs as well as path aliases.
#[cfg(unix)]
type FileId = (u64, u64);
#[cfg(target_os = "motor")]
type FileId = moto_sdk::io::fs::EntryId;

fn identity(file: &File) -> io::Result<FileId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(target_os = "motor")]
    crate::motor::file_id(file)
}

pub enum Input {
    Local(PathBuf, FileId),
    #[cfg(feature = "git")]
    Git(git::Blob),
}

pub(crate) fn check_key_output(key: &Path, out: &Path) -> io::Result<()> {
    match File::open(out) {
        Ok(file) if identity(&file)? == identity(&File::open(key)?)? => {
            Err(invalid("output would overwrite the signing key"))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

impl Input {
    pub fn append(&self, tar: &mut Writer<&mut dyn Write>, name: &str) -> io::Result<()> {
        match self {
            Input::Local(path, expected) => {
                let file = File::open(path)?;
                if identity(&file)? != *expected {
                    return Err(invalid(format!("input changed: {}", path.display())));
                }
                let size = file.metadata()?.len();
                if size > MAX_INNER {
                    return Err(invalid("source file exceeds payload limit"));
                }
                tar.append_file(name, false, size, file)
            }
            #[cfg(feature = "git")]
            Input::Git(blob) => blob.append(tar, name),
        }
    }
}

pub struct Inputs<'a> {
    base: &'a Path,
    scratch: &'a Scratch,
    excluded: Vec<PathBuf>,
    excluded_ids: Vec<FileId>,
    #[cfg(feature = "git")]
    repos: BTreeMap<String, git::Repository>,
}

impl<'a> Inputs<'a> {
    pub fn new(
        base: &'a Path,
        scratch: &'a Scratch,
        out: &Path,
        key: Option<&Path>,
    ) -> io::Result<Self> {
        let mut excluded = vec![output_path(out)?];
        if let Some(key) = key {
            excluded.push(fs::canonicalize(key)?);
        }
        let mut excluded_ids = Vec::new();
        for (i, path) in excluded.iter().enumerate() {
            match File::open(path) {
                Ok(f) => excluded_ids.push(identity(&f)?),
                Err(e) if i == 0 && e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        if excluded_ids.len() == 2 && excluded_ids[0] == excluded_ids[1] {
            return Err(invalid("output would overwrite the signing key"));
        }
        Ok(Self {
            base,
            scratch,
            excluded,
            excluded_ids,
            #[cfg(feature = "git")]
            repos: BTreeMap::new(),
        })
    }

    pub fn expand(&mut self, source: &Source) -> io::Result<Vec<(String, Input)>> {
        match source {
            Source::Local { local } => self.local(local),
            #[cfg(feature = "git")]
            Source::Git(git) => self.git(git),
        }
    }

    fn local(&self, name: &Path) -> io::Result<Vec<(String, Input)>> {
        let start = self.base.join(name);
        for p in start.ancestors().filter(|p| !p.as_os_str().is_empty()) {
            if fs::symlink_metadata(p)?.is_symlink() {
                return Err(invalid(format!("symbolic link in source: {}", p.display())));
            }
        }
        let root = fs::canonicalize(start)?;
        if self.excluded.iter().any(|path| path.starts_with(&root)) {
            return Err(invalid(format!(
                "source contains signing key or output: {}",
                root.display()
            )));
        }
        let mut files = Vec::new();
        let mut pending = vec![root.clone()];
        let mut entries = 0;
        while let Some(path) = pending.pop() {
            if path == self.scratch.path() {
                continue;
            }
            let kind = fs::symlink_metadata(&path)?.file_type();
            if kind.is_dir() {
                for entry in fs::read_dir(&path)? {
                    entries += 1;
                    if entries > MAX_FILES {
                        return Err(invalid("local tree has too many entries"));
                    }
                    pending.push(entry?.path());
                }
            } else if kind.is_file() {
                let id = identity(&File::open(&path)?)?;
                if self.excluded_ids.contains(&id) {
                    return Err(invalid(format!("protected input: {}", path.display())));
                }
                let suffix = path
                    .strip_prefix(&root)
                    .unwrap()
                    .to_str()
                    .ok_or_else(|| invalid("non-UTF-8 source filename"))?
                    .to_owned();
                if !suffix.is_empty() {
                    check_path(&suffix)?;
                }
                files.push((suffix, Input::Local(path, id)));
            } else {
                return Err(invalid(format!(
                    "expected regular file or directory: {}",
                    path.display()
                )));
            }
        }
        Ok(files)
    }
}
