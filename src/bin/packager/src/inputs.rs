use crate::archive::MAX_INNER;
use crate::format::{MAX_FILES, check_path};
use crate::spec::{GitSpec, Revision, Source};
use crate::temp::{Scratch, output_path};
use crate::{git_refs, git_tree, invalid};
use gix_hash::ObjectId;
use gix_object::FindExt;
use motor_os_tar::archive::Writer;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

struct Repository {
    refs: gix_ref::file::Store,
    objects: Rc<gix_odb::Handle>,
    trees: BTreeMap<Revision, ObjectId>,
}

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

enum Content {
    Local(PathBuf, FileId),
    Git(Rc<gix_odb::Handle>, ObjectId),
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

pub struct Input(Content);

impl Input {
    pub fn append(&self, tar: &mut Writer<&mut dyn Write>, name: &str) -> io::Result<()> {
        match &self.0 {
            Content::Local(path, expected) => {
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
            Content::Git(db, oid) => {
                let mut buffer = Vec::new();
                let blob = db.find_blob(oid, &mut buffer).map_err(io::Error::other)?;
                tar.append_file(name, false, blob.data.len() as u64, blob.data)
            }
        }
    }
}

pub struct Inputs<'a> {
    base: &'a Path,
    scratch: &'a Scratch,
    excluded: Vec<PathBuf>,
    excluded_ids: Vec<FileId>,
    repos: BTreeMap<String, Repository>,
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
            repos: BTreeMap::new(),
        })
    }

    pub fn expand(&mut self, source: &Source) -> io::Result<Vec<(String, Input)>> {
        match source {
            Source::Local { local } => self.local(local),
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
                files.push((suffix, Input(Content::Local(path, id))));
            } else {
                return Err(invalid(format!(
                    "expected regular file or directory: {}",
                    path.display()
                )));
            }
        }
        Ok(files)
    }

    fn git(&mut self, git: &GitSpec) -> io::Result<Vec<(String, Input)>> {
        let revision = git.revision()?;
        let remote = git.git.contains("://") && !git.git.starts_with("file://");
        let (key, path) = if remote {
            (
                git.git.clone(),
                self.scratch
                    .path()
                    .join(format!("git-{}", self.repos.len())),
            )
        } else {
            let path = fs::canonicalize(
                self.base
                    .join(git.git.strip_prefix("file://").unwrap_or(&git.git)),
            )?;
            (
                path.to_str()
                    .ok_or_else(|| invalid("non-UTF-8 repository path"))?
                    .to_owned(),
                path,
            )
        };
        let repo = match self.repos.entry(key) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                if remote {
                    git_refs::clone_remote(&git.git, &path)?;
                }
                let refs = git_refs::refs(&path)?;
                let objects = gix_odb::at_opts(
                    refs.common_dir_resolved().join("objects"),
                    gix_hash::Kind::Sha1,
                    [],
                    gix_odb::store::init::Options {
                        alloc_limit_bytes: Some(256 << 20),
                        ..Default::default()
                    },
                )?;
                e.insert(Repository {
                    refs,
                    objects: Rc::new(objects),
                    trees: BTreeMap::new(),
                })
            }
        };
        let tree = match repo.trees.entry(revision) {
            std::collections::btree_map::Entry::Occupied(e) => *e.get(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let tree = git_refs::resolve(&repo.refs, &*repo.objects, e.key(), remote)?;
                *e.insert(tree)
            }
        };
        Ok(git_tree::files(&*repo.objects, tree, git.path.as_deref())?
            .into_iter()
            .map(|(suffix, id)| (suffix, Input(Content::Git(repo.objects.clone(), id))))
            .collect())
    }
}
