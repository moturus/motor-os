use super::{Input, Inputs};
use crate::spec::{GitSpec, Revision};
use crate::{git_refs, git_tree, invalid};
use gix_hash::ObjectId;
use gix_object::FindExt;
use motor_os_tar::archive::Writer;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::rc::Rc;

pub(super) struct Repository {
    refs: gix_ref::file::Store,
    objects: Rc<gix_odb::Handle>,
    trees: BTreeMap<Revision, ObjectId>,
}

pub struct Blob(Rc<gix_odb::Handle>, ObjectId);

impl Blob {
    pub(super) fn append(&self, tar: &mut Writer<&mut dyn Write>, name: &str) -> io::Result<()> {
        let mut buffer = Vec::new();
        let blob = self
            .0
            .find_blob(&self.1, &mut buffer)
            .map_err(io::Error::other)?;
        tar.append_file(name, false, blob.data.len() as u64, blob.data)
    }
}

impl Inputs<'_> {
    pub(super) fn git(&mut self, git: &GitSpec) -> io::Result<Vec<(String, Input)>> {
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
            .map(|(suffix, id)| (suffix, Input::Git(Blob(repo.objects.clone(), id))))
            .collect())
    }
}
