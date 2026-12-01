use crate::{invalid, spec::Revision};
use gix_hash::{Kind, ObjectId};
use gix_object::{Find, FindExt};
use gix_ref::file::{ReferenceExt, Store};
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

pub fn refs(root: &Path) -> io::Result<Store> {
    let dotgit = root.join(".git");
    let dir = if dotgit.is_file() {
        let text = fs::read_to_string(dotgit)?;
        root.join(
            text.trim_end()
                .strip_prefix("gitdir: ")
                .ok_or_else(|| invalid("invalid .git file"))?,
        )
    } else if dotgit.is_dir() {
        dotgit
    } else {
        root.to_owned()
    };
    match fs::read_to_string(dir.join("commondir")) {
        Ok(text) => {
            let common = dir.join(text.trim_end());
            Ok(Store::for_linked_worktree(dir, common, Kind::Sha1))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Store::at(dir, Kind::Sha1)),
        Err(e) => Err(e),
    }
}

pub fn resolve(
    store: &Store,
    objects: &impl Find,
    revision: &Revision,
    cloned: bool,
) -> io::Result<ObjectId> {
    let resolve_ref = |name: &str| {
        store
            .find(name)
            .map_err(io::Error::other)?
            .peel_to_id(store, objects)
            .map_err(io::Error::other)
    };
    let id = match revision {
        Revision::Commit(id) => *id,
        Revision::Head => resolve_ref("HEAD")?,
        Revision::Tag(tag) => resolve_ref(&format!("refs/tags/{tag}"))?,
        Revision::Branch(branch) if cloned => {
            resolve_ref(&format!("refs/remotes/origin/{branch}"))?
        }
        Revision::Branch(branch) => resolve_ref(&format!("refs/heads/{branch}"))?,
    };
    Ok(objects
        .find_commit(&id, &mut Vec::new())
        .map_err(io::Error::other)?
        .tree())
}

/// The installed native Git client provides Motor's HTTPS and SSH transports.
pub fn clone_remote(url: &str, dir: &Path) -> io::Result<()> {
    if !url.starts_with("https://") && !url.starts_with("ssh://") {
        return Err(invalid(
            "expected a local Git repository, HTTPS URL or SSH URL",
        ));
    }
    #[cfg(unix)]
    let mut command = {
        let mut command = Command::new("git");
        command.args(["clone", "--no-checkout", "--"]);
        command
    };
    #[cfg(target_os = "motor")]
    let mut command = {
        let mut command = Command::new("/user/bin/dev/gix");
        command.arg("clone");
        command
    };
    let status = command.arg(url).arg(dir).status()?;
    if !status.success() {
        return Err(io::Error::other(format!("Git clone failed: {status}")));
    }
    Ok(())
}
