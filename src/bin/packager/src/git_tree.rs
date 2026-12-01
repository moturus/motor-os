use crate::format::{MAX_FILES, check_path};
use crate::invalid;
use gix_hash::ObjectId;
use gix_object::{Find, FindExt, ObjectRef, tree::EntryKind};
use std::io;

/// Peel annotated tags to a commit and select its tree, independent of the
/// worktree and index. A commit selector itself must identify a commit.
pub fn commit_tree(db: &impl Find, mut id: ObjectId, allow_tag: bool) -> io::Result<ObjectId> {
    let mut buffer = Vec::new();
    for _ in 0..32 {
        let object = db.find(&id, &mut buffer).map_err(io::Error::other)?;
        match object.decode().map_err(io::Error::other)? {
            ObjectRef::Commit(commit) => return Ok(commit.tree()),
            ObjectRef::Tag(tag) if allow_tag => id = tag.target(),
            _ => return Err(invalid(format!("{id} does not name a Git commit"))),
        }
    }
    Err(invalid("too many nested Git tags"))
}

pub fn files(
    db: &impl Find,
    tree: ObjectId,
    path: Option<&str>,
) -> io::Result<Vec<(String, ObjectId)>> {
    let mut buffer = Vec::new();
    let mut root = (EntryKind::Tree, tree);
    if let Some(path) = path {
        check_path(path)?;
        for part in path.split('/') {
            if root.0 != EntryKind::Tree {
                return Err(invalid(format!("not a Git directory in {path:?}")));
            }
            let tree = db
                .find_tree(&root.1, &mut buffer)
                .map_err(io::Error::other)?;
            let entry = tree
                .entries
                .iter()
                .find(|e| &e.filename[..] == part.as_bytes())
                .ok_or_else(|| invalid(format!("missing Git path {path:?}")))?;
            root = (entry.mode.kind(), entry.oid.to_owned());
        }
    }
    let mut pending = vec![(String::new(), root.0, root.1)];
    let mut files = Vec::new();
    let mut entries = 0;
    while let Some((prefix, kind, id)) = pending.pop() {
        match kind {
            EntryKind::Blob | EntryKind::BlobExecutable => files.push((prefix, id)),
            EntryKind::Tree => {
                for entry in db
                    .find_tree_iter(&id, &mut buffer)
                    .map_err(io::Error::other)?
                {
                    let entry = entry.map_err(io::Error::other)?;
                    entries += 1;
                    if entries > MAX_FILES {
                        return Err(invalid("Git tree has too many entries"));
                    }
                    let name = std::str::from_utf8(entry.filename).map_err(io::Error::other)?;
                    if name.contains('/') {
                        return Err(invalid("slash in Git tree component"));
                    }
                    let relative = if prefix.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{prefix}/{name}")
                    };
                    check_path(&relative)?;
                    pending.push((relative, entry.mode.kind(), entry.oid.to_owned()));
                }
            }
            EntryKind::Link | EntryKind::Commit => {
                return Err(invalid(format!(
                    "unsupported Git link or submodule at {prefix:?}"
                )));
            }
        }
    }
    Ok(files)
}
