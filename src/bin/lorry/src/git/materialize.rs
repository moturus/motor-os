use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::config::PolicyLimits;
use crate::diagnostic::{Error, Result};
use crate::fs_check::set_file_mode;
use crate::source_tree::Limits;

// The root repository and its pinned submodules share one extraction budget.
#[derive(Default)]
pub(super) struct Budget {
    entries: usize,
    bytes: u64,
}

pub(super) fn extract_tree(
    repository: &gix::Repository,
    tree: &gix::Tree<'_>,
    root: &Path,
    limits: Limits,
    budget: &mut Budget,
    include: impl Fn(&Path) -> bool,
) -> Result<Vec<(String, gix::ObjectId)>> {
    let entries = tree.traverse().breadthfirst.files().map_err(gix_error)?;
    if entries.len() > limits.max_entries {
        return Err(Error::failure(format!(
            "Git source exceeds the entry-count limit of {}",
            limits.max_entries
        )));
    }
    let mut indexed = BTreeMap::new();
    for entry in &entries {
        let relative = portable_git_path(entry.filepath.as_ref(), limits)?.to_owned();
        let kind = if entry.mode.is_tree() {
            ExtractKind::Directory
        } else if entry.mode.is_blob() {
            ExtractKind::File {
                oid: entry.oid,
                executable: entry.mode.is_executable(),
            }
        } else if entry.mode.kind() == gix::objs::tree::EntryKind::Commit {
            ExtractKind::Submodule(entry.oid)
        } else if entry.mode.is_link() {
            let object = repository.find_object(entry.oid).map_err(gix_error)?;
            if object.kind != gix::objs::Kind::Blob {
                return Err(Error::failure(format!(
                    "Git symbolic link `{relative}` is not a valid blob"
                )));
            }
            if object.data.len() > limits.max_path_bytes {
                return Err(Error::failure(format!(
                    "Git symbolic link `{relative}` exceeds the path-byte limit of {}",
                    limits.max_path_bytes
                )));
            }
            let target = std::str::from_utf8(&object.data).map_err(|_| {
                Error::failure(format!(
                    "Git symbolic link `{relative}` target is not valid UTF-8"
                ))
            })?;
            ExtractKind::Link(target.to_owned())
        } else {
            return Err(Error::failure(format!(
                "Git source entry `{relative}` has unsupported mode {:o}",
                entry.mode
            )));
        };
        if indexed.insert(relative.clone(), kind).is_some() {
            return Err(Error::failure(format!(
                "duplicate Git source entry `{relative}`"
            )));
        }
    }

    // Index children by their physical Git paths. A directory link visits the
    // same children at a new output path, without creating filesystem links.
    let mut children = BTreeMap::<&str, Vec<&str>>::new();
    for path in indexed.keys() {
        let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
        children.entry(parent).or_default().push(path);
    }
    enum Visit<'a> {
        Children(&'a str, String),
        Entry(&'a str, String),
        Leave(&'a str),
    }
    let mut pending = vec![Visit::Children("", String::new())];
    let mut directories = BTreeSet::new();
    let mut modules = Vec::new();
    while let Some(visit) = pending.pop() {
        let (source, relative) = match visit {
            Visit::Children(source, output) => {
                if !directories.insert(source) {
                    return Err(Error::failure(format!(
                        "Git directory link cycle at `{output}`"
                    )));
                }
                pending.push(Visit::Leave(source));
                for &child in children.get(source).into_iter().flatten().rev() {
                    let name = child.rsplit('/').next().unwrap();
                    let path = if output.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{output}/{name}")
                    };
                    portable_git_path(path.as_bytes(), limits)?;
                    pending.push(Visit::Entry(child, path));
                }
                continue;
            }
            Visit::Leave(source) => {
                directories.remove(source);
                continue;
            }
            Visit::Entry(source, relative) => (source, relative),
        };
        let (target, kind) = resolve_entry(source, &indexed, limits)?;
        if matches!(kind, ExtractKind::File { .. }) && !include(Path::new(&relative)) {
            continue;
        }
        if budget.entries >= limits.max_entries {
            return Err(Error::failure(format!(
                "Git source exceeds the entry-count limit of {}",
                limits.max_entries
            )));
        }
        budget.entries += 1;
        let (oid, executable) = match kind {
            ExtractKind::Directory | ExtractKind::Submodule(_) => {
                let path = root.join(&relative);
                fs::create_dir(&path).map_err(|error| {
                    Error::failure(format!(
                        "failed to create Git source directory `{relative}`: {error}"
                    ))
                })?;
                #[cfg(target_os = "motor")]
                crate::motor_fs::directory_mode(&path)?;
                if let ExtractKind::Submodule(oid) = kind {
                    if relative != target {
                        return Err(Error::failure(format!(
                            "Git link `{relative}` crosses a submodule boundary"
                        )));
                    }
                    modules.push((relative, *oid));
                } else {
                    pending.push(Visit::Children(target, relative));
                }
                continue;
            }
            ExtractKind::File { oid, executable } => (oid, *executable),
            ExtractKind::Link(_) => unreachable!("resolve_entry follows links"),
        };
        let header = repository.find_header(*oid).map_err(gix_error)?;
        if header.size() > limits.max_file_bytes {
            return Err(Error::failure(format!(
                "Git source file `{relative}` exceeds the byte limit of {}",
                limits.max_file_bytes
            )));
        }
        budget.bytes = budget
            .bytes
            .checked_add(header.size())
            .filter(|total| *total <= limits.max_tree_bytes)
            .ok_or_else(|| {
                Error::failure(format!(
                    "Git source exceeds the byte limit of {}",
                    limits.max_tree_bytes
                ))
            })?;
        let object = repository.find_object(*oid).map_err(gix_error)?;
        if object.kind != gix::objs::Kind::Blob || object.data.len() as u64 != header.size() {
            return Err(Error::failure(format!(
                "Git source entry `{relative}` is not a valid blob"
            )));
        }
        let path = root.join(&relative);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| {
                Error::failure(format!(
                    "failed to create Git source file `{relative}`: {error}"
                ))
            })?;
        file.write_all(&object.data).map_err(|error| {
            Error::failure(format!(
                "failed to write Git source file `{relative}`: {error}"
            ))
        })?;
        file.flush().map_err(|error| {
            Error::failure(format!(
                "failed to flush Git source file `{relative}`: {error}"
            ))
        })?;
        set_file_mode(&file, &path, executable)?;
    }
    Ok(modules)
}

#[derive(Clone, Debug)]
enum ExtractKind {
    Directory,
    Submodule(gix::ObjectId),
    File {
        oid: gix::ObjectId,
        executable: bool,
    },
    Link(String),
}

fn resolve_entry<'a>(
    path: &str,
    entries: &'a BTreeMap<String, ExtractKind>,
    limits: Limits,
) -> Result<(&'a str, &'a ExtractKind)> {
    let mut current = entries.get_key_value(path);
    let mut visited = BTreeSet::new();
    while let Some((source, kind)) = current {
        let ExtractKind::Link(target) = kind else {
            return Ok((source, kind));
        };
        if !visited.insert(source) {
            return Err(Error::failure(format!(
                "Git symbolic link `{path}` contains a cycle at `{source}`"
            )));
        }
        let target = normalize_link_target(source, target, limits)?;
        current = entries.get_key_value(&target);
    }
    Err(Error::failure(format!(
        "Git symbolic link `{path}` resolves to a missing entry"
    )))
}

fn normalize_link_target(link: &str, target: &str, limits: Limits) -> Result<String> {
    if target.is_empty()
        || target.len() > limits.max_path_bytes
        || target.starts_with('/')
        || target.contains('\\')
        || target
            .bytes()
            .any(|byte| byte == 0 || byte < 0x20 || byte == 0x7f)
    {
        return Err(Error::failure(format!(
            "Git symbolic link `{link}` has non-portable target `{target}`"
        )));
    }
    let mut components = link
        .rsplit_once('/')
        .map_or(Vec::new(), |(parent, _)| parent.split('/').collect());
    for component in target.split('/') {
        match component {
            "" => {
                return Err(Error::failure(format!(
                    "Git symbolic link `{link}` has non-portable target `{target}`"
                )));
            }
            "." => {}
            ".." => {
                if components.pop().is_none() {
                    return Err(Error::failure(format!(
                        "Git symbolic link `{link}` escapes the source tree through `{target}`"
                    )));
                }
            }
            _ => components.push(component),
        }
    }
    let resolved = components.join("/");
    if resolved.is_empty() || resolved.len() > limits.max_path_bytes {
        return Err(Error::failure(format!(
            "Git symbolic link `{link}` has non-portable target `{target}`"
        )));
    }
    Ok(resolved)
}

fn portable_git_path(bytes: &[u8], limits: Limits) -> Result<&str> {
    let path = std::str::from_utf8(bytes)
        .map_err(|_| Error::failure("Git source path is not valid UTF-8"))?;
    if path.is_empty()
        || path.len() > limits.max_path_bytes
        || path.contains('\\')
        || path
            .bytes()
            .any(|byte| byte == 0 || byte < 0x20 || byte == 0x7f)
        || path
            .split('/')
            .any(|part| matches!(part, "" | "." | "..") || part.eq_ignore_ascii_case(".git"))
    {
        return Err(Error::failure(format!(
            "non-portable Git source path `{path}`"
        )));
    }
    Ok(path)
}

pub(super) fn tree_limits(policy: &PolicyLimits) -> Result<Limits> {
    Ok(Limits {
        max_entries: usize::try_from(policy.max_package_files)
            .map_err(|_| Error::failure("Git source file limit does not fit this platform"))?,
        max_path_bytes: 4096,
        max_file_bytes: policy.max_extracted_package_bytes,
        max_tree_bytes: policy.max_extracted_package_bytes,
    })
}

pub(super) fn gix_error(error: impl std::error::Error) -> Error {
    use std::fmt::Write as _;

    let mut message = format!("Git operation failed: {error}");
    let mut source = error.source();
    while let Some(error) = source {
        let _ = write!(message, ": {error}");
        source = error.source();
    }
    Error::failure(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source_tree::DEFAULT_LIMITS;

    fn file() -> ExtractKind {
        ExtractKind::File {
            oid: gix::ObjectId::null(gix::hash::Kind::Sha1),
            executable: false,
        }
    }

    #[test]
    fn resolves_internal_file_links() {
        let mut entries = BTreeMap::new();
        entries.insert("LICENSE-MIT".to_owned(), file());
        entries.insert(
            "crate/LICENSE-MIT".to_owned(),
            ExtractKind::Link("../LICENSE-MIT".to_owned()),
        );
        entries.insert(
            "crate/COPYING".to_owned(),
            ExtractKind::Link("./LICENSE-MIT".to_owned()),
        );
        entries.insert(
            "crate/LICENSE-APACHE".to_owned(),
            ExtractKind::Link("COPYING".to_owned()),
        );

        assert!(resolve_entry("crate/LICENSE-MIT", &entries, DEFAULT_LIMITS).is_ok());
        assert!(resolve_entry("crate/LICENSE-APACHE", &entries, DEFAULT_LIMITS).is_ok());
        assert_eq!(
            normalize_link_target("crate/LICENSE-MIT", "../LICENSE-MIT", DEFAULT_LIMITS).unwrap(),
            "LICENSE-MIT"
        );
    }

    #[test]
    fn rejects_unsafe_or_unresolvable_links() {
        let mut entries = BTreeMap::new();
        entries.insert("directory".to_owned(), ExtractKind::Directory);
        entries.insert(
            "cycle-a".to_owned(),
            ExtractKind::Link("cycle-b".to_owned()),
        );
        entries.insert(
            "cycle-b".to_owned(),
            ExtractKind::Link("cycle-a".to_owned()),
        );
        entries.insert(
            "directory-link".to_owned(),
            ExtractKind::Link("directory".to_owned()),
        );
        entries.insert(
            "missing-link".to_owned(),
            ExtractKind::Link("missing".to_owned()),
        );

        assert!(resolve_entry("cycle-a", &entries, DEFAULT_LIMITS).is_err());
        assert!(matches!(
            resolve_entry("directory-link", &entries, DEFAULT_LIMITS),
            Ok(("directory", ExtractKind::Directory))
        ));
        assert!(resolve_entry("missing-link", &entries, DEFAULT_LIMITS).is_err());
        for target in ["/absolute", "../../escape", "bad\\path", "bad\npath", ""] {
            assert!(normalize_link_target("crate/link", target, DEFAULT_LIMITS).is_err());
        }
    }
}
