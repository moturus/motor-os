//! Git operations for callers that own their working copy and tracking namespace.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    io,
    num::NonZeroU32,
    path::Path,
};

use gix::objs::{Exists as _, Write as _};
use gix::refs::transaction::{Change, LogChange, PreviousValue, RefEdit};
use gix::{ObjectId, bstr::ByteSlice, remote::Direction};

use crate::{Result, cancellation::Cancellation, network, ssh};

type Refs = BTreeMap<String, ObjectId>;

/// The source and destination contain either a full ref name or one matching wildcard.
pub struct FetchSpec<'a> {
    pub source: &'a str,
    pub destination: &'a str,
}

pub struct Update {
    pub name: String,
    pub old: Option<ObjectId>,
    pub new: Option<ObjectId>,
}

pub enum Fetched {
    Missing(String),
    Updated(Vec<Update>),
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn configured_url(repo: &gix::Repository, name: &str, direction: Direction) -> Result<gix::Url> {
    let mut remote = repo
        .try_find_remote_without_url_rewrite(name.as_bytes().as_bstr())
        .ok_or_else(|| invalid("remote is not configured"))??;
    if remote.name().and_then(gix::remote::Name::as_symbol) != Some(name) {
        return Err(invalid("expected a configured remote name").into());
    }
    if direction == Direction::Push && remote.urls(direction).count() != 1 {
        return Err(invalid("push requires exactly one destination URL").into());
    }
    let original = remote
        .url(direction)
        .ok_or_else(|| invalid("remote has no URL"))?;
    let local = original.scheme == gix::url::Scheme::File;
    validate_remote_url(original)?;
    remote.rewrite_urls()?;
    let url = remote
        .url(direction)
        .ok_or_else(|| invalid("remote has no URL"))?;
    if !local && url.scheme == gix::url::Scheme::File {
        return Err(invalid("a network remote cannot be rewritten to a local repository").into());
    }
    validate_remote_url(url)?;
    Ok(url.clone())
}

fn validate_remote_url(url: &gix::Url) -> Result<()> {
    if url.scheme != gix::url::Scheme::File {
        return network::validate_url(url);
    }
    if url.host.is_some() || url.user.is_some() || url.password.is_some() || url.port.is_some() {
        return Err(invalid("local repositories require a local path").into());
    }
    Ok(())
}

fn local_repo(url: &gix::Url) -> Result<gix::Repository> {
    Ok(gix::open(Path::new(url.path.to_str()?))?)
}

fn refs(repo: &gix::Repository, prefix: &str) -> Result<Refs> {
    let mut refs = Refs::new();
    for reference in repo.references()?.prefixed(prefix)? {
        let reference = reference?;
        if let Some(id) = reference.target().try_id()
            && let Ok(name) = reference.name().as_bstr().to_str()
        {
            refs.insert(name.to_owned(), id.to_owned());
        }
    }
    Ok(refs)
}

fn options() -> gix::remote::ref_map::Options {
    gix::remote::ref_map::Options {
        prefix_from_spec_as_filter_on_remote: false,
        ..Default::default()
    }
}

fn advertised(
    repo: &gix::Repository,
    url: gix::Url,
    policy: &network::Policy,
    cancel: &Cancellation,
) -> Result<Vec<gix::protocol::handshake::Ref>> {
    let (op, registrar) = ssh::Operation::new(cancel);
    let result = (|| -> Result<_> {
        let transport = policy.transport(url.clone(), repo.git_dir(), &registrar)?;
        let remote = repo.remote_at_without_url_rewrite(url)?;
        let (map, _) = remote
            .to_connection_with_transport(transport)
            .ref_map(gix::progress::Discard, options())?;
        Ok(map.remote_refs)
    })();
    network::finish(op, result, cancel)
}

pub fn default_branch(
    repo: &gix::Repository,
    name: &str,
    policy: &network::Policy,
    cancel: &Cancellation,
) -> Result<Option<String>> {
    let url = configured_url(repo, name, Direction::Fetch)?;
    if url.scheme == gix::url::Scheme::File {
        return Ok(local_repo(&url)?.head_name()?.and_then(|n| {
            n.as_bstr()
                .to_str()
                .ok()?
                .strip_prefix("refs/heads/")
                .map(str::to_owned)
        }));
    }
    use gix::protocol::handshake::Ref;
    for reference in advertised(repo, url, policy, cancel)? {
        match reference {
            Ref::Symbolic {
                full_ref_name,
                target,
                ..
            }
            | Ref::Unborn {
                full_ref_name,
                target,
            } if full_ref_name == b"HEAD"[..] => {
                return Ok(target
                    .to_str()?
                    .strip_prefix("refs/heads/")
                    .map(str::to_owned));
            }
            _ => {}
        }
    }
    Ok(None)
}

fn capture<'a>(pattern: &str, name: &'a str) -> Option<&'a str> {
    if let Some((prefix, suffix)) = pattern.split_once('*') {
        name.strip_prefix(prefix)?.strip_suffix(suffix)
    } else {
        (pattern == name).then_some("")
    }
}

fn selected(patterns: &[FetchSpec], excluded: &[&str], remote: &Refs) -> Result<Fetched> {
    let mut refs = BTreeMap::new();
    for spec in patterns {
        if !spec.source.contains('*')
            && !remote.contains_key(spec.source)
            && !excluded.iter().any(|p| capture(p, spec.source).is_some())
        {
            return Ok(Fetched::Missing(spec.source.to_owned()));
        }
        for (name, id) in remote {
            if let Some(value) = capture(spec.source, name)
                && !excluded.iter().any(|p| capture(p, name).is_some())
            {
                let dst = spec.destination.replace('*', value);
                if refs
                    .insert(dst, *id)
                    .is_some_and(|previous| previous != *id)
                {
                    return Err(invalid("several source refs map to one tracking ref").into());
                }
            }
        }
    }
    Ok(Fetched::Updated(
        refs.into_iter()
            .map(|(name, id)| Update {
                name,
                old: None,
                new: Some(id),
            })
            .collect(),
    ))
}

fn edit(update: &Update) -> Result<RefEdit> {
    let expected = update.old.map_or(PreviousValue::MustNotExist, |id| {
        PreviousValue::MustExistAndMatch(id.into())
    });
    let change = if let Some(id) = update.new {
        Change::Update {
            log: LogChange::default(),
            expected,
            new: id.into(),
        }
    } else {
        Change::Delete {
            log: gix::refs::transaction::RefLog::AndReference,
            expected,
        }
    };
    Ok(RefEdit {
        name: update.name.as_str().try_into()?,
        change,
        deref: false,
    })
}

// Objects the repository's refs retain, following tag and commit edges up to
// its shallow boundary. Refs move only after a complete copy, so a retained
// commit has its history. An object without a ref proves nothing: an
// interrupted copy can leave a commit behind without its parents.
fn retained(
    repo: &gix::Repository,
    boundary: &BTreeSet<ObjectId>,
    cancel: &Cancellation,
) -> Result<HashSet<ObjectId>> {
    let mut queue: Vec<_> = refs(repo, "refs/")?.into_values().collect();
    queue.extend(repo.head()?.id().map(gix::Id::detach));
    let mut kept = HashSet::new();
    while let Some(id) = queue.pop() {
        cancel.check()?;
        if kept.contains(&id) {
            continue;
        }
        let Some(obj) = repo.try_find_object(id)? else {
            continue;
        };
        kept.insert(id);
        match obj.kind {
            gix::objs::Kind::Tag => queue.push(obj.try_to_tag_ref()?.target()),
            gix::objs::Kind::Commit if !boundary.contains(&id) => {
                queue.extend(obj.try_to_commit_ref()?.parents());
            }
            _ => {}
        }
    }
    Ok(kept)
}

// Traverse actual Git edges. A gitlink names an object in a different repository.
// Depth counts commit edges, including all parents of a merge.
fn copy_objects(
    src: &gix::Repository,
    dst: &gix::Repository,
    tips: impl IntoIterator<Item = ObjectId>,
    depth: Option<NonZeroU32>,
    cancel: &Cancellation,
) -> Result<()> {
    if src.object_hash() != dst.object_hash() {
        return Err(invalid("repositories use different object formats").into());
    }
    let shallow_path = dst.shallow_file();
    let lock = gix::lock::File::acquire_to_update_resource(
        &shallow_path,
        gix::lock::acquire::Fail::Immediately,
        None,
    )?;
    let source_boundary: BTreeSet<_> = gix_shallow::read(&src.shallow_file())?
        .into_iter()
        .flatten()
        .collect();
    let old_shallow = gix_shallow::read(&shallow_path)?;
    let old_boundary: BTreeSet<_> = old_shallow
        .iter()
        .flat_map(|set| set.iter())
        .copied()
        .collect();
    let kept = if source_boundary.is_empty() {
        HashSet::new()
    } else {
        retained(dst, &old_boundary, cancel)?
    };
    let mut new_boundary = old_boundary.clone();
    let mut visited = HashMap::new();
    let mut queue: VecDeque<_> = tips.into_iter().map(|id| (id, 1u32)).collect();
    while let Some((id, level)) = queue.pop_front() {
        cancel.check()?;
        if visited.get(&id).is_some_and(|seen| *seen <= level) {
            continue;
        }
        visited.insert(id, level);
        let obj = src.find_object(id)?;
        match obj.kind {
            gix::objs::Kind::Tag => queue.push_front((obj.try_to_tag_ref()?.target(), level)),
            gix::objs::Kind::Commit => {
                let commit = obj.try_to_commit_ref()?;
                queue.push_back((commit.tree(), 0));
                let cut = depth.map_or_else(|| old_boundary.contains(&id), |d| level >= d.get());
                // A shallow source cannot supply these parents. The destination
                // needs no new boundary where it already retains this commit.
                let grafted = source_boundary.contains(&id);
                let lacking = grafted && (old_boundary.contains(&id) || !kept.contains(&id));
                if (cut || lacking) && !commit.parents.is_empty() {
                    new_boundary.insert(id);
                } else {
                    new_boundary.remove(&id);
                    if !grafted {
                        queue.extend(commit.parents().map(|id| (id, level.saturating_add(1))));
                    }
                }
            }
            gix::objs::Kind::Tree => {
                for entry in gix::objs::TreeRefIter::from_bytes(&obj.data, id.kind()) {
                    let entry = entry?;
                    if !entry.mode.is_commit() {
                        queue.push_back((entry.oid.to_owned(), 0));
                    }
                }
            }
            gix::objs::Kind::Blob => {}
        }
        if !dst.objects.exists(&id) && dst.objects.write_buf(obj.kind, &obj.data)? != id {
            return Err(invalid("object ID changed during copy").into());
        }
    }
    let changes: Vec<_> = new_boundary
        .difference(&old_boundary)
        .copied()
        .map(gix_shallow::Update::Shallow)
        .chain(
            old_boundary
                .difference(&new_boundary)
                .copied()
                .map(gix_shallow::Update::Unshallow),
        )
        .collect();
    if !changes.is_empty() {
        gix_shallow::write(lock, old_shallow, &changes)?;
    }
    Ok(())
}

pub fn fetch(
    repo: &mut gix::Repository,
    name: &str,
    specs: &[FetchSpec],
    excluded: &[&str],
    depth: Option<NonZeroU32>,
    policy: &network::Policy,
    cancel: &Cancellation,
) -> Result<Fetched> {
    let prefixes = [
        format!("refs/jj/remote-bookmarks/{name}/"),
        format!("refs/jj/remote-tags/{name}/"),
    ];
    for spec in specs {
        let spec_text = format!("+{}:{}", spec.source, spec.destination);
        gix::refspec::parse(
            spec_text.as_bytes().as_bstr(),
            gix::refspec::parse::Operation::Fetch,
        )?;
        if !prefixes
            .iter()
            .any(|prefix| spec.destination.starts_with(prefix))
        {
            return Err(
                invalid("destination is outside this remote's jj tracking namespace").into(),
            );
        }
    }
    let mut previous = Refs::new();
    for prefix in &prefixes {
        previous.extend(refs(repo, prefix)?);
    }
    let url = configured_url(repo, name, Direction::Fetch)?;
    let fetched = if url.scheme == gix::url::Scheme::File {
        let src = local_repo(&url)?;
        let advertised = refs(&src, "refs/")?;
        let selection = selected(specs, excluded, &advertised)?;
        if let Fetched::Updated(updates) = &selection {
            copy_objects(
                &src,
                repo,
                updates.iter().filter_map(|u| u.new),
                depth,
                cancel,
            )?;
        }
        selection
    } else {
        let offered = advertised(repo, url.clone(), policy, cancel)?;
        let mut remote_refs = Refs::new();
        for reference in offered {
            let (name, id, _) = reference.unpack();
            if let (Ok(name), Some(id)) = (name.to_str(), id) {
                remote_refs.insert(name.to_owned(), id.to_owned());
            }
        }
        let selection = selected(specs, excluded, &remote_refs)?;
        if matches!(&selection, Fetched::Updated(updates) if !updates.is_empty()) {
            // A wildcard requires two sides in a Git refspec. Expand against the
            // advertisement so this fetch only installs objects, never local refs.
            let requested: Refs = remote_refs
                .into_iter()
                .filter(|(name, _)| {
                    specs.iter().any(|s| capture(s.source, name).is_some())
                        && !excluded.iter().any(|p| capture(p, name).is_some())
                })
                .collect();
            let (op, registrar) = ssh::Operation::new(cancel);
            let result = (|| -> Result<_> {
                let transport = policy.transport(url.clone(), repo.git_dir(), &registrar)?;
                let mut remote = repo
                    .remote_at_without_url_rewrite(url)?
                    .with_fetch_tags(gix::remote::fetch::Tags::None);
                remote.replace_refspecs(
                    requested.keys().map(|s| s.as_bytes().as_bstr()),
                    Direction::Fetch,
                )?;
                let mut pending = remote
                    .to_connection_with_transport(transport)
                    .prepare_fetch(gix::progress::Discard, options())?;
                let confirmed: Refs = pending
                    .ref_map()
                    .mappings
                    .iter()
                    .filter_map(|m| {
                        Some((
                            m.remote.as_name()?.to_str().ok()?.to_owned(),
                            m.remote.as_id()?.to_owned(),
                        ))
                    })
                    .collect();
                if requested != confirmed {
                    return Err(
                        invalid("remote refs changed during discovery; repeat the fetch").into(),
                    );
                }
                if let Some(depth) = depth {
                    pending =
                        pending.with_shallow(gix::remote::fetch::Shallow::DepthAtRemote(depth));
                }
                let outcome = pending.receive(gix::progress::Discard, cancel.flag())?;
                network::check_outcome(&outcome)
            })();
            network::finish(op, result, cancel)?;
        }
        selection
    };
    let Fetched::Updated(mut updates) = fetched else {
        return Ok(fetched);
    };
    for u in &mut updates {
        u.old = previous.remove(&u.name);
        if !repo.objects.exists(&u.new.expect("selected ref has an ID")) {
            return Err(invalid("remote object was not received").into());
        }
    }
    updates.retain(|u| u.new != u.old);
    for (dst, old) in previous {
        if specs.iter().any(|s| {
            capture(s.destination, &dst).is_some_and(|wild| {
                let source = s.source.replace('*', wild);
                !excluded.iter().any(|p| capture(p, &source).is_some())
            })
        }) {
            updates.push(Update {
                name: dst,
                old: Some(old),
                new: None,
            });
        }
    }
    cancel.check()?;
    repo.committer_or_set_generic_fallback()?;
    repo.edit_references(updates.iter().map(edit).collect::<Result<Vec<_>>>()?)?;
    Ok(Fetched::Updated(updates))
}

pub enum PushStatus {
    Accepted,
    Stale,
    Rejected(String),
}

pub struct Pushed {
    pub refs: Vec<(String, PushStatus)>,
    /// The server confirmed these refs before its SSH session failed to close.
    pub warning: Option<String>,
}

// A ref can still move between discovery and publication. Keep all outcomes
// independent so a failure on a later ref never hides an earlier acceptance.
fn update_local_ref(
    repo: &gix::Repository,
    update: &Update,
    cancel: &Cancellation,
) -> Result<PushStatus> {
    cancel.check()?;
    let current = repo.try_find_reference(update.name.as_str())?;
    let old = match current
        .as_ref()
        .map(|r| r.target().try_id().map(ToOwned::to_owned))
    {
        Some(None) => {
            return Ok(PushStatus::Rejected(
                "destination is a symbolic reference".into(),
            ));
        }
        Some(Some(id)) => Some(id),
        None => None,
    };
    if old != update.old {
        return Ok(PushStatus::Stale);
    }
    if update.old != update.new {
        repo.edit_reference(edit(update)?)?;
    }
    Ok(PushStatus::Accepted)
}

pub fn push(
    repo: &gix::Repository,
    name: &str,
    updates: &[Update],
    options: &[String],
    policy: &network::Policy,
    cancel: &Cancellation,
) -> Result<Pushed> {
    use crate::{push_discovery, push_objects, push_pack, push_protocol, push_report::Report};
    use gix::bstr::BStr;
    let mut names = std::collections::BTreeSet::new();
    for update in updates {
        let _: &gix::refs::FullNameRef = update.name.as_str().try_into()?;
        if !(update.name.starts_with("refs/heads/")
            || update.name.starts_with("refs/tags/")
            || update.name.starts_with("refs/for/"))
            || !names.insert(&update.name)
        {
            return Err(invalid("unsupported or duplicate push destination").into());
        }
    }
    let mut pushed = Pushed {
        refs: Vec::new(),
        warning: None,
    };
    let Some(first) = updates.first() else {
        return Ok(pushed);
    };
    let url = configured_url(repo, name, Direction::Push)?;
    if url.scheme == gix::url::Scheme::File {
        let mut dst = local_repo(&url)?;
        if !dst.is_bare() || !options.is_empty() {
            return Err(
                invalid("local push requires a bare repository and no server options").into(),
            );
        }
        let config = dst.config_snapshot();
        let config = config.plumbing();
        if config.sections_by_name("receive").is_some()
            || config
                .sections_by_name("transfer")
                .into_iter()
                .flatten()
                .any(|s| s.contains_value_name("hideRefs"))
            || config.string("core.hooksPath").is_some()
        {
            return Err(invalid("use SSH or HTTPS to push to a repository with receive policies or configured hooks").into());
        }
        for hook in [
            "pre-receive",
            "update",
            "proc-receive",
            "post-receive",
            "post-update",
            "reference-transaction",
        ] {
            if dst.common_dir().join("hooks").join(hook).try_exists()? {
                return Err(invalid("use SSH or HTTPS to run receive hooks").into());
            }
        }
        dst.committer_or_set_generic_fallback()?;
        if repo.is_shallow() || dst.is_shallow() {
            return Err(
                invalid("local push requires full source and destination repositories").into(),
            );
        }
        // Copy before publishing any refs so a missing object cannot hide a prior success.
        copy_objects(
            repo,
            &dst,
            updates.iter().filter_map(|u| u.new),
            None,
            cancel,
        )?;
        for update in updates {
            let status = update_local_ref(&dst, update, cancel)
                .unwrap_or_else(|err| PushStatus::Rejected(err.to_string()));
            pushed.refs.push((update.name.clone(), status));
        }
        return Ok(pushed);
    }
    let (op, registrar) = ssh::Operation::new(cancel);
    let mut started = false;
    let transfer = (|| -> Result<()> {
        let mut transport = policy.push_transport(url, repo.git_dir(), &registrar)?;
        let advertised =
            push_discovery::discover(&mut *transport, first.name.as_str().try_into()?, cancel)?;
        if !options.is_empty() && !advertised.push_options {
            return Err(invalid("remote does not support push options").into());
        }
        let mut commands = Vec::new();
        let mut destinations: Vec<&BStr> = Vec::new();
        let mut objects = std::collections::BTreeSet::new();
        let mut needs_pack = false;
        for update in updates {
            let name = update.name.as_bytes().as_bstr();
            let status = if advertised.named.get(name).copied() != update.old {
                PushStatus::Stale
            } else if update.old == update.new {
                PushStatus::Accepted
            } else if update.new.is_none() && !advertised.delete_refs {
                PushStatus::Rejected("remote does not support deletion".into())
            } else {
                if let Some(tip) = update.new {
                    needs_pack = true;
                    let selection =
                        push_objects::select(repo, tip, &advertised.advertised, cancel)?;
                    objects.extend(selection.ids().iter().copied());
                    if objects.len() > push_objects::MAX_OUTGOING_OBJECTS {
                        return Err(invalid("push exceeds object count limit").into());
                    }
                }
                commands.push(push_protocol::batch_command(
                    update.old,
                    update.new,
                    name.try_into()?,
                    commands.is_empty(),
                    !options.is_empty(),
                )?);
                destinations.push(name);
                continue;
            };
            pushed.refs.push((update.name.clone(), status));
        }
        if commands.is_empty() {
            return push_protocol::finish_discovery(&mut *transport, cancel);
        }
        let pack = if needs_pack {
            Some(
                push_pack::write_ids(
                    repo,
                    &objects.into_iter().collect::<Vec<_>>(),
                    repo.git_dir(),
                    push_pack::MAX_PACK_BYTES,
                    cancel,
                )?
                .into_reader()?,
            )
        } else {
            None
        };
        let reports = push_protocol::send_batch(
            &mut *transport,
            &commands,
            &destinations,
            pack,
            options,
            cancel,
            &mut started,
        )?;
        for (name, report) in destinations.into_iter().zip(reports) {
            let status = match report {
                Report::Accepted => PushStatus::Accepted,
                Report::Rejected(why) => PushStatus::Rejected(why),
            };
            pushed.refs.push((name.to_str()?.to_owned(), status));
        }
        Ok(())
    })();
    let disposition = if transfer.is_ok() {
        ssh::Finish::Complete
    } else {
        ssh::Finish::Abort
    };
    let completion = op.finish(disposition);
    if let Err(err) = transfer {
        if started {
            return Err(network::Failure::new(
                "push outcome unknown; fetch and inspect the remote before retrying".into(),
                err,
            )
            .into());
        }
        return Err(err);
    }
    if let Err(err) = completion {
        pushed.warning = Some(err.to_string());
    }
    Ok(pushed)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(std::path::PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // Fixed identities and times give equal commits the same ID in every repository.
    fn commit(repo: &gix::Repository, parent: Option<ObjectId>) -> Result<ObjectId> {
        let tree = repo.objects.write_buf(gix::objs::Kind::Tree, &[])?;
        let parent = parent.map_or_else(String::new, |id| format!("parent {id}\n"));
        let who = "Motor <motor@example.invalid> 0 +0000";
        let text = format!("tree {tree}\n{parent}author {who}\ncommitter {who}\n\ntest\n");
        repo.objects
            .write_buf(gix::objs::Kind::Commit, text.as_bytes())
    }

    fn boundary(repo: &gix::Repository) -> Result<Vec<ObjectId>> {
        Ok(gix_shallow::read(&repo.shallow_file())?
            .into_iter()
            .flatten()
            .collect())
    }

    #[test]
    fn shallow_source_marks_only_history_the_destination_lacks() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "motor-gix-sync-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::SystemTime::UNIX_EPOCH)?
                .as_nanos()
        ));
        let _scratch = Scratch(root.clone());
        std::fs::create_dir(&root)?;
        let cancel = Cancellation::new();

        let full = gix::init_bare(root.join("full"))?;
        let first = commit(&full, None)?;
        let tip = commit(&full, Some(first))?;
        std::fs::write(full.git_dir().join("refs/heads/main"), format!("{tip}\n"))?;

        // The source holds the tip alone and records it as its boundary.
        let src = gix::init_bare(root.join("src"))?;
        assert_eq!(commit(&src, Some(first))?, tip);
        std::fs::write(src.shallow_file(), format!("{tip}\n"))?;

        copy_objects(&src, &full, [tip], None, &cancel)?;
        assert!(
            boundary(&full)?.is_empty(),
            "a full repository became shallow"
        );

        // The same objects without a ref may be the remains of an interrupted copy.
        let unreferenced = gix::init_bare(root.join("unreferenced"))?;
        commit(&unreferenced, None)?;
        commit(&unreferenced, Some(first))?;
        copy_objects(&src, &unreferenced, [tip], None, &cancel)?;
        assert_eq!(boundary(&unreferenced)?, [tip]);

        let empty = gix::init_bare(root.join("empty"))?;
        copy_objects(&src, &empty, [tip], None, &cancel)?;
        assert_eq!(boundary(&empty)?, [tip]);
        assert!(empty.objects.exists(&tip) && !empty.objects.exists(&first));

        // A destination that is itself shallow at the tip keeps its boundary.
        std::fs::write(empty.git_dir().join("refs/heads/main"), format!("{tip}\n"))?;
        copy_objects(&src, &empty, [tip], None, &cancel)?;
        assert_eq!(boundary(&empty)?, [tip]);
        Ok(())
    }

    #[test]
    fn selects_wildcards_and_preserves_excluded_refs() -> Result<()> {
        let id = ObjectId::from_bytes_or_panic(&[1; 20]);
        let heads = ["release/a", "release/old", "main"]
            .into_iter()
            .map(|name| (format!("refs/heads/{name}"), id))
            .collect();
        let specs = [FetchSpec {
            source: "refs/heads/release/*",
            destination: "refs/jj/remote-bookmarks/origin/*",
        }];
        let Fetched::Updated(refs) = selected(&specs, &["refs/heads/*old"], &heads)? else {
            panic!("wildcard missing")
        };
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].name, "refs/jj/remote-bookmarks/origin/a");
        assert_eq!(refs[0].new, Some(id));
        let absent = [FetchSpec {
            source: "refs/heads/missing",
            destination: "refs/jj/remote-bookmarks/origin/missing",
        }];
        assert!(
            matches!(selected(&absent, &[], &heads)?, Fetched::Missing(name) if name == absent[0].source)
        );
        assert!(
            matches!(selected(&absent, &["refs/heads/missing"], &heads)?, Fetched::Updated(refs) if refs.is_empty())
        );
        Ok(())
    }
}
