//! Compact old loose Git objects without changing their reachability.

use gix_pack::Bundle;
use std::{fs, io, path::Path, time::SystemTime};

use crate::{Result, cancellation::Cancellation, push_pack};

// A new pack can be opened by readers before the loose copies are removed.
// Small batches also bound temporary storage and indexing memory.
pub fn compact(
    repo: &gix::Repository,
    keep_newer: SystemTime,
    cancel: &Cancellation,
) -> Result<()> {
    let objects = repo.objects.store_ref().path();
    let pack_dir = objects.join("pack");
    fs::create_dir_all(&pack_dir)?;
    let mut batch = Vec::new();
    for prefix in fs::read_dir(objects)? {
        let prefix = prefix?;
        let name = prefix.file_name();
        let Some(prefix_hex) = name
            .to_str()
            .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        else {
            continue;
        };
        if !prefix.file_type()?.is_dir() {
            continue;
        }
        for entry in fs::read_dir(prefix.path())? {
            cancel.check()?;
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Ok(id) = gix::ObjectId::from_hex(format!("{prefix_hex}{name}").as_bytes()) else {
                continue;
            };
            if id.kind() != repo.object_hash() {
                continue;
            }
            match entry.metadata() {
                Ok(m) if m.modified()? <= keep_newer => batch.push((id, entry.path())),
                Ok(_) => continue,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            }
            if batch.len() >= 256 {
                pack_batch(repo, &pack_dir, &batch, cancel)?;
                batch.clear();
            }
        }
    }
    if !batch.is_empty() {
        pack_batch(repo, &pack_dir, &batch, cancel)?;
    }
    Ok(())
}

fn pack_batch(
    repo: &gix::Repository,
    dir: &Path,
    batch: &[(gix::ObjectId, std::path::PathBuf)],
    cancel: &Cancellation,
) -> Result<()> {
    let mut ids: Vec<_> = batch.iter().map(|(id, _)| *id).collect();
    ids.sort_unstable();
    let (reader, _) = push_pack::write_ids(repo, &ids, dir, u64::MAX, cancel)?.into_reader()?;
    let result = Bundle::write_to_directory(
        &mut io::BufReader::new(reader),
        Some(dir),
        &mut gix::progress::Discard,
        cancel.flag(),
        None::<&gix::Repository>,
        gix_pack::bundle::write::Options {
            object_hash: repo.object_hash(),
            ..Default::default()
        },
    )?;
    let bundle = result
        .to_bundle()
        .ok_or_else(|| io::Error::other("pack index was not installed"))??;
    if !ids.iter().all(|id| bundle.index.lookup(id).is_some()) {
        return Err(io::Error::other("installed pack is missing objects").into());
    }
    for path in [result.data_path.as_ref(), result.index_path.as_ref()]
        .into_iter()
        .flatten()
    {
        fs::File::open(path)?.sync_all()?;
    }
    // Persist the directory entries before deleting the loose copies.
    #[cfg(target_os = "motor")]
    {
        use std::os::fd::AsRawFd;
        let pack = fs::File::open(bundle.pack.path())?;
        moto_rt::fs::flush(pack.as_raw_fd())
            .map_err(|error| io::Error::other(format!("flushing installed pack: {error}")))?;
    }
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    for (_, path) in batch {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    if let Some(path) = result.keep_path {
        fs::remove_file(path)?;
    }
    Ok(())
}
