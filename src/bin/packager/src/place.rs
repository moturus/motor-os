use crate::format::{InstalledFile, permissions};
use crate::motor::{directory, error, private_mode, split};
use crate::{invalid, temp};
use moto_sdk::io::fs::{
    AccessPermissions as Access, EntryId, EntryKind, FsClient, ROOT_ID, Role, RolePermissions,
};
use moto_sdk::rt::Error;
use std::io::{self, Read};
use std::path::Path;
use std::rc::Rc;

async fn parent_directory(fs: &Rc<FsClient>, path: &Path) -> io::Result<EntryId> {
    match directory(fs, path).await {
        Ok(id) => return Ok(id),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut parent = ROOT_ID;
    let mut prefix = String::new();
    for name in path.to_str().unwrap().split('/').skip(1) {
        prefix.push('/');
        prefix.push_str(name);
        match fs.stat(&prefix).await {
            Ok((id, EntryKind::Directory)) => parent = id,
            Ok(_) => return Err(invalid(format!("expected directory {prefix:?}"))),
            Err(Error::NotFound) => {
                let mode = fs.metadata(parent).await.map_err(error)?.permissions()?;
                parent = match fs
                    .create_entry_with_permissions(parent, EntryKind::Directory, name, mode)
                    .await
                {
                    Ok(id) => id,
                    Err(Error::AlreadyInUse) => directory(fs, Path::new(&prefix)).await?,
                    Err(e) => return Err(error(e)),
                };
            }
            Err(e) => return Err(error(e)),
        }
    }
    Ok(parent)
}

async fn write_file(fs: &Rc<FsClient>, id: EntryId, input: &mut dyn Read) -> io::Result<()> {
    let mut buf = [0; 32 * 1024];
    let mut offset = 0;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        let mut pending = &buf[..n];
        while !pending.is_empty() {
            let wrote = fs.write(id, offset, pending).await.map_err(error)?;
            if wrote == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            offset += wrote as u64;
            pending = &pending[wrote..];
        }
    }
}

pub(crate) async fn finalize(
    fs: &Rc<FsClient>,
    id: EntryId,
    mode: RolePermissions,
    role: Role,
) -> io::Result<()> {
    // Motor allows rw- -> r-x -> rwx for the caller's own file access.
    if mode.get(role) == Access::Rwx {
        fs.set_permissions(id, Access::Rx).await.map_err(error)?;
    }
    fs.set_all_permissions(id, mode).await.map_err(error)
}

pub(crate) async fn install(
    fs: &Rc<FsClient>,
    item: &InstalledFile,
    data: &mut dyn Read,
    role: Role,
    published: &mut Vec<String>,
) -> io::Result<()> {
    let (dir, name) = split(Path::new(&item.destination))?;
    let parent = parent_directory(fs, dir).await?;
    // A private directory keeps even a final None-writable file inaccessible
    // by name until its atomic rename. All mutations address the created IDs.
    let stage = fs
        .create_entry_with_permissions(
            parent,
            EntryKind::Directory,
            &temp::unique_name()?,
            private_mode(true),
        )
        .await
        .map_err(error)?;
    let result = async {
        let file = fs
            .create_entry_with_permissions(stage, EntryKind::File, "data", private_mode(false))
            .await
            .map_err(error)?;
        let result = async {
            write_file(fs, file, data).await?;
            finalize(fs, file, permissions(&item.mode)?, role).await?;
            fs.move_entry(file, parent, name).await.map_err(error)?;
            published.push(item.destination.clone());
            Ok(())
        }
        .await;
        if result.is_err()
            && let Err(e) = fs.delete_entry(file).await
        {
            eprintln!("installer: cannot remove staged file: {e}");
        }
        result
    }
    .await;
    let cleanup = fs.delete_entry(stage).await.map_err(error);
    if let Err(e) = &cleanup {
        eprintln!("installer: cannot remove destination staging directory: {e}");
    }
    result.and(cleanup)
}
