use crate::disk::{self, DiskImage};
use crate::image::{staged_update_locked, with_fs, Fs};
use moto_sdk::async_fs::{AccessPermissions, EntryId, FileSystem, Role, RolePermissions};
use std::fs::OpenOptions;
use std::io::{self, ErrorKind};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

pub fn parse_mode(value: &str) -> Option<RolePermissions> {
    fn triplet(value: &[u8]) -> Option<AccessPermissions> {
        match value {
            b"rwx" => Some(AccessPermissions::Rwx),
            b"rw-" => Some(AccessPermissions::Rw),
            b"r-x" => Some(AccessPermissions::Rx),
            b"r--" => Some(AccessPermissions::R),
            b"---" => Some(AccessPermissions::None),
            _ => None,
        }
    }

    let bytes = value.as_bytes();
    if bytes.len() != 9 {
        return None;
    }
    let permissions = RolePermissions::new(
        triplet(&bytes[0..3])?,
        triplet(&bytes[3..6])?,
        triplet(&bytes[6..9])?,
    );
    if !permissions.system.can_narrow_to(permissions.interactive)
        || !permissions.interactive.can_narrow_to(permissions.none)
    {
        return None;
    }
    Some(permissions)
}

pub(crate) async fn resolve_path(fs: &Fs, path: &Path) -> io::Result<EntryId> {
    let mut entry_id = motor_fs::ROOT_DIR_ID;
    for component in path.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        let name = name
            .to_str()
            .ok_or_else(|| io::Error::from(ErrorKind::InvalidInput))?;
        entry_id = fs
            .stat(Role::System, entry_id, name)
            .await?
            .ok_or_else(|| io::Error::from(ErrorKind::NotFound))?
            .0;
    }
    Ok(entry_id)
}

fn chmod_fs(disk: DiskImage, path: &Path, permissions: RolePermissions) -> io::Result<()> {
    with_fs(disk, async |fs| {
        let entry_id = resolve_path(fs, path).await?;
        fs.set_all_permissions_image_admin(Role::System, entry_id, permissions)
            .await?;
        fs.flush().await
    })
}

pub fn chmod_image(image: &Path, path: &Path, permissions: RolePermissions) -> io::Result<()> {
    crate::permissions::validate_path_mode(path, permissions)
        .map_err(|reason| io::Error::new(ErrorKind::InvalidInput, reason))?;
    let (lock, metadata) = disk::lock_image(image, true)?;
    if disk::is_qcow2_file(&lock)? {
        staged_update_locked(image, metadata, lock, |_, disk| {
            chmod_fs(disk, path, permissions)
        })
    } else {
        let rw_file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(image)?;
        if !disk::same_inode(&metadata, &rw_file.metadata()?) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "image changed while opening for edit",
            ));
        }
        chmod_fs(DiskImage::Raw(rw_file), path, permissions)
    }
}
