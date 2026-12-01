use crate::invalid;
use moto_sdk::async_runtime::LocalRuntime;
use moto_sdk::io::fs::{
    AccessPermissions as Access, EntryId, EntryKind, FsClient, RolePermissions,
};
use moto_sdk::{
    rt,
    sys::{ProcessStaticPage, caps::ProcessRole},
};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::rc::Rc;

pub fn role() -> ProcessRole {
    ProcessRole::from_caps(ProcessStaticPage::get().capabilities)
}

pub(crate) fn private_mode(dir: bool) -> RolePermissions {
    let own = if dir { Access::Rwx } else { Access::Rw };
    match role() {
        ProcessRole::System => RolePermissions::new(own, Access::None, Access::None),
        ProcessRole::Interactive => RolePermissions::new(Access::Rwx, own, Access::None),
        ProcessRole::None => RolePermissions::new(Access::Rwx, Access::Rwx, own),
    }
}

pub(crate) fn error(e: rt::Error) -> io::Error {
    io::Error::from_raw_os_error(e as i32)
}

pub(crate) async fn directory(fs: &Rc<FsClient>, path: &Path) -> io::Result<EntryId> {
    let path = path
        .to_str()
        .ok_or_else(|| invalid("non-UTF-8 directory"))?;
    let (id, kind) = fs.stat(path).await.map_err(error)?;
    if kind != EntryKind::Directory {
        return Err(invalid(format!("expected directory {path:?}")));
    }
    Ok(id)
}

pub(crate) fn split(path: &Path) -> io::Result<(&Path, &str)> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("invalid filename"))?;
    Ok((
        path.parent()
            .ok_or_else(|| invalid("missing parent directory"))?,
        name,
    ))
}

fn with_fs<T>(op: impl AsyncFnOnce(&Rc<FsClient>) -> io::Result<T>) -> io::Result<T> {
    LocalRuntime::new().block_on(async {
        let fs = FsClient::connect_with_backoff().await.map_err(error)?;
        op(&fs).await
    })
}

pub(crate) fn private_directory(name: &str) -> io::Result<PathBuf> {
    let parent = Path::new(match role() {
        ProcessRole::System => "/system/tmp",
        ProcessRole::Interactive => "/user/tmp",
        ProcessRole::None => "/none/tmp",
    });
    with_fs(async |fs| {
        fs.create_entry_with_permissions(
            directory(fs, parent).await?,
            EntryKind::Directory,
            name,
            private_mode(true),
        )
        .await
        .map_err(error)
    })?;
    Ok(parent.join(name))
}

pub(crate) fn file_id(file: &File) -> io::Result<EntryId> {
    let attr = rt::fs::get_file_attr(file.as_raw_fd()).map_err(error)?;
    Ok(EntryId::from(attr.entry_id))
}

pub(crate) fn private_file(path: &Path) -> io::Result<File> {
    let (parent, name) = split(path)?;
    with_fs(async |fs| {
        let parent = directory(fs, parent).await?;
        let id = fs
            .create_entry_with_permissions(parent, EntryKind::File, name, private_mode(false))
            .await
            .map_err(error)?;
        let opened = File::options()
            .write(true)
            .read(true)
            .open(path)
            .and_then(|file| {
                if file_id(&file)? != id {
                    return Err(invalid("staging file was replaced"));
                }
                Ok(file)
            });
        if opened.is_err() {
            let _ = fs.delete_entry(id).await;
        }
        opened
    })
}

pub(crate) fn rename_file(file: &File, dest: &Path) -> io::Result<()> {
    let (parent, name) = split(dest)?;
    with_fs(async |fs| {
        fs.move_entry(file_id(file)?, directory(fs, parent).await?, name)
            .await
            .map_err(error)
    })
}

pub(crate) fn remove_file(file: &File) -> io::Result<()> {
    with_fs(async |fs| fs.delete_entry(file_id(file)?).await.map_err(error))
}
