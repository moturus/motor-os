//! SFTP server implementation.
//!
//! Protocol: https://www.ietf.org/proceedings/50/I-D/secsh-filexfer-00.txt

use russh_sftp::protocol::{
    File, FileAttributes, Handle, Name, OpenFlags, Packet, Status, StatusCode, Version,
};
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

#[cfg(target_os = "motor")]
use crate::motor_fs::{io_error, with_client};
#[cfg(unix)]
use crate::permissions::unix_mode;
#[cfg(target_os = "motor")]
use crate::permissions::{Access, NormalizedMode};
use crate::sftp_extensions::{POSIX_RENAME, POSIX_RENAME_VERSION, decode_posix_rename};

#[derive(Default)]
pub struct SftpSession {
    version: Option<u32>,

    // Handle: u64 as hex.
    open_files: HashMap<String, OpenFile>,
    // Handle: u64 as hex -> open directory, read incrementally by readdir.
    open_dirs: HashMap<String, tokio::fs::ReadDir>,
    next_id: u64,
}

struct OpenFile {
    file: tokio::fs::File,
    #[cfg(target_os = "motor")]
    entry_id: moto_sdk::io::fs::EntryId,
    path: String,
    writable: bool,
    pending_permissions: Option<SavedPermissions>,
}

#[cfg(unix)]
type SavedPermissions = u32;

#[cfg(target_os = "motor")]
type SavedPermissions = moto_sdk::io::fs::RolePermissions;

impl SftpSession {
    fn new_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en-US".to_string(),
    }
}

fn io_status(err: &std::io::Error) -> StatusCode {
    match err.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        std::io::ErrorKind::InvalidInput | std::io::ErrorKind::InvalidData => {
            StatusCode::BadMessage
        }
        std::io::ErrorKind::Unsupported => StatusCode::OpUnsupported,
        _ => StatusCode::Failure,
    }
}

// No-replace fallback for platforms and filesystems without an atomic
// primitive: check-then-rename, racy the same way OpenSSH's sftp-server is.
#[cfg(unix)]
fn rename_noreplace_emulated(oldpath: &str, newpath: &str) -> Result<(), StatusCode> {
    if std::fs::symlink_metadata(newpath).is_ok() {
        return Err(StatusCode::Failure);
    }
    std::fs::rename(oldpath, newpath).map_err(|error| io_status(&error))
}

#[cfg(target_os = "linux")]
fn rename_noreplace(oldpath: &str, newpath: &str) -> Result<(), StatusCode> {
    use std::ffi::CString;

    let old = CString::new(oldpath).map_err(|_| StatusCode::BadMessage)?;
    let new = CString::new(newpath).map_err(|_| StatusCode::BadMessage)?;
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            old.as_ptr(),
            libc::AT_FDCWD,
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    match error.raw_os_error() {
        // Filesystems without RENAME_NOREPLACE support (NFS < 4.2, some
        // FUSE/overlayfs mounts) report EINVAL; pre-renameat2 kernels ENOSYS.
        Some(libc::EINVAL) | Some(libc::ENOSYS) => rename_noreplace_emulated(oldpath, newpath),
        _ => Err(io_status(&error)),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn rename_noreplace(oldpath: &str, newpath: &str) -> Result<(), StatusCode> {
    rename_noreplace_emulated(oldpath, newpath)
}

#[cfg(target_os = "motor")]
fn rename_noreplace(oldpath: &str, newpath: &str) -> Result<(), StatusCode> {
    moto_sdk::rt::fs::move_noreplace(oldpath, newpath).map_err(|error| match error {
        // rt.vdso reports a missing source or destination parent as
        // InvalidFilename (rt_fs.rs move_path), not NotFound.
        moto_sdk::rt::Error::NotFound | moto_sdk::rt::Error::InvalidFilename => {
            StatusCode::NoSuchFile
        }
        moto_sdk::rt::Error::NotAllowed => StatusCode::PermissionDenied,
        moto_sdk::rt::Error::NotImplemented => StatusCode::OpUnsupported,
        _ => StatusCode::Failure,
    })
}

fn permission_mode(attrs: &FileAttributes) -> Result<Option<u32>, StatusCode> {
    if attrs.size.is_some() || attrs.uid.is_some() || attrs.gid.is_some() {
        return Err(StatusCode::OpUnsupported);
    }
    // Motor has no API for setting file timestamps. OpenSSH's `put -p` sends
    // them together with the mode, so accept the timestamps and preserve the
    // supported permission attribute instead of rejecting the whole request.
    Ok(attrs.permissions.map(|mode| mode & 0o777))
}

#[cfg(unix)]
async fn set_path_permissions(path: &str, mode: SavedPermissions) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(unix_mode(mode))).await
}

#[cfg(unix)]
async fn set_file_permissions(
    file: &OpenFile,
    permissions: SavedPermissions,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.file
        .set_permissions(std::fs::Permissions::from_mode(unix_mode(permissions)))
        .await
}

#[cfg(unix)]
async fn open_file(
    path: &str,
    pflags: OpenFlags,
    requested_mode: Option<u32>,
    _preserve_attributes: bool,
) -> std::io::Result<OpenFile> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let writable = pflags.intersects(OpenFlags::WRITE);
    let mut options: std::fs::OpenOptions = pflags.into();
    // Opening with TRUNCATE would destroy data before the file is narrowed.
    // Open first, restrict through the handle, and truncate only afterwards.
    if writable {
        options.truncate(false);
    }
    options.mode(0o600);
    let file = tokio::fs::OpenOptions::from(options).open(path).await?;
    let original_mode = file.metadata().await?.permissions().mode() & 0o777;
    if writable {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .await?;
        if pflags.contains(OpenFlags::TRUNCATE)
            && let Err(error) = file.set_len(0).await
        {
            let _ = file
                .set_permissions(std::fs::Permissions::from_mode(original_mode))
                .await;
            return Err(error);
        }
    }
    let mut open_file = OpenFile {
        file,
        path: path.to_owned(),
        writable,
        pending_permissions: None,
    };
    if writable {
        open_file.pending_permissions =
            Some(requested_mode.map(unix_mode).unwrap_or(original_mode));
    }
    Ok(open_file)
}

#[cfg(unix)]
async fn create_directory(path: &str, mode: Option<u32>) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    let path = path.to_owned();
    let mode = unix_mode(mode.unwrap_or(0o700));
    tokio::task::spawn_blocking(move || {
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(mode).create(path)
    })
    .await
    .map_err(std::io::Error::other)?
}

#[cfg(unix)]
async fn file_attributes(
    _path: &str,
    metadata: &std::fs::Metadata,
) -> Result<FileAttributes, StatusCode> {
    Ok(FileAttributes::from(metadata))
}

#[cfg(unix)]
async fn handle_attributes(
    _file: &OpenFile,
    metadata: &std::fs::Metadata,
) -> Result<FileAttributes, StatusCode> {
    Ok(FileAttributes::from(metadata))
}

#[cfg(target_os = "motor")]
fn current_role() -> moto_sdk::io::fs::Role {
    match moto_sdk::sys::caps::ProcessRole::from_caps(
        moto_sdk::sys::ProcessStaticPage::get().capabilities,
    ) {
        moto_sdk::sys::caps::ProcessRole::System => moto_sdk::io::fs::Role::System,
        moto_sdk::sys::caps::ProcessRole::Interactive => moto_sdk::io::fs::Role::Interactive,
        moto_sdk::sys::caps::ProcessRole::None => moto_sdk::io::fs::Role::None,
    }
}

#[cfg(target_os = "motor")]
fn to_motor_access(access: Access) -> moto_sdk::io::fs::AccessPermissions {
    match access {
        Access::None => moto_sdk::io::fs::AccessPermissions::None,
        Access::R => moto_sdk::io::fs::AccessPermissions::R,
        Access::Rw => moto_sdk::io::fs::AccessPermissions::Rw,
        Access::Rx => moto_sdk::io::fs::AccessPermissions::Rx,
        Access::Rwx => moto_sdk::io::fs::AccessPermissions::Rwx,
    }
}

#[cfg(target_os = "motor")]
fn from_motor_access(access: moto_sdk::io::fs::AccessPermissions) -> Access {
    match access {
        moto_sdk::io::fs::AccessPermissions::None => Access::None,
        moto_sdk::io::fs::AccessPermissions::R => Access::R,
        moto_sdk::io::fs::AccessPermissions::Rw => Access::Rw,
        moto_sdk::io::fs::AccessPermissions::Rx => Access::Rx,
        moto_sdk::io::fs::AccessPermissions::Rwx => Access::Rwx,
    }
}

#[cfg(target_os = "motor")]
fn translated_permissions(
    mut permissions: moto_sdk::io::fs::RolePermissions,
    mode: u32,
    directory: bool,
) -> moto_sdk::io::fs::RolePermissions {
    use moto_sdk::io::fs::Role;

    let normalized = NormalizedMode::from_posix(mode, directory);
    let owner = to_motor_access(normalized.owner);
    let public = to_motor_access(normalized.public);
    match current_role() {
        Role::System => {
            permissions.system = owner;
            permissions.interactive = public;
            permissions.none = public;
        }
        Role::Interactive => {
            permissions.interactive = owner;
            permissions.none = public;
        }
        Role::None => permissions.none = owner,
    }
    permissions
}

#[cfg(target_os = "motor")]
fn protected_tree(absolute: &str) -> bool {
    let path = std::path::Path::new(absolute);
    path.starts_with("/user") || path.starts_with("/system")
}

#[cfg(target_os = "motor")]
fn new_permissions(
    path: &str,
    mode: u32,
    kind: moto_sdk::io::fs::EntryKind,
    preserve: bool,
) -> std::io::Result<SavedPermissions> {
    use moto_sdk::io::fs::{AccessPermissions, EntryKind};
    let mut permissions = translated_permissions(
        SavedPermissions::all(AccessPermissions::Rwx),
        mode,
        kind == EntryKind::Directory,
    );
    if permissions.none.can_write() && protected_tree(&canonicalize_lexical(path)) {
        if preserve {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        permissions.none = permissions.none.meet(AccessPermissions::Rx);
    }
    Ok(permissions)
}

#[cfg(target_os = "motor")]
fn staging_permissions() -> moto_sdk::io::fs::RolePermissions {
    use moto_sdk::io::fs::{AccessPermissions, Role, RolePermissions};

    match current_role() {
        Role::System => RolePermissions::new(
            AccessPermissions::Rw,
            AccessPermissions::None,
            AccessPermissions::None,
        ),
        Role::Interactive => RolePermissions::new(
            AccessPermissions::Rwx,
            AccessPermissions::Rw,
            AccessPermissions::None,
        ),
        Role::None => RolePermissions::new(
            AccessPermissions::Rwx,
            AccessPermissions::Rwx,
            AccessPermissions::Rw,
        ),
    }
}

#[cfg(target_os = "motor")]
fn narrow_lower_roles(
    mut permissions: moto_sdk::io::fs::RolePermissions,
) -> moto_sdk::io::fs::RolePermissions {
    use moto_sdk::io::fs::{AccessPermissions, Role};

    match current_role() {
        Role::System => {
            permissions.interactive = AccessPermissions::None;
            permissions.none = AccessPermissions::None;
        }
        Role::Interactive => permissions.none = AccessPermissions::None,
        Role::None => {}
    }
    permissions
}

/// Whether installing `mode` on an existing file would take read access away
/// from a lower role, that is, whether the file's current mode would expose
/// the upload's contents to a role the client excluded.
#[cfg(target_os = "motor")]
fn would_expose_private_data(permissions: moto_sdk::io::fs::RolePermissions, mode: u32) -> bool {
    use moto_sdk::io::fs::Role;

    let requested = translated_permissions(permissions, mode, false);
    let loses_read =
        |role: Role| permissions.get(role).can_read() && !requested.get(role).can_read();
    match current_role() {
        Role::System => loses_read(Role::Interactive) || loses_read(Role::None),
        Role::Interactive => loses_read(Role::None),
        Role::None => false,
    }
}

#[cfg(target_os = "motor")]
async fn path_permissions(path: &str) -> std::io::Result<moto_sdk::io::fs::RolePermissions> {
    let path = canonicalize_lexical(path);
    with_client(async move |client| {
        let (entry_id, _) = client.stat(&path).await?;
        client.metadata(entry_id).await
    })
    .await?
    .permissions()
}

#[cfg(target_os = "motor")]
async fn set_path_permissions(path: &str, permissions: SavedPermissions) -> std::io::Result<()> {
    let path = canonicalize_lexical(path);
    with_client(async move |client| {
        let (entry_id, _) = client.stat(&path).await?;
        client.set_all_permissions(entry_id, permissions).await
    })
    .await
}

#[cfg(target_os = "motor")]
async fn set_file_permissions(
    file: &OpenFile,
    permissions: SavedPermissions,
) -> std::io::Result<()> {
    let entry_id = file.entry_id;
    with_client(async move |client| client.set_all_permissions(entry_id, permissions).await).await
}

#[cfg(target_os = "motor")]
async fn create_motor_entry(
    path: &str,
    kind: moto_sdk::io::fs::EntryKind,
    permissions: SavedPermissions,
) -> std::io::Result<()> {
    use moto_sdk::io::fs::EntryKind;
    use std::path::Path;

    let absolute = canonicalize_lexical(path);
    let path = Path::new(&absolute);
    let parent = path.parent().and_then(Path::to_str).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid SFTP path")
    })?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid SFTP file name")
        })?;
    let parent = parent.to_owned();
    let name = name.to_owned();
    with_client(async move |client| {
        let (parent_id, parent_kind) = client.stat(&parent).await?;
        if parent_kind != EntryKind::Directory {
            return Err(moto_sdk::rt::Error::InvalidArgument);
        }
        client
            .create_entry_with_permissions(parent_id, kind, &name, permissions)
            .await
            .map(|_| ())
    })
    .await
}

#[cfg(target_os = "motor")]
async fn open_file(
    path: &str,
    pflags: OpenFlags,
    requested_mode: Option<u32>,
    preserve_attributes: bool,
) -> std::io::Result<OpenFile> {
    let writable = pflags.intersects(OpenFlags::WRITE);
    let mut original = match path_permissions(path).await {
        Ok(permissions) => Some(permissions),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) if !tokio::fs::try_exists(path).await.unwrap_or(false) => None,
        Err(error) => return Err(error),
    };
    if original.is_some() && pflags.contains(OpenFlags::CREATE | OpenFlags::EXCLUDE) {
        return Err(std::io::ErrorKind::AlreadyExists.into());
    }

    let mut actual_flags = pflags;
    let mut pending_permissions = None;
    if writable && original.is_none() && pflags.contains(OpenFlags::CREATE) {
        use moto_sdk::io::fs::EntryKind;
        // Check the final mode before creating even the private staging file.
        let final_mode = match requested_mode {
            Some(mode) => new_permissions(path, mode, EntryKind::File, preserve_attributes)?,
            None => staging_permissions(),
        };
        match create_motor_entry(path, EntryKind::File, staging_permissions()).await {
            Ok(()) => pending_permissions = Some(final_mode),
            Err(_error)
                if !pflags.contains(OpenFlags::EXCLUDE)
                    && tokio::fs::try_exists(path).await.unwrap_or(false) =>
            {
                original = Some(path_permissions(path).await?);
            }
            Err(error) => return Err(error),
        }
    }
    if original.is_some() || (writable && pflags.contains(OpenFlags::CREATE)) {
        // The entry exists now, found above or just created. A path that
        // vanishes before the open fails instead of creating a file whose
        // mode nothing manages.
        actual_flags.remove(OpenFlags::CREATE | OpenFlags::EXCLUDE);
    }
    let mut options: std::fs::OpenOptions = actual_flags.into();
    options.truncate(false);
    let path_owned = path.to_owned();
    let (file, entry_id) = tokio::task::spawn_blocking(move || {
        use std::os::fd::AsRawFd;
        let file = options.open(path_owned)?;
        let entry_id = moto_sdk::rt::fs::get_file_attr(file.as_raw_fd())
            .map_err(io_error)?
            .entry_id;
        Ok::<_, std::io::Error>((tokio::fs::File::from_std(file), entry_id))
    })
    .await
    .map_err(std::io::Error::other)??;
    let mut open_file = OpenFile {
        file,
        entry_id,
        path: path.to_owned(),
        writable,
        pending_permissions,
    };
    // OPEN's mode is a creation hint. An existing file keeps its installed
    // mode unless an explicit SETSTAT/FSETSTAT follows, and a read-only open
    // never changes one.
    let mut narrowed = None;
    if writable && original.is_some() {
        let permissions = installed_permissions(&open_file).await?;
        if !permissions.get(current_role()).can_write() {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        if let Some(mode) = requested_mode {
            if preserve_attributes {
                // OpenSSH's put -p/scp -p install the mode after the contents.
                // A mode change the filesystem would refuse fails the open
                // instead, before the upload truncates the file.
                stage_file_mode(&mut open_file, permissions, mode, Some(path)).await?;
                narrowed = Some(permissions);
            } else if would_expose_private_data(permissions, mode) {
                // Hide the file from the lower roles before any contents move.
                // The caller's own byte keeps the installed mode: the upload
                // needs its write access, which a file mode with `x` or
                // without `w` loses.
                set_file_permissions(&open_file, narrow_lower_roles(permissions)).await?;
                narrowed = Some(permissions);
            }
        }
    }
    if pflags.contains(OpenFlags::TRUNCATE)
        && let Err(error) = open_file.file.set_len(0).await
    {
        // Nothing has been written: the lower roles get their access back.
        if let Some(permissions) = narrowed {
            let _ = set_file_permissions(&open_file, permissions).await;
        }
        return Err(error);
    }
    Ok(open_file)
}

#[cfg(target_os = "motor")]
async fn create_directory(path: &str, mode: Option<u32>) -> std::io::Result<()> {
    use moto_sdk::io::fs::EntryKind;
    let permissions = new_permissions(path, mode.unwrap_or(0o700), EntryKind::Directory, false)?;
    create_motor_entry(path, EntryKind::Directory, permissions).await
}

#[cfg(target_os = "motor")]
async fn file_attributes(
    path: &str,
    metadata: &std::fs::Metadata,
) -> Result<FileAttributes, StatusCode> {
    let permissions = path_permissions(path).await.map_err(|error| {
        log::warn!("stat permissions for {path}: {error}");
        io_status(&error)
    })?;
    Ok(role_attributes(permissions, metadata))
}

/// The attributes of an open handle: its mode follows the entry it opened,
/// whatever its path names by now.
#[cfg(target_os = "motor")]
async fn handle_attributes(
    file: &OpenFile,
    metadata: &std::fs::Metadata,
) -> Result<FileAttributes, StatusCode> {
    let permissions = installed_permissions(file).await.map_err(|error| {
        log::warn!("fstat permissions for {}: {error}", file.path);
        io_status(&error)
    })?;
    Ok(role_attributes(permissions, metadata))
}

#[cfg(target_os = "motor")]
fn role_attributes(
    permissions: moto_sdk::io::fs::RolePermissions,
    metadata: &std::fs::Metadata,
) -> FileAttributes {
    use moto_sdk::io::fs::Role;

    let directory = metadata.is_dir();
    let (owner, public) = match current_role() {
        Role::System => {
            let lower = from_motor_access(permissions.interactive)
                .intersect(from_motor_access(permissions.none), directory);
            (from_motor_access(permissions.system), lower)
        }
        Role::Interactive => (
            from_motor_access(permissions.interactive),
            from_motor_access(permissions.none),
        ),
        Role::None => (from_motor_access(permissions.none), Access::None),
    };
    let mut attrs = FileAttributes::from(metadata);
    let kind = if directory { 0o040000 } else { 0o100000 };
    attrs.permissions = Some(kind | NormalizedMode { owner, public }.reported_posix());
    attrs
}

#[cfg(unix)]
fn updated_permissions(
    _current: SavedPermissions,
    mode: u32,
    _directory: bool,
) -> SavedPermissions {
    unix_mode(mode)
}

#[cfg(target_os = "motor")]
fn updated_permissions(current: SavedPermissions, mode: u32, directory: bool) -> SavedPermissions {
    translated_permissions(current, mode, directory)
}

/// The mode a handle's file has on disk right now.
#[cfg(unix)]
async fn installed_permissions(file: &OpenFile) -> std::io::Result<SavedPermissions> {
    use std::os::unix::fs::PermissionsExt;
    Ok(file.file.metadata().await?.permissions().mode() & 0o777)
}

#[cfg(target_os = "motor")]
async fn installed_permissions(file: &OpenFile) -> std::io::Result<SavedPermissions> {
    let entry_id = file.entry_id;
    with_client(async move |client| client.metadata(entry_id).await)
        .await?
        .permissions()
}

#[cfg(unix)]
fn upload_permissions(
    current: SavedPermissions,
    requested: SavedPermissions,
) -> std::io::Result<SavedPermissions> {
    Ok((current & requested) | 0o600)
}

#[cfg(target_os = "motor")]
fn upload_permissions(
    mut current: SavedPermissions,
    requested: SavedPermissions,
) -> std::io::Result<SavedPermissions> {
    use moto_sdk::io::fs::Role;
    // A writable caller is at Rw or Rwx, from which every normalized file
    // mode is permitted. Check the higher-role ceiling before deferring it.
    if !current.get(current_role()).can_write()
        || !requested.system.can_narrow_to(requested.interactive)
        || !requested.interactive.can_narrow_to(requested.none)
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    match current_role() {
        Role::System => {
            current.interactive = current.interactive.meet(requested.interactive);
            current.none = current.none.meet(requested.none);
        }
        Role::Interactive => current.none = current.none.meet(requested.none),
        Role::None => {}
    }
    Ok(current)
}

/// Authorize now and narrow lower roles before acknowledging the request.
/// Finalization may remove the writer's access, so it waits until close.
async fn apply_file_mode(
    file: &mut OpenFile,
    mode: u32,
    known_path: Option<&str>,
) -> std::io::Result<()> {
    let current = installed_permissions(file).await?;
    stage_file_mode(file, current, mode, known_path).await
}

async fn stage_file_mode(
    file: &mut OpenFile,
    current: SavedPermissions,
    mode: u32,
    _known_path: Option<&str>,
) -> std::io::Result<()> {
    let requested = updated_permissions(current, mode, false);
    if file.writable {
        let staging = upload_permissions(current, requested)?;
        // The staging mode omits new grants, so sys-io cannot reject a forbidden
        // final mode yet. FSETSTAT has only a handle and its path may be stale.
        #[cfg(target_os = "motor")]
        if requested.none.can_write() && !current.none.can_write() {
            let path = canonicalize_lexical(_known_path.unwrap_or(&file.path));
            if protected_tree(&path) {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            if _known_path.is_none() {
                let (id, _) = with_client(async move |client| client.stat(&path).await).await?;
                if id != file.entry_id {
                    return Err(std::io::ErrorKind::PermissionDenied.into());
                }
            }
        }
        set_file_permissions(file, staging).await?;
        file.pending_permissions = Some(requested);
        Ok(())
    } else {
        set_file_permissions(file, requested).await
    }
}

async fn apply_path_mode(path: &str, mode: u32, directory: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    let permissions = unix_mode(mode);
    #[cfg(unix)]
    let _ = directory;
    #[cfg(target_os = "motor")]
    let permissions = translated_permissions(path_permissions(path).await?, mode, directory);
    set_path_permissions(path, permissions).await
}

impl russh_sftp::server::Handler for SftpSession {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        version: u32,
        extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        if self.version.is_some() {
            log::error!("duplicate SSH_FXP_VERSION packet");
            return Err(StatusCode::ConnectionLost);
        }

        self.version = Some(version);
        log::info!("version: {:?}, extensions: {:?}", self.version, extensions);
        let mut response = Version::new();
        response
            .extensions
            .insert(POSIX_RENAME.to_owned(), POSIX_RENAME_VERSION.to_owned());
        Ok(response)
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        if let Some(mut open_file) = self.open_files.remove(&handle) {
            // Tokio accepts writes into an internal buffer before its blocking
            // file operation completes. SSH_FXP_CLOSE must not acknowledge the
            // handle until those writes have reached the underlying file.
            open_file.file.flush().await.map_err(|err| {
                log::warn!("close: flush '{handle}' failed: {err:?}");
                io_status(&err)
            })?;
            if let Some(permissions) = open_file.pending_permissions {
                set_file_permissions(&open_file, permissions)
                    .await
                    .map_err(|err| {
                        log::warn!("close: permissions '{handle}' failed: {err:?}");
                        io_status(&err)
                    })?;
            }
            log::info!("close {handle}: Ok");
            Ok(ok_status(id))
        } else if self.open_dirs.remove(&handle).is_some() {
            log::info!("close {handle}: Ok");
            Ok(ok_status(id))
        } else {
            log::warn!("close: handle: '{handle}' not found");
            Err(StatusCode::BadMessage)
        }
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let read_dir = tokio::fs::read_dir(path.as_str()).await.map_err(|err| {
            log::warn!("opendir: '{path}': Err: {err:?}");
            StatusCode::NoSuchFile
        })?;

        let handle = format!("{:x}", self.new_id());
        if let Some(_prev) = self.open_dirs.insert(handle.clone(), read_dir) {
            log::warn!("opendir: dropping prev handle for '{path}'");
        }

        log::info!("opendir: {path}: Ok {handle}");
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        // Number of entries returned per readdir reply. The client keeps calling
        // readdir until it gets EOF, so we stream the directory in batches rather
        // than buffering the whole listing.
        const BATCH: usize = 64;

        let Some(read_dir) = self.open_dirs.get_mut(&handle) else {
            log::warn!("readdir {handle}: Err: not found");
            return Err(StatusCode::BadMessage);
        };

        let mut files = Vec::new();
        while files.len() < BATCH {
            match read_dir.next_entry().await {
                Ok(Some(entry)) => {
                    let Ok(filename) = entry.file_name().into_string() else {
                        log::warn!("Entry '{:?}' has non-Utf8 filename", entry.file_name());
                        continue;
                    };
                    let attrs = match entry.metadata().await {
                        Ok(metadata) => match entry.path().to_str() {
                            Some(path) => file_attributes(path, &metadata).await,
                            None => continue,
                        },
                        Err(err) => Err(io_status(&err)),
                    };
                    match attrs {
                        Ok(attrs) => files.push(File::new(filename, attrs)),
                        // Removed since it was listed, as OpenSSH's sftp-server
                        // assumes of any lstat failure.
                        Err(StatusCode::NoSuchFile) => continue,
                        // Anything else (e.g. refused under memory pressure) is
                        // an error, not a silently shorter listing.
                        Err(status) => {
                            log::warn!(
                                "readdir {handle}: attributes of '{filename}' failed: {status:?}"
                            );
                            return Err(status);
                        }
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    log::warn!("readdir {handle}: next_entry failed: {err:?}");
                    return Err(io_status(&err));
                }
            }
        }

        // No more entries: signal end of directory.
        if files.is_empty() {
            log::info!("readdir {handle}: Eof");
            return Err(StatusCode::Eof);
        }

        log::warn!("readdir {handle}: Ok, {} entries", files.len());
        Ok(Name { id, files })
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let canonical = canonicalize_lexical(&path);
        log::info!("realpath: {path} -> {canonical}");
        Ok(Name {
            id,
            files: vec![File::dummy(canonical)],
        })
    }

    /// Called on SSH_FXP_OPEN
    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        if !pflags.intersects(OpenFlags::READ | OpenFlags::WRITE) {
            log::warn!("open: {filename}: missing read/write flag in 0x{pflags:x}");
            return Err(StatusCode::BadMessage);
        }

        let requested_mode = permission_mode(&attrs)?;
        let preserve_attributes = attrs.atime.is_some() || attrs.mtime.is_some();
        let file = open_file(&filename, pflags, requested_mode, preserve_attributes)
            .await
            .map_err(|error| {
                log::warn!("open: {filename}: {error}");
                io_status(&error)
            })?;

        let handle = format!("{:x}", self.new_id());
        assert!(self.open_files.insert(handle.clone(), file,).is_none());

        log::info!("open: {filename}: Ok {handle}");
        Ok(Handle { id, handle })
    }

    /// Called on SSH_FXP_READ
    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<russh_sftp::protocol::Data, Self::Error> {
        let Some(open_file) = self.open_files.get_mut(&handle) else {
            log::warn!("read {handle}: Err: not found");
            return Err(StatusCode::BadMessage);
        };

        open_file
            .file
            .seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|err| {
                log::warn!("seek {handle} {offset} failed: {err:?}");
                StatusCode::Eof
            })?;

        let mut data = vec![0; len as usize];
        let mut total_read = 0;
        loop {
            if total_read >= data.len() {
                break;
            }
            let num_read = open_file
                .file
                .read(&mut data.as_mut_slice()[total_read..])
                .await
                .map_err(|err| {
                    log::warn!("read {handle} failed: {err:?}");
                    StatusCode::Failure
                })?;

            if num_read == 0 {
                if total_read == 0 {
                    return Err(StatusCode::Eof);
                } else {
                    break;
                }
            }

            total_read += num_read;
        }

        data.resize(total_read, 0);

        log::debug!("read {handle} Ok: {total_read} bytes read");
        Ok(russh_sftp::protocol::Data { id, data })
    }

    /// Called on SSH_FXP_WRITE
    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let Some(open_file) = self.open_files.get_mut(&handle) else {
            log::warn!("write {handle}: Err: not found");
            return Err(StatusCode::BadMessage);
        };

        open_file
            .file
            .seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|err| {
                log::warn!("write: seek {handle} {offset} failed: {err:?}");
                io_status(&err)
            })?;

        open_file.file.write_all(&data).await.map_err(|err| {
            log::warn!("write {handle} at {offset} failed: {err:?}");
            io_status(&err)
        })?;

        log::debug!("write {handle} Ok: {} bytes at {offset}", data.len());
        Ok(ok_status(id))
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let Some(mode) = permission_mode(&attrs)? else {
            return Ok(ok_status(id));
        };
        #[cfg(target_os = "motor")]
        let entry_id = {
            let absolute = canonicalize_lexical(&path);
            with_client(async move |client| client.stat(&absolute).await.map(|(id, _)| id))
                .await
                .map_err(|error| io_status(&error))?
        };
        // An open upload installs the mode at close, after its contents. The
        // handles on one entry share its staging chmod and deferred mode.
        let mut uploads = self.open_files.values_mut().filter(|file| {
            #[cfg(unix)]
            let matches = file.path == path;
            #[cfg(target_os = "motor")]
            let matches = file.entry_id == entry_id;
            file.writable && matches
        });
        if let Some(first) = uploads.next() {
            apply_file_mode(first, mode, Some(&path))
                .await
                .map_err(|error| io_status(&error))?;
            let pending = first.pending_permissions;
            for file in uploads {
                file.pending_permissions = pending;
            }
            return Ok(ok_status(id));
        }
        let metadata = tokio::fs::metadata(&path).await.map_err(|error| {
            log::warn!("setstat metadata {path}: {error}");
            io_status(&error)
        })?;
        apply_path_mode(&path, mode, metadata.is_dir())
            .await
            .map_err(|error| {
                log::warn!("setstat {path}: {error}");
                io_status(&error)
            })?;
        Ok(ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        mut attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let Some(file) = self.open_files.get_mut(&handle) else {
            return Err(StatusCode::BadMessage);
        };
        // OpenSSH scp pins each in-place upload to its last acknowledged byte.
        let size = attrs.size.take();
        let mode = permission_mode(&attrs)?;
        if let Some(mode) = mode {
            apply_file_mode(file, mode, None).await.map_err(|error| {
                log::warn!("fsetstat permissions {handle}: {error}");
                io_status(&error)
            })?;
        }
        if let Some(size) = size {
            file.file.set_len(size).await.map_err(|error| {
                log::warn!("fsetstat size {handle}: {error}");
                io_status(&error)
            })?;
        }
        Ok(ok_status(id))
    }

    async fn fstat(
        &mut self,
        id: u32,
        handle: String,
    ) -> Result<russh_sftp::protocol::Attrs, Self::Error> {
        let Some(file) = self.open_files.get(&handle) else {
            return Err(StatusCode::BadMessage);
        };
        let metadata = file.file.metadata().await.map_err(|error| {
            log::warn!("fstat {handle}: {error}");
            io_status(&error)
        })?;
        Ok(russh_sftp::protocol::Attrs {
            id,
            attrs: handle_attributes(file, &metadata).await?,
        })
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let mode = permission_mode(&attrs)?;
        create_directory(&path, mode).await.map_err(|error| {
            log::warn!("mkdir {path}: {error}");
            io_status(&error)
        })?;
        Ok(ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        tokio::fs::remove_file(&filename).await.map_err(|error| {
            log::warn!("remove {filename}: {error}");
            io_status(&error)
        })?;
        Ok(ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        tokio::fs::remove_dir(&path).await.map_err(|error| {
            log::warn!("rmdir {path}: {error}");
            io_status(&error)
        })?;
        Ok(ok_status(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        // The no-replace rename is a synchronous filesystem call; keep it off
        // the single-threaded runtime like the tokio::fs-based handlers.
        let (old, new) = (oldpath.clone(), newpath.clone());
        tokio::task::spawn_blocking(move || rename_noreplace(&old, &new))
            .await
            .map_err(|error| {
                log::warn!("rename {oldpath} -> {newpath}: {error}");
                StatusCode::Failure
            })?
            .inspect_err(|error| {
                log::warn!("rename {oldpath} -> {newpath}: {error}");
            })?;
        Ok(ok_status(id))
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        if request != POSIX_RENAME {
            return Err(StatusCode::OpUnsupported);
        }
        let (oldpath, newpath) = decode_posix_rename(data).map_err(|error| {
            log::warn!("invalid {POSIX_RENAME} request: {error}");
            StatusCode::BadMessage
        })?;
        // motor-fs's replacing move deletes an existing empty-directory
        // destination whatever the source kind is; POSIX rename fails
        // mismatched kinds (EISDIR/ENOTDIR), and the kernel enforces that on
        // the other platforms.
        #[cfg(target_os = "motor")]
        if let Ok(new_metadata) = tokio::fs::metadata(&newpath).await {
            let old_metadata = tokio::fs::metadata(&oldpath).await.map_err(|error| {
                log::warn!("{POSIX_RENAME} {oldpath} -> {newpath}: {error}");
                io_status(&error)
            })?;
            if old_metadata.is_dir() != new_metadata.is_dir() {
                log::warn!("{POSIX_RENAME} {oldpath} -> {newpath}: kind mismatch");
                return Err(StatusCode::Failure);
            }
        }
        tokio::fs::rename(&oldpath, &newpath)
            .await
            .map_err(|error| {
                log::warn!("{POSIX_RENAME} {oldpath} -> {newpath}: {error}");
                io_status(&error)
            })?;
        Ok(ok_status(id).into())
    }

    /// Called on SSH_FXP_LSTAT
    ///
    /// Motor OS has no symlinks, so lstat is equivalent to stat. Older SFTP
    /// clients (e.g. OpenSSH 8.9's scp) resolve the source path with LSTAT
    /// rather than STAT, so we must handle it.
    async fn lstat(
        &mut self,
        id: u32,
        path: String,
    ) -> Result<russh_sftp::protocol::Attrs, Self::Error> {
        self.stat(id, path).await
    }

    /// Called on SSH_FXP_STAT
    async fn stat(
        &mut self,
        id: u32,
        path: String,
    ) -> Result<russh_sftp::protocol::Attrs, Self::Error> {
        let metadata = tokio::fs::metadata(path.as_str()).await.map_err(|err| {
            log::info!("stat {path} -> Error: {err:?}.");
            StatusCode::NoSuchFile
        })?;

        log::info!("stat {path} -> Ok: {metadata:?}");

        Ok(russh_sftp::protocol::Attrs {
            id,
            attrs: file_attributes(&path, &metadata).await?,
        })
    }
}

/// Resolves `path` to an absolute, lexically-normalized path without touching
/// the filesystem. Motor OS has no symlinks, so lexical normalization matches
/// what real canonicalization would produce, and unlike `fs::canonicalize` it
/// works for the `.` that SFTP clients probe right after connecting.
fn canonicalize_lexical(path: &str) -> String {
    let mut components: Vec<String> = Vec::new();

    // Relative paths are resolved against the server's current directory.
    if !path.starts_with('/')
        && let Ok(cwd) = std::env::current_dir()
    {
        for component in cwd.components() {
            if let std::path::Component::Normal(c) = component {
                components.push(c.to_string_lossy().into_owned());
            }
        }
    }

    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            other => components.push(other.to_string()),
        }
    }

    if components.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", components.join("/"))
    }
}
