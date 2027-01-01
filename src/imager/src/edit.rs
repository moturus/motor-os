//! `mkfs` creates a bare Motor FS image; `mkdir` and `put` add entries to an image.
use crate::chmod;
use crate::disk::DiskBlockDevice;
use crate::image::{staged_update, with_fs, Fs, TemporaryImage};
use crate::permissions::{self, ImageEntryKind, PermissionPolicy};
use moto_sdk::async_fs::{
    AccessPermissions, EntryId, EntryKind, FileSystem, Role, RolePermissions,
};
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::Path;

const MKFS_USAGE: &str = "usage: imager mkfs --size X[M|G] [--mode MODE] OUTPUT_IMG";
const MKDIR_USAGE: &str = "usage: imager mkdir [--mode MODE] VM_IMAGE DIR_PATH";
const PUT_USAGE: &str = "usage: imager put [--mode MODE] VM_IMAGE HOST_FILE FILE_PATH";

/// A data filesystem's root, like `/user`: Interactive may write, None may read.
const MKFS_MODE: RolePermissions = RolePermissions::new(
    AccessPermissions::Rwx,
    AccessPermissions::Rwx,
    AccessPermissions::Rx,
);

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message.into())
}

#[derive(Debug, Default)]
struct Args {
    mode: Option<RolePermissions>,
    size_mb: Option<u64>,
    positional: Vec<String>,
}

fn parse(args: &[String], usage: &str, allow_size: bool) -> io::Result<Args> {
    let mut parsed = Args::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if !arg.starts_with("--") {
            parsed.positional.push(arg.clone());
            continue;
        }
        let value = args
            .next()
            .ok_or_else(|| invalid(format!("'{arg}' requires a value\n{usage}")))?;
        let duplicate = match arg.as_str() {
            "--mode" => {
                let mode = chmod::parse_mode(value)
                    .ok_or_else(|| invalid(format!("invalid mode '{value}'")))?;
                parsed.mode.replace(mode).is_some()
            }
            "--size" if allow_size => {
                let size = crate::resize::parse_size_mb(value).ok_or_else(|| {
                    invalid(format!(
                        "invalid size '{value}': expected a positive number followed by M or G"
                    ))
                })?;
                parsed.size_mb.replace(size).is_some()
            }
            _ => return Err(invalid(format!("unknown option '{arg}'\n{usage}"))),
        };
        if duplicate {
            return Err(invalid(format!("duplicate '{arg}'")));
        }
    }
    Ok(parsed)
}

/// An explicit mode obeys the same rules as the image permission policy.
fn checked_mode(kind: ImageEntryKind, mode: RolePermissions) -> io::Result<RolePermissions> {
    permissions::validate_entry_mode(kind, mode).map_err(|reason| {
        invalid(format!(
            "mode '{}': {reason}",
            permissions::mode_string(mode)
        ))
    })?;
    Ok(mode)
}

fn policy() -> io::Result<PermissionPolicy> {
    PermissionPolicy::builtin().map_err(io::Error::other)
}

/// Splits a normalized absolute guest path other than `/` into parent and name.
fn guest_path(value: &str) -> io::Result<(&Path, &str)> {
    if value == "/" || !permissions::normalized_absolute_path(value) {
        return Err(invalid(format!(
            "guest path '{value}' must be normalized, absolute and not '/'"
        )));
    }
    let (parent, name) = value.rsplit_once('/').unwrap();
    Ok((
        Path::new(if parent.is_empty() { "/" } else { parent }),
        name,
    ))
}

async fn parent_dir(fs: &Fs, parent: &Path) -> io::Result<EntryId> {
    let missing = || {
        io::Error::new(
            ErrorKind::NotFound,
            format!("guest directory '{}' does not exist", parent.display()),
        )
    };
    let id = chmod::resolve_path(fs, parent)
        .await
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound => missing(),
            _ => error,
        })?;
    if fs.metadata(Role::System, id).await?.try_kind()? != EntryKind::Directory {
        return Err(missing());
    }
    Ok(id)
}

pub(crate) fn mkfs(args: &[String]) -> io::Result<()> {
    let args = parse(args, MKFS_USAGE, true)?;
    let ([output], Some(size_mb)) = (args.positional.as_slice(), args.size_mb) else {
        return Err(invalid(MKFS_USAGE));
    };
    let output = Path::new(output);
    let mode = match args.mode {
        Some(mode) => checked_mode(ImageEntryKind::Directory, mode)?,
        None => MKFS_MODE,
    };
    let qcow2 = crate::resize::output_is_qcow2(output)?;
    let bytes = size_mb
        .checked_mul(1 << 20)
        .ok_or_else(|| invalid("size is too large"))?;
    if fs::symlink_metadata(output).is_ok() {
        return Err(io::Error::new(
            ErrorKind::AlreadyExists,
            format!("'{}' already exists", output.display()),
        ));
    }

    let (result, disk) = TemporaryImage::create_next_to(output, bytes, qcow2)?;
    tokio::runtime::LocalRuntime::new()?.block_on(async {
        let device = DiskBlockDevice::new(disk, 0, bytes)?;
        let mut fs = Fs::format(Box::new(device)).await?;
        fs.set_all_permissions_image_admin(Role::System, motor_fs::ROOT_DIR_ID, mode)
            .await?;
        fs.flush().await
    })?;
    result.publish_new(output)
}

pub(crate) fn mkdir(args: &[String]) -> io::Result<()> {
    let args = parse(args, MKDIR_USAGE, false)?;
    let [image, path] = args.positional.as_slice() else {
        return Err(invalid(MKDIR_USAGE));
    };
    let (parent, name) = guest_path(path)?;
    let mode = match args.mode {
        Some(mode) => checked_mode(ImageEntryKind::Directory, mode)?,
        None => policy()?.directory_permissions(Path::new(path)),
    };
    permissions::validate_path_mode(Path::new(path), mode).map_err(invalid)?;
    staged_update(Path::new(image), |_, disk| {
        with_fs(disk, async |fs| {
            let parent = parent_dir(fs, parent).await?;
            if fs.stat(Role::System, parent, name).await?.is_some() {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!("'{path}' already exists"),
                ));
            }
            fs.create_entry(Role::System, parent, EntryKind::Directory, name, mode)
                .await?;
            fs.flush().await
        })
    })
}

pub(crate) fn put(args: &[String]) -> io::Result<()> {
    let args = parse(args, PUT_USAGE, false)?;
    let [image, source, path] = args.positional.as_slice() else {
        return Err(invalid(PUT_USAGE));
    };
    let (parent, _) = guest_path(path)?;
    let mut file = File::open(source)?;
    if !file.metadata()?.is_file() {
        return Err(invalid(format!("'{source}' is not a regular file")));
    }
    let class = permissions::classify_source(Path::new(source)).map_err(invalid)?;
    let mode = match args.mode {
        Some(mode) => checked_mode(ImageEntryKind::File(class), mode)?,
        None => policy()?.file_permissions(Path::new(path), class),
    };
    permissions::validate_path_mode(Path::new(path), mode).map_err(invalid)?;
    staged_update(Path::new(image), |_, disk| {
        with_fs(disk, async |fs| {
            parent_dir(fs, parent).await?;
            crate::publish_www::write_file(fs, Path::new(path), mode, &mut file).await?;
            fs.flush().await
        })
    })
}
