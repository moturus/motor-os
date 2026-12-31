//! Staging and editing Motor OS filesystem images.

use crate::disk::{self, DiskBlockDevice, DiskImage};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub(crate) type Fs = motor_fs::MotorFs<DiskBlockDevice>;

/// Returns `path`'s parent directory, treating bare filenames as `"."`.
pub(crate) fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// A private image next to the destination. Keep the original descriptor while
/// the filesystem owns a duplicate, so we never reopen the temporary by name.
pub(crate) struct TemporaryImage {
    path: Option<PathBuf>,
    pub(crate) file: File,
}

impl TemporaryImage {
    pub(crate) fn create_next_to(
        image: &Path,
        size: u64,
        qcow2: bool,
    ) -> io::Result<(Self, DiskImage)> {
        let parent = parent_dir(image);
        let filename = image.file_name().ok_or(ErrorKind::InvalidInput)?;
        let extension = if qcow2 { "qcow2" } else { "raw" };
        for counter in 0..1000_u32 {
            let mut name = OsString::from(".");
            name.push(filename);
            name.push(format!(".tmp-{}-{counter}.{extension}", std::process::id()));
            let path = parent.join(name);
            let file = match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => file,
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            };
            let staged = Self {
                path: Some(path),
                file,
            };
            let disk = DiskImage::format_empty(staged.file.try_clone()?, size, qcow2)?;
            return Ok((staged, disk));
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "unable to reserve a temporary image name",
        ))
    }

    // Publication and cleanup must still refer to the file we created.
    fn checked_path(&self) -> io::Result<&Path> {
        let path = self.path.as_deref().ok_or(ErrorKind::NotFound)?;
        if !disk::same_inode(&self.file.metadata()?, &fs::symlink_metadata(path)?) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "temporary image changed",
            ));
        }
        Ok(path)
    }

    pub(crate) fn publish_new(self, destination: &Path) -> io::Result<()> {
        // A hard link never replaces an output created in the meantime.
        fs::hard_link(self.checked_path()?, destination)
    }

    pub(crate) fn replace(
        mut self,
        destination: &Path,
        locked: &fs::Metadata,
        reject_symlinks: bool,
    ) -> io::Result<()> {
        let staged = self.checked_path()?;
        // An advisory lock stays with the inode if the name changes during the copy.
        let current = if reject_symlinks {
            fs::symlink_metadata(destination)?
        } else {
            fs::metadata(destination)?
        };
        if !disk::same_inode(locked, &current) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "image changed before replacement",
            ));
        }
        fs::rename(staged, destination)?;
        self.path = None;
        Ok(())
    }
}

impl Drop for TemporaryImage {
    fn drop(&mut self) {
        if let Ok(path) = self.checked_path() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Only the final rename touches the original, including for raw images.
pub(crate) fn staged_update(
    image: &Path,
    operation: impl FnOnce(&File, DiskImage) -> io::Result<()>,
) -> io::Result<()> {
    let (lock, metadata) = disk::lock_image(image, true)?;
    staged_update_locked(image, metadata, lock, operation)
}

pub(crate) fn staged_update_locked(
    image: &Path,
    metadata: fs::Metadata,
    lock: File,
    operation: impl FnOnce(&File, DiskImage) -> io::Result<()>,
) -> io::Result<()> {
    let mut src = DiskImage::from_file(lock.try_clone()?, false)?;
    src.fs_region()?;
    let len = src.len()?;
    let (staged, mut dst) =
        TemporaryImage::create_next_to(image, len, matches!(src, DiskImage::Qcow2(_)))?;
    // Copy guest data only, flattening any internal qcow2 snapshots.
    src.copy_prefix_to(len, &mut dst)?;
    drop(src);
    operation(&staged.file, dst)?;
    staged.file.set_permissions(metadata.permissions())?;
    staged.file.sync_all()?;
    let directory = File::open(parent_dir(image))?;
    staged.replace(image, &metadata, true)?;
    directory.sync_all().map_err(|_| {
        io::Error::other("image replaced, but directory sync failed; durability is unconfirmed")
    })
}

/// Opens the image's Motor FS: a bare one, or the single MBR partition.
pub(crate) fn with_fs<T>(
    mut disk: DiskImage,
    operation: impl AsyncFnOnce(&mut Fs) -> io::Result<T>,
) -> io::Result<T> {
    let (offset, length) = disk.fs_region()?;
    tokio::runtime::LocalRuntime::new()?.block_on(async {
        let device = DiskBlockDevice::new(disk, offset, length)?;
        let mut fs = Fs::open(Box::new(device)).await?;
        operation(&mut fs).await
    })
}
