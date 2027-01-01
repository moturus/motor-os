//! `imager resize`: copy an image, giving its Motor FS partition a new size.
//!
//! Everything in front of the data partition is copied verbatim. The data
//! partition is formatted anew and populated entry by entry, so the input is
//! only ever read.

use crate::disk::{self, DiskBlockDevice, DiskImage, MotorFsPartition, OverlayDevice};
use crate::image::{Fs, TemporaryImage};
use moto_sdk::async_fs::{
    AccessPermissions, EntryId, EntryKind, FileSystem, Metadata, Role, RolePermissions, BLOCK_SIZE,
};
use motor_fs::MotorFs;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    input: PathBuf,
    output: PathBuf,
    size_mb: u64,
}

/// Parse `-i INPUT -o OUTPUT --size X[M|G]`; each flag exactly once, any order.
pub fn parse_args(args: &[String]) -> Result<Request, String> {
    let (mut input, mut output, mut size_mb) = (None, None, None);
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("'{flag}' requires a value"))?;
        let duplicate = match flag.as_str() {
            "-i" => input.replace(PathBuf::from(value)).is_some(),
            "-o" => output.replace(PathBuf::from(value)).is_some(),
            "--size" => {
                let size = parse_size_mb(value).ok_or_else(|| {
                    format!("invalid size '{value}': expected a positive number followed by M or G")
                })?;
                size_mb.replace(size).is_some()
            }
            _ => return Err(format!("unknown argument '{flag}'")),
        };
        if duplicate {
            return Err(format!("duplicate '{flag}'"));
        }
    }
    Ok(Request {
        input: input.ok_or("missing -i INPUT_IMG")?,
        output: output.ok_or("missing -o OUTPUT_IMG")?,
        size_mb: size_mb.ok_or("missing --size X[M|G]")?,
    })
}

pub(crate) fn parse_size_mb(value: &str) -> Option<u64> {
    let (digits, multiplier) = if let Some(digits) = value.strip_suffix('M') {
        (digits, 1)
    } else {
        (value.strip_suffix('G')?, 1024)
    };
    // `parse` alone would also accept a leading '+'.
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let size_mb = digits.parse::<u64>().ok()?.checked_mul(multiplier)?;
    (size_mb > 0).then_some(size_mb)
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message.into())
}

pub(crate) fn output_is_qcow2(output: &Path) -> io::Result<bool> {
    match output.extension().and_then(|extension| extension.to_str()) {
        Some("qcow2") => Ok(true),
        Some("img" | "raw") => Ok(false),
        _ => Err(invalid_input(
            "the output image must have a .qcow2, .img or .raw suffix",
        )),
    }
}

/// An output that does not exist yet cannot be the input.
pub(crate) fn same_file(input: &Path, output: &Path) -> io::Result<bool> {
    let input = fs::metadata(input)?;
    match fs::metadata(output) {
        Ok(output) => Ok(disk::same_inode(&input, &output)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

struct ResizePlan {
    mbr: mbrman::MBR,
    offset: u64,
    old_length: u64,
    new_length: u64,
    total_len: u64,
}

impl ResizePlan {
    fn prepare(source: &mut DiskImage, size_mb: u64) -> io::Result<Self> {
        let MotorFsPartition {
            mut mbr,
            index,
            offset,
            length: old_length,
        } = source.mbr_motor_fs()?;
        let start = mbr[index].starting_lba;

        // Only the last partition can change its size without moving another one.
        if mbr.iter().any(|(other, partition)| {
            other != index && partition.is_used() && partition.starting_lba > start
        }) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "the Motor FS partition is not the last one",
            ));
        }

        let too_large = || invalid_input(format!("{size_mb} MB does not fit an MBR disk"));
        let new_length = size_mb.checked_mul(1024 * 1024).ok_or_else(too_large)?;
        let sectors =
            u32::try_from(new_length / u64::from(crate::SECTOR_SIZE)).map_err(|_| too_large())?;
        start.checked_add(sectors).ok_or_else(too_large)?;
        mbr[index].sectors = sectors;
        let total_len = offset.checked_add(new_length).ok_or_else(too_large)?;

        Ok(Self {
            mbr,
            offset,
            old_length,
            new_length,
            total_len,
        })
    }
}

pub fn resize_image(request: &Request) -> io::Result<()> {
    let Request {
        input,
        output,
        size_mb,
    } = request;
    if same_file(input, output)? {
        return Err(invalid_input(
            "the input and output images are the same file",
        ));
    }
    let qcow2_output = output_is_qcow2(output)?;
    let (input_lock, input_meta) = disk::lock_image(input, false)?;
    let output_lock = match disk::lock_image(output, false) {
        Ok(locked) => Some(locked),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    let mut source = DiskImage::from_file(input_lock.try_clone()?, false)?;
    let plan = ResizePlan::prepare(&mut source, *size_mb)?;
    let (result, target) = TemporaryImage::create_next_to(output, plan.total_len, qcow2_output)?;
    resize_disk(source, plan, target, *size_mb)?;
    // Temporaries are owner-only; the copy is as accessible as the input.
    result.file.set_permissions(input_meta.permissions())?;
    match &output_lock {
        Some((_, metadata)) => result.replace(output, metadata, false),
        None => result.publish_new(output),
    }
}

/// Write the resized copy of `source` into the empty `target`.
fn resize_disk(
    mut source: DiskImage,
    mut plan: ResizePlan,
    mut target: DiskImage,
    size_mb: u64,
) -> io::Result<()> {
    source.copy_prefix_to(plan.offset, &mut target)?;
    plan.mbr
        .write_into(&mut target)
        .map_err(|err| io::Error::other(format!("failed to write MBR: {err}")))?;

    tokio::runtime::LocalRuntime::new()?.block_on(async {
        let device = OverlayDevice::new(source, plan.offset, plan.old_length)?;
        let mut source = MotorFs::open(Box::new(device)).await?;
        if source.replayed_txn_log_on_open() {
            println!("imager resize: applying the transaction logged in the input image");
        }

        async {
            let device = DiskBlockDevice::new(target, plan.offset, plan.new_length)?;
            let mut target = Fs::format(Box::new(device)).await?;
            copy_tree(&mut source, &mut target).await?;
            target.flush().await
        }
        .await
        .map_err(|err| match err.kind() {
            ErrorKind::StorageFull => io::Error::new(
                ErrorKind::StorageFull,
                format!("{size_mb} MB is too small for the files of the input image"),
            ),
            _ => err,
        })
    })
}

/// Let `Role::System` read or list a source entry that denies it. The source
/// device is an overlay, so this never reaches the input image.
pub(crate) async fn make_accessible(
    source: &mut MotorFs<OverlayDevice>,
    entry: EntryId,
    metadata: &Metadata,
) -> io::Result<()> {
    let access = metadata.access(Role::System)?;
    let sufficient = match metadata.try_kind()? {
        EntryKind::Directory => access.can_execute(),
        EntryKind::File => access.can_read(),
    };
    if sufficient {
        return Ok(());
    }
    let open = RolePermissions::all(AccessPermissions::Rwx);
    source
        .set_all_permissions_image_admin(Role::System, entry, open)
        .await
}

async fn copy_file(
    source: &MotorFs<OverlayDevice>,
    target: &mut Fs,
    from: EntryId,
    to: EntryId,
    size: u64,
) -> io::Result<()> {
    let mut buf = [0_u8; BLOCK_SIZE];
    let mut offset = 0;
    while offset < size {
        let len = source.read(Role::System, from, offset, &mut buf).await?;
        if len == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        // An unwritten block reads as zeroes either way: holes stay holes.
        if !disk::is_all_zero(&buf[..len]) {
            let written = target.write(Role::System, to, offset, &buf[..len]).await?;
            assert_eq!(written, len);
        }
        offset += len as u64;
    }
    // A no-op unless the file ends with a hole.
    target.resize(Role::System, to, size).await
}

/// Copy every entry of `source` into the freshly formatted `target`.
async fn copy_tree(source: &mut MotorFs<OverlayDevice>, target: &mut Fs) -> io::Result<()> {
    let writable = RolePermissions::all(AccessPermissions::Rwx);
    let root = source.metadata(Role::System, motor_fs::ROOT_DIR_ID).await?;
    make_accessible(source, motor_fs::ROOT_DIR_ID, &root).await?;

    // Populating a directory needs write access to it and updates its
    // timestamps, so directories get their metadata once all entries exist.
    let mut directories = vec![(motor_fs::ROOT_DIR_ID, root)];
    let mut pending = vec![(motor_fs::ROOT_DIR_ID, motor_fs::ROOT_DIR_ID)];
    while let Some((source_dir, target_dir)) = pending.pop() {
        let mut next = source.get_first_entry(Role::System, source_dir).await?;
        while let Some(entry) = next {
            let metadata = source.metadata(Role::System, entry).await?;
            make_accessible(source, entry, &metadata).await?;
            let name = source.name(Role::System, entry).await?;
            let kind = metadata.kind();
            let copy = target
                .create_entry(Role::System, target_dir, kind, &name, writable)
                .await?;
            match kind {
                EntryKind::Directory => {
                    pending.push((entry, copy));
                    directories.push((copy, metadata));
                }
                EntryKind::File => {
                    copy_file(source, target, entry, copy, metadata.size).await?;
                    target
                        .copy_metadata_image_admin(Role::System, copy, &metadata)
                        .await?;
                }
            }
            next = source.get_next_entry(Role::System, entry).await?;
        }
    }

    for (directory, metadata) in &directories {
        target
            .copy_metadata_image_admin(Role::System, *directory, metadata)
            .await?;
    }
    Ok(())
}
