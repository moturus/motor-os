//! `imager resize`: copy an image, giving its Motor FS partition a new size.
//!
//! Everything in front of the data partition is copied verbatim. The data
//! partition is formatted anew and populated entry by entry, so the input is
//! only ever read.

use crate::chmod::{self, TemporaryImage};
use async_trait::async_trait;
use camino::Utf8Path;
use moto_sdk::async_fs::block_cache::CheckpointedBlock;
use moto_sdk::async_fs::file_block_device::AsyncFileBlockDevice;
use moto_sdk::async_fs::{AccessPermissions, AsyncBlockDevice, EntryId, EntryKind, FileSystem};
use moto_sdk::async_fs::{Metadata, Role, RolePermissions, BLOCK_SIZE};
use moto_sdk::iobuf::IoBuf;
use motor_fs::MotorFs;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::{FileExt, MetadataExt};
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
        Ok(output) => Ok(input.dev() == output.dev() && input.ino() == output.ino()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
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

    // Raw intermediates live in the temporary directory; the result is built
    // next to the output and renamed into place only when complete.
    let scratch = std::env::temp_dir();
    let raw_input = if chmod::is_qcow2(input)? {
        let raw = TemporaryImage::create_in(&scratch, input, "raw")?;
        crate::convert_qcow2_to_raw(input, raw.path())?;
        Some(raw)
    } else {
        None
    };
    let raw_input = raw_input.as_ref().map_or(input.as_path(), |raw| raw.path());

    let result = if qcow2_output {
        let result = TemporaryImage::create_next_to(output, "qcow2")?;
        let raw_output = TemporaryImage::create_in(&scratch, output, "raw")?;
        resize_raw(raw_input, raw_output.path(), *size_mb)?;
        crate::convert_raw_to_qcow2(raw_output.path(), result.path())?;
        result
    } else {
        let result = TemporaryImage::create_next_to(output, "raw")?;
        resize_raw(raw_input, result.path(), *size_mb)?;
        result
    };
    // Temporaries are owner-only; the copy is as accessible as the input.
    fs::set_permissions(result.path(), fs::metadata(input)?.permissions())?;
    result.publish(output)
}

/// Write the resized copy of the raw image `input` into the file `output`.
fn resize_raw(input: &Path, output: &Path, size_mb: u64) -> io::Result<()> {
    let (offset, old_length) = chmod::motor_fs_region(input)?;
    let mut source = File::open(input)?;
    let mut mbr = mbrman::MBR::read_from(&mut source, crate::SECTOR_SIZE)
        .map_err(|err| io::Error::new(ErrorKind::InvalidData, format!("bad MBR: {err}")))?;
    let (index, start) = mbr
        .iter()
        .find(|(_, partition)| partition.is_used() && partition.sys == motor_fs::PARTITION_ID)
        .map(|(index, partition)| (index, partition.starting_lba))
        .unwrap(); // motor_fs_region() has found it.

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

    let mut disk = OpenOptions::new().write(true).truncate(true).open(output)?;
    source.seek(SeekFrom::Start(0))?;
    io::copy(&mut source.take(offset), &mut disk)?;
    disk.seek(SeekFrom::Start(0))?;
    mbr.write_into(&mut disk)
        .map_err(|err| io::Error::other(format!("failed to write MBR: {err}")))?;
    disk.set_len(offset + new_length)?;
    drop(disk);

    let output = Utf8Path::from_path(output)
        .ok_or_else(|| invalid_input("the output image path is not UTF-8"))?;
    tokio::runtime::LocalRuntime::new()?.block_on(async {
        let device = OverlayDevice::open(input, offset, old_length)?;
        let mut source = MotorFs::open(Box::new(device)).await?;
        if source.replayed_txn_log_on_open() {
            println!("imager resize: applying the transaction logged in the input image");
        }

        async {
            let device = AsyncFileBlockDevice::open_region(output, offset, new_length).await?;
            let mut target = MotorFs::format(Box::new(device)).await?;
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

/// A read-only block device over a byte range of the input image. Writes (the
/// transaction log replay, see `make_accessible`) are kept in memory, so the
/// filesystem reads as updated while the image stays as it was.
pub(crate) struct OverlayDevice {
    image: File,
    offset: u64,
    num_blocks: u64,
    written: RefCell<HashMap<u64, Vec<u8>>>,
}

impl OverlayDevice {
    pub(crate) fn open(image: &Path, offset: u64, length: u64) -> io::Result<Self> {
        let image = File::open(image)?;
        let image_length = image.metadata()?.len();
        let end = offset.checked_add(length);
        if !length.is_multiple_of(BLOCK_SIZE as u64) || end.is_none_or(|end| end > image_length) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "bad Motor FS partition bounds",
            ));
        }
        Ok(Self {
            image,
            offset,
            num_blocks: length / BLOCK_SIZE as u64,
            written: RefCell::default(),
        })
    }
}

#[async_trait(?Send)]
impl AsyncBlockDevice for OverlayDevice {
    type Completion = core::future::Ready<(Vec<CheckpointedBlock>, io::Result<()>)>;

    fn num_blocks(&self) -> u64 {
        self.num_blocks
    }

    async fn read_block<T: AsMut<IoBuf> + Unpin>(
        &self,
        block_no: u64,
        mut block: T,
    ) -> (T, io::Result<()>) {
        if block_no >= self.num_blocks {
            return (block, Err(ErrorKind::InvalidInput.into()));
        }
        let bytes = AsMut::<[u8]>::as_mut(block.as_mut());
        let result = match self.written.borrow().get(&block_no) {
            Some(written) => {
                bytes.copy_from_slice(written);
                Ok(())
            }
            None => self
                .image
                .read_exact_at(bytes, self.offset + block_no * BLOCK_SIZE as u64),
        };
        (block, result)
    }

    async fn write_block<T: AsRef<IoBuf> + Unpin>(
        &self,
        block_no: u64,
        block: T,
    ) -> (T, io::Result<()>) {
        if block_no >= self.num_blocks {
            return (block, Err(ErrorKind::InvalidInput.into()));
        }
        let bytes = AsRef::<[u8]>::as_ref(block.as_ref()).to_vec();
        self.written.borrow_mut().insert(block_no, bytes);
        (block, Ok(()))
    }

    async fn write_blocks_with_completion(
        &self,
        first_block_no: u64,
        blocks: Vec<CheckpointedBlock>,
    ) -> io::Result<Self::Completion> {
        let mut result = Ok(());
        for (idx, block) in blocks.iter().enumerate() {
            if result.is_ok() {
                result = self
                    .write_block(first_block_no + idx as u64, block.clone())
                    .await
                    .1;
            }
        }
        Ok(core::future::ready((blocks, result)))
    }

    async fn flush(&self) -> io::Result<()> {
        Ok(())
    }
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
    target: &mut MotorFs<AsyncFileBlockDevice>,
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
        if buf[..len].iter().any(|byte| *byte != 0) {
            let written = target.write(Role::System, to, offset, &buf[..len]).await?;
            assert_eq!(written, len);
        }
        offset += len as u64;
    }
    // A no-op unless the file ends with a hole.
    target.resize(Role::System, to, size).await
}

/// Copy every entry of `source` into the freshly formatted `target`.
async fn copy_tree(
    source: &mut MotorFs<OverlayDevice>,
    target: &mut MotorFs<AsyncFileBlockDevice>,
) -> io::Result<()> {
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
