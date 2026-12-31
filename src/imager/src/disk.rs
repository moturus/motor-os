//! Unified raw and QCOW2 disk image I/O and `AsyncBlockDevice` adapters.

use async_trait::async_trait;
use moto_qcow2::Qcow2File;
use moto_sdk::async_fs::block_cache::CheckpointedBlock;
use moto_sdk::async_fs::{AsyncBlockDevice, BLOCK_SIZE};
use moto_sdk::iobuf::IoBuf;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

/// A validated Motor FS MBR partition along with the parsed partition table.
pub(crate) struct MotorFsPartition {
    pub(crate) mbr: mbrman::MBR,
    pub(crate) index: usize,
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

/// A host-side disk image in either raw or QCOW2 format.
pub(crate) enum DiskImage {
    Raw(File),
    Qcow2(Box<Qcow2File>),
}

/// Returns whether `file` starts with the QCOW2 magic bytes without moving its
/// file offset.
pub(crate) fn is_qcow2_file(file: &File) -> io::Result<bool> {
    let mut magic = [0_u8; 4];
    match file.read_exact_at(&mut magic, 0) {
        Ok(()) => Ok(moto_qcow2::has_magic(&magic)),
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(err),
    }
}

pub(crate) fn is_all_zero(bytes: &[u8]) -> bool {
    let (chunks, rem) = bytes.as_chunks::<64>();
    chunks.iter().all(|c| *c == [0_u8; 64]) && rem.iter().all(|&b| b == 0)
}

impl DiskImage {
    pub(crate) fn from_file(file: File, writable: bool) -> io::Result<Self> {
        if is_qcow2_file(&file)? {
            Ok(Self::Qcow2(Box::new(Qcow2File::from_file(file, writable)?)))
        } else {
            Ok(Self::Raw(file))
        }
    }

    fn open(path: &Path, writable: bool) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(writable).open(path)?;
        Self::from_file(file, writable)
    }

    pub(crate) fn open_ro(path: &Path) -> io::Result<Self> {
        Self::open(path, false)
    }

    pub(crate) fn open_rw(path: &Path) -> io::Result<Self> {
        Self::open(path, true)
    }

    pub(crate) fn create(path: &Path, virtual_size: u64, qcow2: bool) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        Self::format_empty(file, virtual_size, qcow2)
    }

    /// Initialize an empty read-write file without reopening it by path.
    pub(crate) fn format_empty(file: File, virtual_size: u64, qcow2: bool) -> io::Result<Self> {
        if qcow2 {
            Ok(Self::Qcow2(Box::new(Qcow2File::format_file(
                file,
                virtual_size,
                Default::default(),
            )?)))
        } else {
            file.set_len(virtual_size)?;
            Ok(Self::Raw(file))
        }
    }

    pub(crate) fn len(&self) -> io::Result<u64> {
        match self {
            Self::Raw(file) => Ok(file.metadata()?.len()),
            Self::Qcow2(qcow2) => Ok(qcow2.virtual_size()),
        }
    }

    pub(crate) fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Raw(file) => file.read_exact_at(buf, offset),
            Self::Qcow2(qcow2) => qcow2.read_at(offset, buf),
        }
    }

    pub(crate) fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Raw(file) => file.write_all_at(buf, offset),
            Self::Qcow2(qcow2) => qcow2.write_at(offset, buf),
        }
    }

    pub(crate) fn flush_and_sync(&mut self) -> io::Result<()> {
        match self {
            Self::Raw(file) => file.sync_all(),
            Self::Qcow2(qcow2) => qcow2.flush(),
        }
    }

    /// Parses the MBR at offset 0 and validates its single Motor FS partition:
    /// bounds, block alignment, and non-overlap with all other used partitions.
    pub(crate) fn mbr_motor_fs(&mut self) -> io::Result<MotorFsPartition> {
        let mbr = mbrman::MBR::read_from(self, crate::SECTOR_SIZE)
            .map_err(|err| invalid(format!("failed to read MBR: {err}")))?;
        // 32-bit sector numbers cannot overflow a 64-bit byte offset.
        let sector = u64::from(crate::SECTOR_SIZE);
        let used: Vec<_> = mbr
            .iter()
            .filter(|(_, partition)| partition.is_used())
            .map(|(index, partition)| {
                let start = u64::from(partition.starting_lba) * sector;
                let end = start + u64::from(partition.sectors) * sector;
                (index, partition.sys, start, end)
            })
            .collect();
        let mut found = used
            .iter()
            .filter(|entry| entry.1 == motor_fs::PARTITION_ID);
        let &(index, _, offset, end) = found
            .next()
            .ok_or_else(|| invalid("image has no Motor FS partition"))?;
        if found.next().is_some() {
            return Err(invalid("image has multiple Motor FS partitions"));
        }
        let length = end - offset;
        if offset == 0
            || length == 0
            || !length.is_multiple_of(BLOCK_SIZE as u64)
            || end > self.len()?
        {
            return Err(invalid("invalid Motor FS partition bounds or alignment"));
        }
        if used
            .iter()
            .any(|&(other, _, start, stop)| other != index && start < end && stop > offset)
        {
            return Err(invalid("Motor FS partition overlaps another partition"));
        }
        Ok(MotorFsPartition {
            mbr,
            index,
            offset,
            length,
        })
    }

    /// Returns `(offset, length)` of the image's Motor FS: either a bare
    /// filesystem at offset 0 or the single validated MBR Motor FS partition.
    pub(crate) fn fs_region(&mut self) -> io::Result<(u64, u64)> {
        let mut header = [0_u8; 8];
        self.read_at(0, &mut header)?;
        if motor_fs::has_superblock_magic(&header) {
            return Ok((0, self.len()?));
        }
        let partition = self.mbr_motor_fs()?;
        Ok((partition.offset, partition.length))
    }

    /// Returns the first byte offset `>= offset` that may contain non-zero data,
    /// or `None` if the remainder of the image is a hole.
    fn next_data_offset(&mut self, offset: u64) -> io::Result<Option<u64>> {
        match self {
            Self::Qcow2(src) => src.next_allocated_offset(offset),
            Self::Raw(file) => {
                let Ok(off) = libc::off_t::try_from(offset) else {
                    return Ok(Some(offset));
                };
                // SAFETY: `file` is open and `lseek(SEEK_DATA)` only queries its extent map.
                let next = unsafe { libc::lseek(file.as_raw_fd(), off, libc::SEEK_DATA) };
                if next >= 0 {
                    Ok(Some((next as u64).max(offset)))
                } else {
                    let err = io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::ENXIO) => Ok(None),
                        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => Ok(Some(offset)),
                        _ => Err(err),
                    }
                }
            }
        }
    }

    /// Sparsely copies `[0..len)` into a freshly created (zero-initialized)
    /// `dst`, skipping holes, unallocated QCOW2 clusters, and all-zero chunks.
    pub(crate) fn copy_prefix_to(&mut self, len: u64, dst: &mut DiskImage) -> io::Result<()> {
        if len > self.len()? {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "truncated input image before Motor FS partition",
            ));
        }
        if len > dst.len()? {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "destination image is smaller than prefix to copy",
            ));
        }
        let mut buf = vec![0_u8; 64 * 1024];
        let mut offset = 0_u64;
        while offset < len {
            match self.next_data_offset(offset)? {
                Some(next) if next < len => offset = next,
                _ => break,
            }
            let chunk_len = (len - offset).min(buf.len() as u64) as usize;
            let chunk = &mut buf[..chunk_len];
            self.read_at(offset, chunk)?;
            if !is_all_zero(chunk) {
                dst.write_at(offset, chunk)?;
            }
            offset += chunk_len as u64;
        }
        Ok(())
    }
}

impl Read for DiskImage {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Raw(file) => file.read(buf),
            Self::Qcow2(qcow2) => qcow2.read(buf),
        }
    }
}

impl Write for DiskImage {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Raw(file) => file.write(buf),
            Self::Qcow2(qcow2) => qcow2.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Raw(file) => file.flush(),
            Self::Qcow2(qcow2) => qcow2.flush(),
        }
    }
}

impl Seek for DiskImage {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::Raw(file) => file.seek(pos),
            Self::Qcow2(qcow2) => qcow2.seek(pos),
        }
    }
}

pub(crate) fn same_inode(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn image_in_use() -> io::Error {
    io::Error::new(
        ErrorKind::ResourceBusy,
        "the image is in use by another process, such as a running VM",
    )
}

/// Opens `image` (rejecting non-regular files, and symlinks when
/// `reject_symlinks` is set) and acquires advisory locks (`flock` and a
/// whole-file OFD read lock) that stay held until the returned `File` is
/// dropped.
pub(crate) fn lock_image(image: &Path, reject_symlinks: bool) -> io::Result<(File, fs::Metadata)> {
    let not_regular = || {
        io::Error::new(
            ErrorKind::InvalidInput,
            if reject_symlinks {
                "image must be a regular file, not a symlink"
            } else {
                "image must be a regular file"
            },
        )
    };
    let flags = libc::O_NONBLOCK | if reject_symlinks { libc::O_NOFOLLOW } else { 0 };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(image)
        .map_err(|err| {
            if reject_symlinks && err.raw_os_error() == Some(libc::ELOOP) {
                not_regular()
            } else {
                err
            }
        })?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(not_regular());
    }
    file.try_lock().map_err(|err| match err {
        TryLockError::WouldBlock => image_in_use(),
        TryLockError::Error(err) => err,
    })?;
    // SAFETY: `flock` is a plain C struct, valid when zeroed.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    // Hold a whole-file OFD read lock first (covering QEMU's unshared bytes 200..204).
    lock.l_type = libc::F_RDLCK as _;
    lock.l_whence = libc::SEEK_SET as _;
    // SAFETY: the descriptor is open and `lock` describes a whole-file read lock.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &lock) } == -1 {
        let err = io::Error::last_os_error();
        return Err(match err.raw_os_error() {
            Some(libc::EAGAIN | libc::EACCES) => image_in_use(),
            _ => err,
        });
    }
    // A write lock conflicts with any other; F_OFD_GETLK ignores locks on `file`.
    lock.l_type = libc::F_WRLCK as _;
    // SAFETY: the descriptor is open, and F_OFD_GETLK only fills in `lock`.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_GETLK, &mut lock) } == -1 {
        return Err(io::Error::last_os_error());
    }
    if lock.l_type != libc::F_UNLCK as _ {
        return Err(image_in_use());
    }
    Ok((file, metadata))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}

type Completion = core::future::Ready<(Vec<CheckpointedBlock>, io::Result<()>)>;

async fn write_blocks(
    device: &impl AsyncBlockDevice,
    first_block_no: u64,
    blocks: Vec<CheckpointedBlock>,
) -> Completion {
    let mut result = Ok(());
    for (idx, block) in blocks.iter().enumerate() {
        if result.is_ok() {
            let block_no = first_block_no + idx as u64;
            result = device.write_block(block_no, block.clone()).await.1;
        }
    }
    core::future::ready((blocks, result))
}

/// A read-write `AsyncBlockDevice` over a byte range of a [`DiskImage`].
pub(crate) struct DiskBlockDevice {
    image: RefCell<DiskImage>,
    offset: u64,
    num_blocks: u64,
}

impl DiskBlockDevice {
    pub(crate) fn new(image: DiskImage, offset: u64, length: u64) -> io::Result<Self> {
        let end = offset.checked_add(length);
        let image_length = image.len()?;
        if !length.is_multiple_of(BLOCK_SIZE as u64) || end.is_none_or(|end| end > image_length) {
            return Err(invalid("bad Motor FS partition bounds"));
        }
        Ok(Self {
            image: RefCell::new(image),
            offset,
            num_blocks: length / BLOCK_SIZE as u64,
        })
    }
}

#[async_trait(?Send)]
impl AsyncBlockDevice for DiskBlockDevice {
    type Completion = Completion;

    fn num_blocks(&self) -> u64 {
        self.num_blocks
    }

    async fn read_block<T: AsMut<IoBuf> + Unpin>(
        &self,
        block_no: u64,
        mut block: T,
    ) -> (T, io::Result<()>) {
        let bytes = AsMut::<[u8]>::as_mut(block.as_mut());
        if block_no >= self.num_blocks || bytes.len() != BLOCK_SIZE {
            return (block, Err(ErrorKind::InvalidInput.into()));
        }
        let result = self
            .image
            .borrow_mut()
            .read_at(self.offset + block_no * BLOCK_SIZE as u64, bytes);
        (block, result)
    }

    async fn write_block<T: AsRef<IoBuf> + Unpin>(
        &self,
        block_no: u64,
        block: T,
    ) -> (T, io::Result<()>) {
        let bytes = AsRef::<[u8]>::as_ref(block.as_ref());
        if block_no >= self.num_blocks || bytes.len() != BLOCK_SIZE {
            return (block, Err(ErrorKind::InvalidInput.into()));
        }
        let result = self
            .image
            .borrow_mut()
            .write_at(self.offset + block_no * BLOCK_SIZE as u64, bytes);
        (block, result)
    }

    async fn write_blocks_with_completion(
        &self,
        first_block_no: u64,
        blocks: Vec<CheckpointedBlock>,
    ) -> io::Result<Self::Completion> {
        Ok(write_blocks(self, first_block_no, blocks).await)
    }

    async fn flush(&self) -> io::Result<()> {
        self.image.borrow_mut().flush_and_sync()
    }
}

/// A read-only block device over a byte range of a [`DiskImage`]. Writes (such
/// as transaction log replay or `make_accessible`) are kept in memory, so the
/// filesystem reads as updated while the backing image stays untouched.
pub(crate) struct OverlayDevice {
    base: DiskBlockDevice,
    written: RefCell<HashMap<u64, Vec<u8>>>,
}

impl OverlayDevice {
    pub(crate) fn new(image: DiskImage, offset: u64, length: u64) -> io::Result<Self> {
        Ok(Self {
            base: DiskBlockDevice::new(image, offset, length)?,
            written: RefCell::default(),
        })
    }
}

#[async_trait(?Send)]
impl AsyncBlockDevice for OverlayDevice {
    type Completion = Completion;

    fn num_blocks(&self) -> u64 {
        self.base.num_blocks
    }

    async fn read_block<T: AsMut<IoBuf> + Unpin>(
        &self,
        block_no: u64,
        mut block: T,
    ) -> (T, io::Result<()>) {
        let bytes = AsMut::<[u8]>::as_mut(block.as_mut());
        if bytes.len() == BLOCK_SIZE {
            if let Some(written) = self.written.borrow().get(&block_no) {
                bytes.copy_from_slice(written);
                return (block, Ok(()));
            }
        }
        self.base.read_block(block_no, block).await
    }

    async fn write_block<T: AsRef<IoBuf> + Unpin>(
        &self,
        block_no: u64,
        block: T,
    ) -> (T, io::Result<()>) {
        let bytes = AsRef::<[u8]>::as_ref(block.as_ref());
        if block_no >= self.base.num_blocks || bytes.len() != BLOCK_SIZE {
            return (block, Err(ErrorKind::InvalidInput.into()));
        }
        self.written.borrow_mut().insert(block_no, bytes.to_vec());
        (block, Ok(()))
    }

    async fn write_blocks_with_completion(
        &self,
        first_block_no: u64,
        blocks: Vec<CheckpointedBlock>,
    ) -> io::Result<Self::Completion> {
        Ok(write_blocks(self, first_block_no, blocks).await)
    }

    async fn flush(&self) -> io::Result<()> {
        Ok(())
    }
}
