//! Builds and edits test disk images; fixture creation preserves its input image.
use crate::disk::{DiskBlockDevice, DiskImage};
use crate::image::Fs;
use moto_sdk::async_fs::{
    AccessPermissions, EntryKind, FileSystem, Role, RolePermissions, BLOCK_SIZE,
};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::Path;

const DATA_BLOCKS: u64 = 16384;

fn invalid(message: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message)
}

// These fixture operations use guest offsets directly in the host file.
fn require_raw(file: &File) -> io::Result<()> {
    if crate::disk::is_qcow2_file(file)? {
        return Err(invalid("fixture operation requires a raw image"));
    }
    Ok(())
}

fn mbr<R: Read + Seek>(disk: &mut R) -> io::Result<mbrman::MBR> {
    disk.seek(SeekFrom::Start(0))?;
    mbrman::MBR::read_from(disk, crate::SECTOR_SIZE)
        .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
}

/// Like `DiskImage::fs_region`, except `root.img` gains a second Motor FS
/// partition in slot 4 during `create`, so we pick the first one.
fn root_region(disk: &mut DiskImage) -> io::Result<(u64, u64)> {
    let mut header = [0; 8];
    disk.read_at(0, &mut header)?;
    if motor_fs::has_superblock_magic(&header) {
        return Ok((0, disk.len()?));
    }
    let mbr = mbr(disk)?;
    let (_, entry) = mbr
        .iter()
        .find(|(_, entry)| entry.sys == motor_fs::PARTITION_ID)
        .ok_or_else(|| invalid("no root filesystem"))?;
    Ok((
        u64::from(entry.starting_lba) * u64::from(crate::SECTOR_SIZE),
        u64::from(entry.sectors) * u64::from(crate::SECTOR_SIZE),
    ))
}

async fn open_root(path: &Path) -> io::Result<Fs> {
    let mut disk = DiskImage::open_rw(path)?;
    let (offset, length) = root_region(&mut disk)?;
    let device = DiskBlockDevice::new(disk, offset, length)?;
    Fs::open(Box::new(device)).await
}

async fn data_fs(path: &Path, label: &[u8]) -> io::Result<()> {
    let bytes = DATA_BLOCKS * BLOCK_SIZE as u64;
    let disk = DiskImage::create(path, bytes, false)?;
    let device = DiskBlockDevice::new(disk, 0, bytes)?;
    let mut fs = Fs::format(Box::new(device)).await?;
    // The mounted root keeps this mode, irrespective of its shadowed directory.
    let mode = RolePermissions::new(
        AccessPermissions::Rwx,
        AccessPermissions::Rwx,
        AccessPermissions::Rx,
    );
    fs.set_all_permissions_image_admin(Role::System, 0, mode)
        .await?;
    fs.create_entry(Role::System, 0, EntryKind::Directory, "nested", mode)
        .await?;
    let file = fs
        .create_entry(Role::System, 0, EntryKind::File, "label", mode)
        .await?;
    fs.write(Role::System, file, 0, label).await?;
    fs.flush().await
}

fn append_partition(root: &Path, data: &Path) -> io::Result<()> {
    let mut disk = OpenOptions::new().read(true).write(true).open(root)?;
    let mut table = mbr(&mut disk)?;
    if table[3].sys != motor_fs::PARTITION_ID || !table[4].is_unused() {
        return Err(invalid("fixture needs root in slot 3 and an unused slot 4"));
    }
    let length = disk.metadata()?.len();
    if length % 512 != 0 {
        return Err(invalid("unaligned source image"));
    }
    let data_length = fs::metadata(data)?.len();
    let lba = u32::try_from(length / 512).map_err(|_| invalid("image too large"))?;
    let sectors = u32::try_from(data_length / 512).map_err(|_| invalid("data too large"))?;
    lba.checked_add(sectors)
        .ok_or_else(|| invalid("extent overflow"))?;
    table[4] = mbrman::MBRPartitionEntry {
        boot: mbrman::BOOT_INACTIVE,
        first_chs: mbrman::CHS::empty(),
        sys: motor_fs::PARTITION_ID,
        last_chs: mbrman::CHS::empty(),
        starting_lba: lba,
        sectors,
    };
    disk.seek(SeekFrom::Start(length))?;
    io::copy(&mut File::open(data)?, &mut disk)?;
    disk.seek(SeekFrom::Start(0))?;
    table.write_into(&mut disk).map_err(io::Error::other)?;
    disk.sync_all()
}

async fn write_config(root: &Path, path: &str, config: &[u8]) -> io::Result<()> {
    let mut fs = open_root(root).await?;
    let file = crate::chmod::resolve_path(&fs, Path::new(path)).await?;
    fs.resize(Role::System, file, 0).await?;
    for (index, bytes) in config.chunks(4096).enumerate() {
        fs.write(Role::System, file, (index * 4096) as u64, bytes)
            .await?;
    }
    fs.flush().await
}

fn partitioned(data: &Path, output: &Path) -> io::Result<()> {
    use std::io::Write;
    let mut disk = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(output)?;
    let length = fs::metadata(data)?.len();
    disk.set_len(512 + length)?;
    let mut table =
        mbrman::MBR::new_from(&mut disk, 512, [5, 6, 7, 8]).map_err(io::Error::other)?;
    table[1] = mbrman::MBRPartitionEntry {
        boot: mbrman::BOOT_INACTIVE,
        first_chs: mbrman::CHS::empty(),
        sys: motor_fs::PARTITION_ID,
        last_chs: mbrman::CHS::empty(),
        starting_lba: 1,
        sectors: u32::try_from(length / 512).map_err(|_| invalid("data too large"))?,
    };
    table.write_into(&mut disk).map_err(io::Error::other)?;
    disk.seek(SeekFrom::Start(512))?;
    io::copy(&mut File::open(data)?, &mut disk)?;
    disk.flush()
}

fn extract_root(image: &Path, output: &Path) -> io::Result<()> {
    let mut input = DiskImage::open_ro(image)?;
    let (offset, length) = root_region(&mut input)?;
    input.seek(SeekFrom::Start(offset))?;
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(output)?;
    if io::copy(&mut input.take(length), &mut output)? != length {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    output.sync_all()
}

async fn dirty(image: &Path) -> io::Result<()> {
    let file = OpenOptions::new().read(true).write(true).open(image)?;
    require_raw(&file)?;
    let mut disk = DiskImage::Raw(file.try_clone()?);
    let (offset, length) = root_region(&mut disk)?;
    let mut previous = [0; 2 * BLOCK_SIZE];
    file.read_exact_at(&mut previous, offset)?;
    let device = DiskBlockDevice::new(disk, offset, length)?;
    let mut fs = Fs::open(Box::new(device)).await?;
    fs.create_entry(
        Role::System,
        0,
        EntryKind::Directory,
        "recovery-probe",
        RolePermissions::all(AccessPermissions::Rwx),
    )
    .await?;
    fs.flush().await?;
    drop(fs);
    // A committed journal with an old main superblock/root models an interrupted
    // checkpoint. Never touch the journal itself or fabricate its contents.
    file.write_all_at(&previous, offset)?;
    file.sync_all()
}

async fn check_recovery(image: &Path) -> io::Result<()> {
    let mut disk = DiskImage::open_ro(image)?;
    let (offset, length) = root_region(&mut disk)?;
    let device = DiskBlockDevice::new(disk, offset, length)?;
    let fs = Fs::open_with_recovery_policy(
        Box::new(device),
        256,
        motor_fs::RecoveryPolicy::RequireClean,
    )
    .await?;
    if fs.stat(Role::System, 0, "recovery-probe").await?.is_none() {
        return Err(invalid("recovery probe is missing"));
    }
    Ok(())
}

fn corrupt(image: &Path, kind: &str) -> io::Result<()> {
    let file = OpenOptions::new().read(true).write(true).open(image)?;
    require_raw(&file)?;
    let length = file.metadata()?.len();
    let put = |offset, bytes: &[u8]| file.write_all_at(bytes, offset);
    match kind {
        "magic" | "version" | "count" => {
            let (offset, size) = root_region(&mut DiskImage::Raw(file.try_clone()?))?;
            let (field, value) = match kind {
                "magic" => (0, 0),
                "version" => (8, 1),
                _ => (16, size / 4096 + 1),
            };
            put(offset + field, &value.to_le_bytes())?;
        }
        "mbr-signature" => put(510, &[0; 2])?,
        "mbr-start" => put(454, &[0; 4])?,
        "mbr-length" => put(458, &[0; 4])?,
        "mbr-outside" => put(458, &u32::MAX.to_le_bytes())?,
        "mbr-unaligned" => put(458, &127u32.to_le_bytes())?,
        "mbr-type" => put(450, &[0x83])?,
        "mbr-empty" => put(446, &[0; 16])?,
        "mbr-overlap" => {
            put(466, &[0x83])?;
            put(470, &1u32.to_le_bytes())?;
            put(474, &8u32.to_le_bytes())?;
        }
        "short" => file.set_len(64 * 4096)?,
        "unaligned" => file.set_len(length + 512)?,
        "resized" => file.set_len(length + 4096)?,
        _ => return Err(invalid("unknown fixture corruption")),
    }
    file.sync_all()
}

pub fn run(args: &[String]) -> io::Result<()> {
    let runtime = tokio::runtime::LocalRuntime::new()?;
    match args {
        [operation, source, directory] if operation == "create" => {
            require_raw(&File::open(source)?)?;
            let directory = Path::new(directory);
            fs::create_dir(directory)?;
            let root = directory.join("root.img");
            let data = directory.join("rootp4.fs");
            fs::copy(source, &root)?;
            runtime.block_on(async {
                data_fs(&data, b"virtio0p4\n").await?;
                data_fs(&directory.join("parted.fs"), b"virtio1p1\n").await?;
                data_fs(&directory.join("bare.img"), b"virtio2\n").await?;
                let mut fs = open_root(&root).await?;
                let user = crate::chmod::resolve_path(&fs, Path::new("/user")).await?;
                let mode = RolePermissions::all(AccessPermissions::Rwx);
                fs.create_entry(Role::System, user, EntryKind::Directory, "data", mode)
                    .await?;
                fs.create_entry(Role::System, user, EntryKind::Directory, "bare", mode)
                    .await?;
                fs.flush().await
            })?;
            partitioned(&directory.join("parted.fs"), &directory.join("parted.img"))?;
            fs::write(directory.join("unused.img"), [0; 4096])?;
            append_partition(&root, &data)
        }
        [operation, image, config] if matches!(operation.as_str(), "config" | "net-config") => {
            let path = if operation == "config" {
                "/system/cfg/sys-fs.toml"
            } else {
                "/system/cfg/sys-net.toml"
            };
            runtime.block_on(write_config(Path::new(image), path, &fs::read(config)?))
        }
        [operation, image, output] if operation == "extract-root" => {
            extract_root(Path::new(image), Path::new(output))
        }
        [operation, image, kind] if operation == "corrupt" => corrupt(Path::new(image), kind),
        [operation, image] if operation == "dirty" => runtime.block_on(dirty(Path::new(image))),
        [operation, image] if operation == "check-recovery" => {
            runtime.block_on(check_recovery(Path::new(image)))
        }
        _ => Err(invalid(
            "usage: block-mount-fixture create ROOT_RAW NEW_DIR | config IMAGE TOML | net-config IMAGE TOML | extract-root IMAGE OUTPUT | corrupt RAW_IMAGE KIND | dirty RAW_IMAGE | check-recovery IMAGE",
        )),
    }
}
