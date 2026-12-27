//! Read-only image inspection: `ls` lists guest entries and `get` extracts a guest file.

use crate::chmod::{self, TemporaryImage};
use crate::permissions;
use crate::resize::{self, OverlayDevice};
use crate::set::image::mbr_region;
use moto_sdk::async_fs::{
    EntryId, EntryKind, FileSystem, Metadata, Role, RolePermissions, BLOCK_SIZE,
};
use motor_fs::MotorFs;
use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, ErrorKind, IsTerminal, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const LS_USAGE: &str = "usage: imager ls -i IMG DIR";
const GET_USAGE: &str = "usage: imager get -i IMG FILE_PATH_ON_IMG [FILE_PATH_ON_HOST]";

const DIRECTORY_COLOR: &str = "\x1b[38;5;214m"; // Orange, matching sysbox ls.
const EXECUTABLE_COLOR: &str = "\x1b[91m"; // Bright red, matching sysbox ls.
const COLOR_RESET: &str = "\x1b[0m";

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message.into())
}

/// Parses `-i IMG` (once, in any position before `--`) and collects positional arguments.
fn parse_args(args: &[OsString], usage: &str) -> io::Result<(PathBuf, Vec<OsString>)> {
    let mut image: Option<PathBuf> = None;
    let mut positional = Vec::new();
    let mut parse_options = true;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if parse_options && arg == "--" {
            parse_options = false;
            continue;
        }
        if parse_options && arg == "-i" {
            let value = iter
                .next()
                .ok_or_else(|| invalid(format!("'-i' requires a value\n{usage}")))?;
            if value.is_empty() {
                return Err(invalid(format!("image path must not be empty\n{usage}")));
            }
            if image.replace(PathBuf::from(value)).is_some() {
                return Err(invalid("duplicate '-i'"));
            }
            continue;
        }
        let bytes = arg.as_bytes();
        if parse_options && bytes.len() > 1 && bytes.starts_with(b"-") {
            return Err(invalid(format!(
                "unknown option '{}'\n{usage}",
                arg.to_string_lossy()
            )));
        }
        positional.push(arg.clone());
    }
    let image = image.ok_or_else(|| invalid(usage))?;
    Ok((image, positional))
}

/// Opens a raw or qcow2 image (MBR-partitioned or bare Motor FS) through an
/// in-memory overlay so the input image is never modified.
fn with_readonly_fs<T>(
    image: &Path,
    operation: impl AsyncFnOnce(&mut MotorFs<OverlayDevice>) -> io::Result<T>,
) -> io::Result<T> {
    let raw_temp = if chmod::is_qcow2(image)? {
        let raw = TemporaryImage::create_in(&std::env::temp_dir(), image, "raw")?;
        crate::convert_qcow2_to_raw(image, raw.path())?;
        Some(raw)
    } else {
        None
    };
    let raw = raw_temp.as_ref().map_or(image, TemporaryImage::path);
    let (offset, length) = if chmod::is_bare_motor_fs(raw)? {
        (0, fs::metadata(raw)?.len())
    } else {
        mbr_region(raw)?
    };
    tokio::runtime::LocalRuntime::new()?.block_on(async {
        let device = OverlayDevice::open(raw, offset, length)?;
        let mut fs = MotorFs::open(Box::new(device)).await?;
        operation(&mut fs).await
    })
}

/// Resolves a normalized absolute guest path without requiring traverse access.
async fn resolve_path(fs: &MotorFs<OverlayDevice>, path: &str) -> io::Result<EntryId> {
    let mut entry_id = motor_fs::ROOT_DIR_ID;
    for name in path.split('/').filter(|segment| !segment.is_empty()) {
        entry_id = fs
            .lookup_unchecked(entry_id, name)
            .await?
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::NotFound,
                    format!("guest path '{path}' does not exist"),
                )
            })?
            .0;
    }
    Ok(entry_id)
}

/// Validates a guest path for `ls`, returning `(normalized_path, must_be_dir)`.
fn parse_ls_path(raw: &OsStr) -> io::Result<(&str, bool)> {
    let raw = raw
        .to_str()
        .ok_or_else(|| invalid("guest path must be UTF-8"))?;
    if raw == "/" {
        return Ok(("/", true));
    }
    if let Some(stripped) = raw.strip_suffix('/') {
        if stripped != "/" && permissions::normalized_absolute_path(stripped) {
            return Ok((stripped, true));
        }
    } else if permissions::normalized_absolute_path(raw) {
        return Ok((raw, false));
    }
    Err(invalid(format!(
        "guest path '{raw}' must be normalized and absolute"
    )))
}

fn parse_get_guest_path(raw: &OsStr) -> io::Result<&str> {
    let path = raw
        .to_str()
        .ok_or_else(|| invalid("guest path must be UTF-8"))?;
    if path == "/" || !permissions::normalized_absolute_path(path) {
        return Err(invalid(format!(
            "guest path '{path}' must be normalized, absolute and not '/'"
        )));
    }
    Ok(path)
}

struct DetailedEntry {
    name: String,
    kind: EntryKind,
    size: u64,
    permissions: RolePermissions,
}

impl DetailedEntry {
    fn from_metadata(name: String, metadata: &Metadata) -> io::Result<Self> {
        Ok(Self {
            name,
            kind: metadata.try_kind()?,
            size: metadata.size,
            permissions: metadata.permissions()?,
        })
    }

    fn is_executable(&self) -> bool {
        // Match sysbox ls: System owns installed content and may execute files
        // that no lower role can.
        self.kind == EntryKind::File
            && (self.permissions.interactive.can_execute() || self.permissions.none.can_execute())
    }
}

fn compare_entries(a: &DetailedEntry, b: &DetailedEntry) -> Ordering {
    match (
        a.kind == EntryKind::Directory,
        b.kind == EntryKind::Directory,
    ) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => a.name.cmp(&b.name),
    }
}

fn name_colors(entry: &DetailedEntry, stdout_is_terminal: bool) -> (&'static str, &'static str) {
    if !stdout_is_terminal {
        ("", "")
    } else if entry.kind == EntryKind::Directory {
        (DIRECTORY_COLOR, COLOR_RESET)
    } else if entry.is_executable() {
        (EXECUTABLE_COLOR, COLOR_RESET)
    } else {
        ("", "")
    }
}

pub(crate) fn ls(args: &[OsString]) -> io::Result<()> {
    let (image, positional) = parse_args(args, LS_USAGE)?;
    let [dir] = positional.as_slice() else {
        return Err(invalid(LS_USAGE));
    };
    let (guest_path, must_be_dir) = parse_ls_path(dir)?;

    let entries = with_readonly_fs(&image, async |fs| {
        let id = resolve_path(fs, guest_path).await?;
        let metadata = fs.metadata(Role::System, id).await?;
        match metadata.try_kind()? {
            EntryKind::File => {
                if must_be_dir {
                    return Err(io::Error::new(
                        ErrorKind::NotADirectory,
                        format!("guest path '{guest_path}' is not a directory"),
                    ));
                }
                Ok(vec![DetailedEntry::from_metadata(
                    guest_path.to_owned(),
                    &metadata,
                )?])
            }
            EntryKind::Directory => {
                resize::make_accessible(fs, id, &metadata).await?;
                let mut entries = Vec::new();
                let mut next = fs.get_first_entry(Role::System, id).await?;
                while let Some(child) = next {
                    let child_meta = fs.metadata(Role::System, child).await?;
                    let name = fs.name(Role::System, child).await?;
                    entries.push(DetailedEntry::from_metadata(name, &child_meta)?);
                    next = fs.get_next_entry(Role::System, child).await?;
                }
                entries.sort_by(compare_entries);
                Ok(entries)
            }
        }
    })?;

    let is_terminal = io::stdout().is_terminal();
    let max_size = entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::File)
        .map(|entry| entry.size)
        .max()
        .unwrap_or(0);
    let width = max_size.to_string().len();

    let mut out = BufWriter::new(io::stdout().lock());
    for entry in &entries {
        let kind_char = match entry.kind {
            EntryKind::Directory => 'd',
            EntryKind::File => '-',
        };
        let mode = permissions::mode_string(entry.permissions);
        let size = match entry.kind {
            EntryKind::Directory => String::new(),
            EntryKind::File => entry.size.to_string(),
        };
        let (color_in, color_out) = name_colors(entry, is_terminal);
        writeln!(
            out,
            "{kind_char}{mode} {size:>width$} {color_in}{}{color_out}",
            entry.name
        )?;
    }
    out.flush()
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn resolve_host_destination(guest_path: &str, host_arg: Option<&Path>) -> io::Result<PathBuf> {
    let filename = guest_path
        .rsplit_once('/')
        .map(|(_, name)| name)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| invalid(format!("guest path '{guest_path}' has no file name")))?;
    let Some(host) = host_arg else {
        return Ok(PathBuf::from(filename));
    };
    if host.as_os_str().is_empty() {
        return Err(invalid("host output path must not be empty"));
    }
    match fs::metadata(host) {
        Ok(meta) if meta.is_dir() => Ok(host.join(filename)),
        Ok(_) => Ok(host.to_path_buf()),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let bytes = host.as_os_str().as_bytes();
            if bytes.ends_with(b"/") || bytes.ends_with(b"/.") || bytes.ends_with(b"/..") {
                Err(err)
            } else {
                Ok(host.to_path_buf())
            }
        }
        Err(err) => Err(err),
    }
}

/// Temporary file next to `destination`, removed on drop unless published.
struct StagedFile {
    path: Option<PathBuf>,
    destination: PathBuf,
    permissions: Option<fs::Permissions>,
}

impl StagedFile {
    fn create(
        destination: &Path,
        permissions: Option<fs::Permissions>,
    ) -> io::Result<(Self, File)> {
        let parent = parent_dir(destination);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        // Never widen an existing restricted file while streaming into its staged copy.
        if permissions.is_some() {
            options.mode(0o600);
        }
        for counter in 0..1000_u32 {
            let path = parent.join(format!(".imager-get.tmp-{}-{counter}", std::process::id()));
            match options.open(&path) {
                Ok(file) => {
                    return Ok((
                        Self {
                            path: Some(path),
                            destination: destination.to_path_buf(),
                            permissions,
                        },
                        file,
                    ));
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "unable to reserve a temporary output name",
        ))
    }

    fn publish(mut self, file: File) -> io::Result<()> {
        if let Some(permissions) = &self.permissions {
            file.set_permissions(permissions.clone())?;
        }
        drop(file);
        fs::rename(self.path.as_deref().unwrap(), &self.destination)?;
        self.path = None;
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            let _ = fs::remove_file(path);
        }
    }
}

/// Stages new or existing regular files atomically; streams directly to symlinks or special files.
fn open_host_output(destination: &Path) -> io::Result<(Option<StagedFile>, File)> {
    match fs::symlink_metadata(destination) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let (staged, file) = StagedFile::create(destination, None)?;
            Ok((Some(staged), file))
        }
        Ok(meta) if meta.is_file() => {
            let (staged, file) = StagedFile::create(destination, Some(meta.permissions()))?;
            Ok((Some(staged), file))
        }
        Ok(_) => {
            if fs::metadata(destination).is_ok_and(|target| target.is_dir()) {
                return Err(io::Error::new(
                    ErrorKind::IsADirectory,
                    format!("'{}' is a directory", destination.display()),
                ));
            }
            Ok((None, File::create(destination)?))
        }
        Err(err) => Err(err),
    }
}

async fn stream_file(
    fs: &MotorFs<OverlayDevice>,
    id: EntryId,
    size: u64,
    guest_path: &str,
    writer: &mut impl Write,
) -> io::Result<()> {
    let mut buf = [0_u8; BLOCK_SIZE];
    let mut offset = 0_u64;
    while offset < size {
        let block_room = BLOCK_SIZE - (offset as usize % BLOCK_SIZE);
        let want = (size - offset).min(block_room as u64) as usize;
        let len = fs.read(Role::System, id, offset, &mut buf[..want]).await?;
        if len == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                format!("unexpected EOF reading '{guest_path}'"),
            ));
        }
        writer.write_all(&buf[..len])?;
        offset += len as u64;
    }
    Ok(())
}

pub(crate) fn get(args: &[OsString]) -> io::Result<()> {
    let (image, positional) = parse_args(args, GET_USAGE)?;
    let (guest_arg, host_arg) = match positional.as_slice() {
        [guest] => (guest, None),
        [guest, host] => (guest, Some(Path::new(host))),
        _ => return Err(invalid(GET_USAGE)),
    };
    let guest_path = parse_get_guest_path(guest_arg)?;
    let destination = resolve_host_destination(guest_path, host_arg)?;
    if resize::same_file(&image, &destination)? {
        return Err(invalid("the input image and output file are the same file"));
    }
    if fs::metadata(&destination).is_ok_and(|meta| meta.is_dir()) {
        return Err(io::Error::new(
            ErrorKind::IsADirectory,
            format!("'{}' is a directory", destination.display()),
        ));
    }
    let parent = parent_dir(&destination);
    if !fs::metadata(parent)?.is_dir() {
        return Err(io::Error::new(
            ErrorKind::NotADirectory,
            format!("'{}' is not a directory", parent.display()),
        ));
    }

    with_readonly_fs(&image, async |fs| {
        let id = resolve_path(fs, guest_path).await?;
        let metadata = fs.metadata(Role::System, id).await?;
        if metadata.try_kind()? != EntryKind::File {
            return Err(io::Error::new(
                ErrorKind::IsADirectory,
                format!("guest path '{guest_path}' is a directory"),
            ));
        }
        resize::make_accessible(fs, id, &metadata).await?;

        let (staged, file) = open_host_output(&destination)?;
        let mut writer = BufWriter::new(file);
        stream_file(fs, id, metadata.size, guest_path, &mut writer).await?;
        let file = writer.into_inner().map_err(|err| err.into_error())?;
        if let Some(staged) = staged {
            staged.publish(file)?;
        }
        Ok(())
    })
}
