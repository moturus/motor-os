use crate::async_fs::EntryId;
use crate::ipc::io_channel::{IoPage, Msg, PAGE_SIZE, Sender};
use moto_rt::Result;
use moto_rt::fs::MAX_PATH_LEN;

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub const FS_URL: &str = "sys-io-fs";
pub const CMD_STAT: u16 = 1;
pub const CMD_CREATE_FILE: u16 = 2;
pub const CMD_CREATE_DIR: u16 = 3;
pub const CMD_WRITE: u16 = 4;
pub const CMD_READ: u16 = 5;
pub const CMD_METADATA: u16 = 6;
pub const CMD_RESIZE: u16 = 7;
pub const CMD_DELETE_ENTRY: u16 = 8;
pub const CMD_FLUSH: u16 = 9;
pub const CMD_GET_FIRST_ENTRY: u16 = 10;
pub const CMD_GET_NEXT_ENTRY: u16 = 11;
pub const CMD_GET_NAME: u16 = 12;
pub const CMD_MOVE_ENTRY: u16 = 13;
pub const CMD_COPY_FILE_RANGE: u16 = 14;
pub const CMD_FILE_LOCK: u16 = 15;
pub const CMD_SET_PERMISSIONS: u16 = 16;
pub const CMD_MOVE_NOREPLACE: u16 = 17;
pub const CMD_SET_ALL_PERMISSIONS: u16 = 18;
pub const CMD_CREATE_WITH_PERMISSIONS: u16 = 19;
/// Resolve a whole absolute path in one round trip (CMD_STAT resolves one
/// component under a known parent).
pub const CMD_STAT_PATH: u16 = 20;
/// Build a child process from an executable on the caller's behalf; see
/// `spawn_msg_encode`.
pub const CMD_SPAWN: u16 = 21;
/// Global mount topology and sampled usage, visible to every role. Private
/// API, subject to change; see `MountInfo`.
#[doc(hidden)]
pub const CMD_GET_MOUNTS: u16 = 22;

/// True for the command ids the FS server dispatches; keep in sync with the
/// `CMD_*` list above. sys-io's memory-pressure gate consults this so an
/// unrecognized command is answered `InvalidData` as usual, not counted and
/// refused as a pressure refusal.
pub fn known_cmd(cmd: u16) -> bool {
    (CMD_STAT..=CMD_GET_MOUNTS).contains(&cmd)
}

/// Commands allowed without CAP_FS_WRITE. New commands require it unless
/// explicitly added here; keep authorization beside the protocol definitions.
pub fn is_read_command(cmd: u16) -> bool {
    matches!(
        cmd,
        CMD_STAT
            | CMD_STAT_PATH
            | CMD_SPAWN
            | CMD_READ
            | CMD_METADATA
            | CMD_GET_FIRST_ENTRY
            | CMD_GET_NEXT_ENTRY
            | CMD_GET_NAME
            | CMD_GET_MOUNTS
    )
}

/// The `shared_pages` slot in which a single-page request or response
/// carries its io_page index. One name across every encoder, decoder, and
/// `release_donated_pages`, so the layout cannot drift between them.
pub const SINGLE_PAGE_SLOT: usize = 11;

/// Private API, subject to change; see `MountInfo`.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MountKind {
    MotorFs = 0,
    MemFs = 1,
}

/// Boot-time virtio-block ordinal and optional one-based MBR primary slot.
/// Private API, subject to change; see `MountInfo`.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountBlockSource {
    pub device: u32,
    pub partition: Option<u8>,
}

/// Private API, subject to change: the mount list, with its command, records
/// and messages, is for Motor OS system components (`src/sys`) only. It is
/// hidden from the generated documentation, and its format and fields may
/// change in any release.
///
/// The configured path can become stale if an ancestor is renamed. Unknown
/// numbers are represented explicitly, including all usage on corrupt mounts.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountInfo {
    pub id: u32,
    pub kind: MountKind,
    pub path: String,
    pub corrupted: bool,
    pub read_only: bool,
    pub source: Option<MountBlockSource>,
    pub used: Option<u64>,
    pub entries: Option<u64>,
    pub cap: Option<u64>,
}

#[doc(hidden)]
pub const MOUNTS_END: u32 = u32::MAX;
const MOUNT_HEADER: usize = 40;
const _: () = assert!(MOUNT_HEADER + MAX_PATH_LEN <= PAGE_SIZE);

impl MountInfo {
    /// Length-prefixed record; kept independent of the channel for validation.
    pub fn encode(&self, bytes: &mut [u8]) -> Result<usize> {
        let len = MOUNT_HEADER + self.path.len();
        if self.path.is_empty()
            || self.path.len() > MAX_PATH_LEN
            || len > bytes.len()
            || self.id >= 1 << 24
            || (self.kind == MountKind::MemFs && (self.read_only || self.source.is_some()))
            || self.source.is_some_and(|source| {
                source
                    .partition
                    .is_some_and(|slot| !(1..=4).contains(&slot))
            })
            || (self.corrupted
                && (self.used.is_some() || self.entries.is_some() || self.cap.is_some()))
        {
            return Err(moto_rt::Error::InvalidData);
        }
        bytes[..MOUNT_HEADER].fill(0);
        bytes[..4].copy_from_slice(&self.id.to_le_bytes());
        bytes[4] = self.kind as u8;
        bytes[5] = self.corrupted as u8;
        bytes[5] |= (self.read_only as u8) << 4;
        if let Some(source) = self.source {
            bytes[5] |= 32;
            bytes[32..36].copy_from_slice(&source.device.to_le_bytes());
            bytes[36] = source.partition.unwrap_or(0);
        }
        bytes[6..8].copy_from_slice(&(self.path.len() as u16).to_le_bytes());
        for (index, value) in [self.used, self.entries, self.cap].into_iter().enumerate() {
            if let Some(value) = value {
                bytes[5] |= 2 << index;
                bytes[8 + 8 * index..16 + 8 * index].copy_from_slice(&value.to_le_bytes());
            }
        }
        bytes[MOUNT_HEADER..len].copy_from_slice(self.path.as_bytes());
        Ok(len)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < MOUNT_HEADER || bytes.len() > MOUNT_HEADER + MAX_PATH_LEN {
            return Err(moto_rt::Error::InvalidData);
        }
        let path_len = u16::from_le_bytes(bytes[6..8].try_into().unwrap()) as usize;
        let flags = bytes[5];
        let id = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        if path_len == 0
            || MOUNT_HEADER + path_len != bytes.len()
            || flags & !63 != 0
            || (flags & 1 != 0 && flags & 14 != 0)
            || bytes[37..40] != [0; 3]
            || (flags & 32 == 0 && bytes[32..37] != [0; 5])
            || bytes[36] > 4
            || id >= 1 << 24
        {
            return Err(moto_rt::Error::InvalidData);
        }
        let kind = match bytes[4] {
            0 => MountKind::MotorFs,
            1 => MountKind::MemFs,
            _ => return Err(moto_rt::Error::InvalidData),
        };
        if kind == MountKind::MemFs && flags & 48 != 0 {
            return Err(moto_rt::Error::InvalidData);
        }
        let source = (flags & 32 != 0).then(|| MountBlockSource {
            device: u32::from_le_bytes(bytes[32..36].try_into().unwrap()),
            partition: (bytes[36] != 0).then_some(bytes[36]),
        });
        let path = core::str::from_utf8(&bytes[MOUNT_HEADER..])
            .map_err(|_| moto_rt::Error::InvalidData)?
            .into();
        let value = |index: usize| {
            (flags & (2u8 << index) != 0).then(|| {
                u64::from_le_bytes(bytes[8 + 8 * index..16 + 8 * index].try_into().unwrap())
            })
        };
        Ok(Self {
            id,
            kind,
            path,
            corrupted: flags & 1 != 0,
            read_only: flags & 16 != 0,
            source,
            used: value(0),
            entries: value(1),
            cap: value(2),
        })
    }
}

// The mount list's messages: private API, like `MountInfo`.
#[doc(hidden)]
pub fn get_mounts_req_encode(cursor: u32) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_GET_MOUNTS;
    msg.payload.args_64_mut()[0] = cursor as u64;
    msg
}

#[doc(hidden)]
pub fn get_mounts_req_decode(msg: Msg) -> Result<u32> {
    msg.payload.args_64()[0]
        .try_into()
        .map_err(|_| moto_rt::Error::InvalidArgument)
}

#[doc(hidden)]
pub fn get_mounts_resp_encode(id: u64, mount: &MountInfo, next: u32, page: IoPage) -> Result<Msg> {
    let len = mount.encode(page.bytes_mut())?;
    let mut msg = Msg::new();
    msg.id = id;
    msg.command = CMD_GET_MOUNTS;
    msg.status = moto_rt::Error::Ok.into();
    msg.payload.args_64_mut()[0] = next as u64;
    msg.payload.args_64_mut()[1] = len as u64;
    msg.payload.shared_pages_mut()[SINGLE_PAGE_SLOT] = IoPage::into_u16(page);
    Ok(msg)
}

#[doc(hidden)]
pub fn get_mounts_resp_decode(msg: Msg, sender: &Sender) -> Result<(MountInfo, u32)> {
    msg.status()?;
    // Recover the page before validation so malformed records also release it.
    let page = sender.get_remote_page(msg.payload.shared_pages()[SINGLE_PAGE_SLOT])?;
    let next = msg.payload.args_64()[0]
        .try_into()
        .map_err(|_| moto_rt::Error::InvalidData)?;
    let len = usize::try_from(msg.payload.args_64()[1]).map_err(|_| moto_rt::Error::InvalidData)?;
    let bytes = page.bytes().get(..len).ok_or(moto_rt::Error::InvalidData)?;
    Ok((MountInfo::decode(bytes)?, next))
}

/// Cancel an in-flight or already-granted file lock request by its message ID.
pub const FILE_LOCK_CANCEL: u8 = 6;
const _: () = assert!(
    FILE_LOCK_CANCEL != moto_rt::fs::LOCK_SHARED
        && FILE_LOCK_CANCEL != moto_rt::fs::LOCK_EXCLUSIVE
        && FILE_LOCK_CANCEL != moto_rt::fs::TRY_LOCK_SHARED
        && FILE_LOCK_CANCEL != moto_rt::fs::TRY_LOCK_EXCLUSIVE
        && FILE_LOCK_CANCEL != moto_rt::fs::UNLOCK
);

pub fn file_lock_msg_encode(entry_id: EntryId, open_id: u64, operation: u8) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_FILE_LOCK;
    msg.payload.set_arg_128(entry_id);
    msg.handle = open_id;
    msg.payload.args_8_mut()[16] = operation;
    msg
}

pub fn file_lock_msg_decode(msg: Msg) -> Result<(EntryId, u64, u8)> {
    Ok((msg.payload.arg_128(), msg.handle, msg.payload.args_8()[16]))
}

pub fn file_lock_cancel_msg_encode(entry_id: EntryId, open_id: u64, target_request_id: u64) -> Msg {
    let mut msg = file_lock_msg_encode(entry_id, open_id, FILE_LOCK_CANCEL);
    msg.wake_handle = target_request_id;
    msg
}

pub fn file_lock_cancel_target(msg: Msg) -> u64 {
    msg.wake_handle
}

pub fn stat_msg_encode(parent_id: u128, fname: &str, io_page: IoPage) -> Msg {
    assert!(fname.len() <= MAX_PATH_LEN);

    let mut msg = Msg::new();
    msg.command = CMD_STAT;

    msg.payload.set_arg_128(parent_id);
    let fname_len: u16 = fname.len() as u16;

    let bytes = io_page.bytes_mut();
    bytes[0..2].clone_from_slice(&fname_len.to_ne_bytes());
    bytes[2..(2 + fname.len())].clone_from_slice(fname.as_bytes());

    msg.payload.shared_pages_mut()[SINGLE_PAGE_SLOT] = IoPage::into_u16(io_page);
    msg
}

pub fn stat_msg_decode(msg: Msg, sender: &Sender) -> Result<(u128, String)> {
    let parent_id = msg.payload.arg_128();
    let io_page_idx = msg.payload.shared_pages()[SINGLE_PAGE_SLOT];
    let io_page = sender.get_remote_page(io_page_idx)?;

    let bytes = io_page.bytes();
    let fname_len: usize = u16::from_ne_bytes(bytes[0..2].try_into().unwrap()) as usize;
    if fname_len > MAX_PATH_LEN {
        log::warn!("stat_msg_decode: bad fname len {fname_len}");
        return Err(moto_rt::Error::InvalidFilename);
    }

    let fname_vec = bytes[2..(2 + fname_len)].to_vec();
    let fname = String::from_utf8(fname_vec).map_err(|err| {
        log::warn!("stat_msg_decode: utf8 err: {err:?}");
        moto_rt::Error::InvalidFilename
    })?;

    Ok((parent_id, fname))
}

/// The whole absolute path travels in the page like a CMD_STAT name; the
/// server walks it from the root.
pub fn stat_path_msg_encode(path: &str, io_page: IoPage) -> Msg {
    let mut msg = stat_msg_encode(crate::async_fs::ROOT_ID, path, io_page);
    msg.command = CMD_STAT_PATH;
    msg
}

pub fn stat_path_msg_decode(msg: Msg, sender: &Sender) -> Result<String> {
    stat_msg_decode(msg, sender).map(|(_, path)| path)
}

pub fn stat_resp_encode(req: Msg, entry_id: u128, entry_kind: crate::async_fs::EntryKind) -> Msg {
    let mut resp = Msg::new();
    resp.id = req.id;
    resp.handle = req.handle;

    resp.command = CMD_STAT;
    resp.status = moto_rt::Error::Ok.into();

    resp.payload.set_arg_128(entry_id);
    resp.payload.args_8_mut()[23] = entry_kind as u8;
    resp
}

pub fn stat_resp_decode(msg: Msg) -> Result<(u128, crate::async_fs::EntryKind)> {
    msg.status()?;
    Ok((
        msg.payload.arg_128(),
        msg.payload.args_8()[23]
            .try_into()
            .map_err(|_| moto_rt::Error::InternalError)?,
    ))
}

pub fn create_entry_msg_encode(parent_id: u128, is_dir: bool, name: &str, io_page: IoPage) -> Msg {
    let mut msg = stat_msg_encode(parent_id, name, io_page);
    msg.command = if is_dir {
        CMD_CREATE_DIR
    } else {
        CMD_CREATE_FILE
    };
    msg
}

pub fn create_entry_msg_decode(msg: Msg, sender: &Sender) -> Result<(u128, String)> {
    stat_msg_decode(msg, sender)
}

pub fn create_with_permissions_msg_encode(
    parent_id: u128,
    kind: crate::async_fs::EntryKind,
    name: &str,
    permissions: crate::async_fs::RolePermissions,
    io_page: IoPage,
) -> Msg {
    let mut msg = stat_msg_encode(parent_id, name, io_page);
    msg.command = CMD_CREATE_WITH_PERMISSIONS;
    let bytes = msg.payload.args_8_mut();
    bytes[16] = kind as u8;
    bytes[17] = permissions.system as u8;
    bytes[18] = permissions.interactive as u8;
    bytes[19] = permissions.none as u8;
    msg
}

pub fn create_with_permissions_msg_decode(
    msg: Msg,
    sender: &Sender,
) -> Result<(u128, crate::async_fs::EntryKind, String, [u8; 3])> {
    // Recover the donated page before validating payload fields so malformed
    // requests do not leak a channel page slot.
    let (parent_id, name) = stat_msg_decode(msg, sender)?;
    let bytes = msg.payload.args_8();
    let kind = bytes[16]
        .try_into()
        .map_err(|_| moto_rt::Error::InvalidData)?;
    let permissions = [bytes[17], bytes[18], bytes[19]];
    Ok((parent_id, kind, name, permissions))
}

pub fn create_entry_resp_decode(
    msg: Msg,
    expected_kind: crate::async_fs::EntryKind,
) -> Result<u128> {
    let (entry_id, kind) = stat_resp_decode(msg)?;
    if kind != expected_kind {
        return Err(moto_rt::Error::InternalError);
    }
    Ok(entry_id)
}

pub fn empty_resp_encode(msg_id: u64, status: Result<()>) -> Msg {
    let mut resp = Msg::new();
    resp.id = msg_id;

    resp.status = match status {
        Ok(()) => moto_rt::Error::Ok.into(),
        Err(err) => err.into(),
    };

    resp
}

fn donated_page_indices(msg: &Msg) -> &[u16] {
    let indices = msg.payload.shared_pages();
    match msg.command {
        CMD_WRITE if msg.flags != 0 => {
            match write_multi_page_count(msg.payload.args_64()[2], msg.flags) {
                Some(count) => &indices[..count],
                None => &[],
            }
        }
        CMD_STAT
        | CMD_STAT_PATH
        | CMD_CREATE_FILE
        | CMD_CREATE_DIR
        | CMD_CREATE_WITH_PERMISSIONS
        | CMD_MOVE_ENTRY
        | CMD_MOVE_NOREPLACE
        | CMD_SPAWN
        | CMD_WRITE => &indices[SINGLE_PAGE_SLOT..=SINGLE_PAGE_SLOT],
        _ => &[],
    }
}

/// Release donated pages without allocating when a request is refused
/// before its handler runs. Only visit slots defined by the request layout.
pub fn release_donated_pages(msg: &Msg, sender: &Sender) {
    sender.release_remote_pages(donated_page_indices(msg));
}

/// Release unpublished client-owned pages encoded in `msg` if sending is
/// cancelled or fails before publication.
pub(crate) fn release_local_pages(msg: &Msg, sender: &Sender) {
    sender.release_local_pages(donated_page_indices(msg));
}

/// Response resource disposition derived from the request layout so cancelled
/// or late-arriving `Ok` replies release server pages, locks, and stopped child handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResponseKind {
    Plain,
    SinglePage,
    MultiRead,
    SpawnHandle,
    FileLock { entry_id: EntryId, open_id: u64 },
}

impl ResponseKind {
    pub(crate) fn for_request(msg: &Msg) -> Self {
        match msg.command {
            CMD_METADATA | CMD_GET_NAME | CMD_GET_MOUNTS => Self::SinglePage,
            CMD_READ => {
                let (_, _, len) = read_msg_decode(*msg);
                if len as usize <= PAGE_SIZE {
                    Self::SinglePage
                } else {
                    Self::MultiRead
                }
            }
            CMD_SPAWN => Self::SpawnHandle,
            CMD_FILE_LOCK => {
                let (entry_id, open_id, operation) = file_lock_msg_decode(*msg).unwrap();
                match operation {
                    moto_rt::fs::LOCK_SHARED
                    | moto_rt::fs::LOCK_EXCLUSIVE
                    | moto_rt::fs::TRY_LOCK_SHARED
                    | moto_rt::fs::TRY_LOCK_EXCLUSIVE => Self::FileLock { entry_id, open_id },
                    _ => Self::Plain,
                }
            }
            _ => Self::Plain,
        }
    }

    pub(crate) fn release(self, msg: &Msg, sender: &Sender) {
        if msg.status().is_err() {
            return;
        }
        match self {
            Self::Plain | Self::FileLock { .. } => {}
            Self::SinglePage => {
                let _ = sender.get_remote_page(msg.payload.shared_pages()[SINGLE_PAGE_SLOT]);
            }
            Self::MultiRead => {
                let num_pages = (msg.flags >> READ_RESP_PAGES_SHIFT) as usize;
                if num_pages <= READ_MAX_PAGES {
                    sender.release_remote_pages(&msg.payload.shared_pages()[..num_pages]);
                }
            }
            Self::SpawnHandle => {
                if msg.handle > moto_sys::SysHandle::SELF.as_u64() {
                    let handle = moto_sys::SysHandle::from_u64(msg.handle);
                    // Only close if the handle is confirmed to be a process, so a
                    // corrupt reply cannot close an unrelated handle in our table.
                    if moto_sys::SysCpu::kill(handle).is_ok() {
                        let _ = moto_sys::SysObj::put(handle);
                    }
                }
            }
        }
    }
}

pub fn write_msg_encode(file_id: u128, offset: u64, len: u16, io_page: IoPage) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_WRITE;

    msg.payload.set_arg_128(file_id); // This takes 16 bytes.
    msg.handle = offset;
    msg.payload.args_16_mut()[10] = len;
    msg.payload.shared_pages_mut()[SINGLE_PAGE_SLOT] = IoPage::into_u16(io_page);

    msg
}

pub fn write_msg_decode(msg: Msg, sender: &Sender) -> Result<(u128, u64, u16, IoPage)> {
    let file_id = msg.payload.arg_128();
    let io_page_idx = msg.payload.shared_pages()[SINGLE_PAGE_SLOT];
    let io_page = sender.get_remote_page(io_page_idx)?;

    let offset = msg.handle;
    let len = msg.payload.args_16()[10];

    Ok((file_id, offset, len, io_page))
}

/// Multi-block writes, mirroring multi-block reads: a CMD_WRITE request whose
/// data spans more than one io_page carries up to [`WRITE_MAX_PAGES`] pages
/// in `payload.shared_pages[0..8]`, holding chunks in [`io_chunks`] order.
/// To make room, the file id moves to the long handle and the offset to
/// `payload.args_64()[2]`; the total length travels in `Msg::flags` — a
/// classic single-page write leaves `flags` zero, which is how the server
/// tells the request formats apart. The response returns the number of bytes
/// actually written in `Msg::flags`; a short count means a later chunk
/// failed after earlier ones were written.
pub const WRITE_MAX_PAGES: usize = 8;
pub const WRITE_MAX_BYTES: usize = WRITE_MAX_PAGES * PAGE_SIZE; // 32K.

/// The page count of a multi-page CMD_WRITE carrying untrusted
/// `(offset, len)`, or `None` if the bounds do not hold. The bounds live
/// here and nowhere else: `write_multi_msg_decode` and
/// `release_donated_pages` both derive the page count from this, so the
/// refusal path cannot drift from the decoder.
pub fn write_multi_page_count(offset: u64, len: u32) -> Option<usize> {
    // The byte bound alone does not bound the page count: an unaligned
    // WRITE_MAX_BYTES write would span one page too many.
    if len == 0 || len as usize > WRITE_MAX_BYTES {
        return None;
    }
    let num_pages = io_chunks(offset, len).count();
    if num_pages > WRITE_MAX_PAGES {
        return None;
    }
    Some(num_pages)
}

pub fn write_multi_msg_encode(file_id: u128, offset: u64, len: u32, pages: Vec<IoPage>) -> Msg {
    debug_assert!(len > 0 && len as usize <= WRITE_MAX_BYTES);
    debug_assert_eq!(pages.len(), io_chunks(offset, len).count());

    let mut msg = Msg::new();
    msg.command = CMD_WRITE;
    msg.set_long_handle(file_id);
    msg.flags = len;
    msg.payload.args_64_mut()[2] = offset;
    for (idx, page) in pages.into_iter().enumerate() {
        msg.payload.shared_pages_mut()[idx] = IoPage::into_u16(page);
    }

    msg
}

/// Decode a multi-page write request: (file_id, offset, len, data pages).
/// Page i holds chunk i of `io_chunks(offset, len)`.
pub fn write_multi_msg_decode(msg: Msg, sender: &Sender) -> Result<(u128, u64, u32, Vec<IoPage>)> {
    let file_id = msg.get_long_handle();
    let offset = msg.payload.args_64()[2];
    let len = msg.flags;

    // (offset, len) come from an untrusted client; bound them before
    // recovering pages.
    let num_pages = write_multi_page_count(offset, len).ok_or(moto_rt::Error::InvalidArgument)?;

    let pages = sender.get_remote_pages(&msg.payload.shared_pages()[..num_pages])?;
    Ok((file_id, offset, len, pages))
}

pub fn write_multi_resp_encode(msg_id: u64, written: u32) -> Msg {
    let mut msg = Msg::new();
    msg.id = msg_id;
    msg.command = CMD_WRITE;
    msg.status = moto_rt::Error::Ok.into();
    msg.flags = written;

    msg
}

/// Decode a multi-page write response: the number of bytes written.
pub fn write_multi_resp_decode(msg: Msg) -> Result<u32> {
    msg.status()?;
    Ok(msg.flags)
}

/// Multi-block reads: a CMD_READ request whose `len` spans more than one
/// io_page is answered with a *multi-page* response carrying up to
/// [`READ_MAX_PAGES`] pages in `payload.shared_pages` (its full capacity).
/// A request with `len <= PAGE_SIZE` gets the classic single-page response;
/// the requester picked `len`, so it always knows which response format to
/// expect. This amortizes the fixed per-message cost (decode, page alloc,
/// locking, response send + wake) over up to 48K instead of 4K.
pub const READ_MAX_PAGES: usize = 12;
pub const READ_MAX_BYTES: usize = READ_MAX_PAGES * PAGE_SIZE; // 48K.

/// A multi-page read response packs the total length and the page count
/// into `Msg::flags`: pages hold chunks of deterministic sizes (see
/// [`io_chunks`]), so nothing else needs to travel.
const READ_RESP_LEN_MASK: u32 = (1 << 20) - 1;
const READ_RESP_PAGES_SHIFT: u32 = 20;
const _: () = assert!(READ_MAX_BYTES as u32 <= READ_RESP_LEN_MASK);

/// The per-page chunk sizes of a read or write at `offset` for `len` bytes:
/// the first chunk runs to the next io_page boundary, each following chunk is
/// a whole page (the last possibly partial). Both sides derive the same
/// split, so only (offset, len) travel on the wire.
pub fn io_chunks(offset: u64, len: u32) -> impl Iterator<Item = usize> {
    let mut chunk_offset = offset;
    let mut remaining = len as usize;
    core::iter::from_fn(move || {
        if remaining == 0 {
            return None;
        }
        let step = (PAGE_SIZE - (chunk_offset as usize % PAGE_SIZE)).min(remaining);
        // Wrapping: `offset` can come from an undecoded, untrusted request
        // (see `release_donated_pages`), and 2^64 is a multiple of PAGE_SIZE,
        // so the split stays exact across the wrap instead of panicking on
        // overflow-checked builds.
        chunk_offset = chunk_offset.wrapping_add(step as u64);
        remaining -= step;
        Some(step)
    })
}

/// Encode a multi-page read response. `total_len` is the number of bytes
/// actually read; `pages` hold its chunks in [`io_chunks`] order.
pub fn read_multi_resp_encode(msg_id: u64, total_len: u32, pages: Vec<IoPage>) -> Msg {
    debug_assert!(pages.len() <= READ_MAX_PAGES);
    debug_assert!(total_len as usize <= READ_MAX_BYTES);

    let mut msg = Msg::new();
    msg.id = msg_id;
    msg.command = CMD_READ;
    msg.status = moto_rt::Error::Ok.into();
    msg.flags = total_len | ((pages.len() as u32) << READ_RESP_PAGES_SHIFT);
    for (idx, page) in pages.into_iter().enumerate() {
        msg.payload.shared_pages_mut()[idx] = IoPage::into_u16(page);
    }

    msg
}

/// Decode a multi-page read response: (total bytes read, that data's pages).
pub fn read_multi_resp_decode(msg: Msg, receiver: &Sender) -> Result<(u32, Vec<IoPage>)> {
    msg.status()?;

    let total_len = msg.flags & READ_RESP_LEN_MASK;
    let num_pages = (msg.flags >> READ_RESP_PAGES_SHIFT) as usize;
    if num_pages > READ_MAX_PAGES {
        return Err(moto_rt::Error::InvalidData);
    }
    let indices = &msg.payload.shared_pages()[..num_pages];
    if total_len as usize > num_pages * PAGE_SIZE {
        receiver.release_remote_pages(indices);
        return Err(moto_rt::Error::InvalidData);
    }
    let pages = receiver.get_remote_pages(indices)?;
    Ok((total_len, pages))
}

pub fn read_msg_encode(file_id: u128, offset: u64, len: u16) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_READ;

    msg.payload.set_arg_128(file_id); // This takes 16 bytes.
    msg.handle = offset;
    msg.payload.args_16_mut()[10] = len;

    msg
}

pub fn read_msg_decode(msg: Msg) -> (u128, u64, u16) {
    let file_id = msg.payload.arg_128();
    let offset = msg.handle;
    let len = msg.payload.args_16()[10];

    (file_id, offset, len)
}

pub fn read_resp_encode(msg_id: u64, len: u16, io_page: IoPage) -> Msg {
    let mut msg = Msg::new();
    msg.id = msg_id;
    msg.command = CMD_READ;
    msg.status = moto_rt::Error::Ok.into();

    msg.payload.args_16_mut()[10] = len;
    msg.payload.shared_pages_mut()[SINGLE_PAGE_SLOT] = IoPage::into_u16(io_page);

    msg
}

pub fn read_resp_decode(msg: Msg, receiver: &Sender) -> Result<(u16, IoPage)> {
    msg.status()?;

    let io_page_idx = msg.payload.shared_pages()[SINGLE_PAGE_SLOT];
    let io_page = receiver.get_remote_page(io_page_idx)?;
    let len = msg.payload.args_16()[10];

    Ok((len, io_page))
}

pub fn metadata_msg_encode(entry_id: u128) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_METADATA;
    msg.payload.set_arg_128(entry_id); // This takes 16 bytes.

    msg
}

pub fn metadata_msg_decode(msg: Msg) -> u128 {
    msg.payload.arg_128()
}

pub fn metadata_resp_encode(
    msg_id: u64,
    metadata: crate::async_fs::Metadata,
    io_page: IoPage,
) -> Msg {
    // Safety: see metadata_resp_decode below.
    unsafe {
        core::ptr::copy_nonoverlapping(
            &metadata as *const _ as usize as *const u8,
            io_page.bytes_mut().as_mut_ptr(),
            size_of::<crate::async_fs::Metadata>(),
        );
    }

    let mut msg = Msg::new();
    msg.id = msg_id;
    msg.command = CMD_METADATA;
    msg.status = moto_rt::Error::Ok.into();
    msg.payload.shared_pages_mut()[SINGLE_PAGE_SLOT] = IoPage::into_u16(io_page);

    msg
}

pub fn metadata_resp_decode(msg: Msg, receiver: &Sender) -> Result<crate::async_fs::Metadata> {
    msg.status()?;

    let io_page_idx = msg.payload.shared_pages()[SINGLE_PAGE_SLOT];
    let io_page = receiver.get_remote_page(io_page_idx)?;

    let mut metadata = crate::async_fs::Metadata::zeroed();
    // Safety: see metadata_resp_encode above.
    unsafe {
        core::ptr::copy_nonoverlapping(
            io_page.bytes().as_ptr(),
            (&mut metadata) as *mut _ as usize as *mut u8,
            size_of::<crate::async_fs::Metadata>(),
        );
    }

    Ok(metadata)
}

pub fn set_permissions_msg_encode(
    entry_id: EntryId,
    access: crate::async_fs::AccessPermissions,
) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_SET_PERMISSIONS;
    msg.payload.set_arg_128(entry_id);
    msg.payload.args_8_mut()[23] = access as u8;
    msg
}

pub fn set_permissions_msg_decode(msg: Msg) -> (EntryId, u8) {
    (msg.payload.arg_128(), msg.payload.args_8()[23])
}

pub fn set_all_permissions_msg_encode(
    entry_id: EntryId,
    permissions: crate::async_fs::RolePermissions,
) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_SET_ALL_PERMISSIONS;
    msg.payload.set_arg_128(entry_id);
    msg.payload.args_8_mut()[16] = permissions.system as u8;
    msg.payload.args_8_mut()[17] = permissions.interactive as u8;
    msg.payload.args_8_mut()[18] = permissions.none as u8;
    msg
}

pub fn set_all_permissions_msg_decode(msg: Msg) -> (EntryId, [u8; 3]) {
    let bytes = msg.payload.args_8();
    (msg.payload.arg_128(), [bytes[16], bytes[17], bytes[18]])
}

pub fn resize_msg_encode(file_id: u128, new_size: u64) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_RESIZE;
    msg.payload.set_arg_128(file_id); // This takes 16 bytes.
    msg.payload.args_64_mut()[2] = new_size;

    msg
}

pub fn resize_msg_decode(msg: Msg) -> (u128, u64) {
    (msg.payload.arg_128(), msg.payload.args_64()[2])
}

pub fn delete_entry_msg_encode(entry_id: u128) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_DELETE_ENTRY;
    msg.payload.set_arg_128(entry_id); // This takes 16 bytes.

    msg
}

pub fn delete_entry_msg_decode(msg: Msg) -> u128 {
    msg.payload.arg_128()
}

pub fn flush_msg_encode() -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_FLUSH;

    msg
}

pub fn get_first_entry_req_encode(parent_id: EntryId) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_GET_FIRST_ENTRY;
    msg.payload.set_arg_128(parent_id); // This takes 16 bytes.

    msg
}

pub fn get_first_entry_req_decode(msg: Msg) -> u128 {
    msg.payload.arg_128()
}

pub fn get_first_entry_resp_encode(req: Msg, entry_id: Option<EntryId>) -> Msg {
    let mut resp = Msg::new();
    resp.id = req.id;
    resp.handle = req.handle;

    resp.command = CMD_GET_FIRST_ENTRY;
    resp.status = moto_rt::Error::Ok.into();

    resp.payload.set_arg_128(entry_id.unwrap_or(0));
    resp
}

pub fn get_first_entry_resp_decode(resp: Msg) -> Result<Option<EntryId>> {
    resp.status()?;
    let entry_id = resp.payload.arg_128();
    Ok(if entry_id == 0 { None } else { Some(entry_id) })
}

pub fn get_next_entry_req_encode(entry_id: EntryId) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_GET_NEXT_ENTRY;
    msg.payload.set_arg_128(entry_id); // This takes 16 bytes.

    msg
}

pub fn get_next_entry_req_decode(msg: Msg) -> u128 {
    msg.payload.arg_128()
}

pub fn get_next_entry_resp_encode(req: Msg, entry_id: Option<EntryId>) -> Msg {
    let mut resp = Msg::new();
    resp.id = req.id;
    resp.handle = req.handle;

    resp.command = CMD_GET_NEXT_ENTRY;
    resp.status = moto_rt::Error::Ok.into();

    resp.payload.set_arg_128(entry_id.unwrap_or(0));
    resp
}

pub fn get_next_entry_resp_decode(resp: Msg) -> Result<Option<EntryId>> {
    resp.status()?;
    let entry_id = resp.payload.arg_128();
    Ok(if entry_id == 0 { None } else { Some(entry_id) })
}

pub fn get_name_req_encode(entry_id: EntryId) -> Msg {
    let mut msg = Msg::new();
    msg.command = CMD_GET_NAME;
    msg.payload.set_arg_128(entry_id); // This takes 16 bytes.

    msg
}

pub fn get_name_req_decode(msg: Msg) -> u128 {
    msg.payload.arg_128()
}

pub fn get_name_resp_encode(msg_id: u64, name: &str, io_page: IoPage) -> Msg {
    let mut msg = Msg::new();
    msg.id = msg_id;
    msg.command = CMD_GET_NAME;
    msg.status = moto_rt::Error::Ok.into();

    io_page.bytes_mut()[..name.len()].clone_from_slice(name.as_bytes());
    msg.payload.args_16_mut()[10] = name.len() as u16;
    msg.payload.shared_pages_mut()[SINGLE_PAGE_SLOT] = IoPage::into_u16(io_page);

    msg
}

pub fn get_name_resp_decode(msg: Msg, receiver: &Sender) -> Result<String> {
    msg.status()?;

    let io_page_idx = msg.payload.shared_pages()[SINGLE_PAGE_SLOT];
    let io_page = receiver.get_remote_page(io_page_idx)?;
    let len = msg.payload.args_16()[10];
    let name = io_page
        .bytes()
        .get(..(len as usize))
        .ok_or(moto_rt::Error::InvalidData)?;
    let name = str::from_utf8(name).map_err(|_| moto_rt::Error::InvalidData)?;

    use alloc::borrow::ToOwned;
    Ok(name.to_owned())
}

pub fn move_entry_req_encode(
    entry_id: EntryId,
    new_parent_id: EntryId,
    new_name: &str,
    io_page: IoPage,
) -> Msg {
    assert!(new_name.len() <= moto_rt::fs::MAX_FILENAME_LEN);

    let mut msg = Msg::new();
    msg.command = CMD_MOVE_ENTRY;

    msg.set_long_handle(entry_id);
    msg.payload.set_arg_128(new_parent_id);
    let fname_len: u16 = new_name.len() as u16;

    let bytes = io_page.bytes_mut();
    bytes[0..2].clone_from_slice(&fname_len.to_ne_bytes());
    bytes[2..(2 + new_name.len())].clone_from_slice(new_name.as_bytes());

    msg.payload.shared_pages_mut()[SINGLE_PAGE_SLOT] = IoPage::into_u16(io_page);
    msg
}

pub fn move_noreplace_req_encode(
    entry_id: EntryId,
    new_parent_id: EntryId,
    new_name: &str,
    io_page: IoPage,
) -> Msg {
    let mut msg = move_entry_req_encode(entry_id, new_parent_id, new_name, io_page);
    msg.command = CMD_MOVE_NOREPLACE;
    msg
}

/// Returns entry_id, new_parent_id, new_name.
pub fn move_entry_req_decode(msg: Msg, sender: &Sender) -> Result<(u128, u128, String)> {
    let entry_id = msg.get_long_handle();
    let new_parent_id = msg.payload.arg_128();
    let io_page_idx = msg.payload.shared_pages()[SINGLE_PAGE_SLOT];
    let io_page = sender.get_remote_page(io_page_idx)?;

    let bytes = io_page.bytes();
    let fname_len: usize = u16::from_ne_bytes(bytes[0..2].try_into().unwrap()) as usize;
    if fname_len > moto_rt::fs::MAX_FILENAME_LEN {
        log::warn!("move_entry_req_decode: bad fname len {fname_len}");
        return Err(moto_rt::Error::InvalidFilename);
    }

    let fname_vec = bytes[2..(2 + fname_len)].to_vec();
    let fname = String::from_utf8(fname_vec).map_err(|err| {
        log::warn!("move_entry_req_decode: utf8 err: {err:?}");
        moto_rt::Error::InvalidFilename
    })?;

    Ok((entry_id, new_parent_id, fname))
}

/// Copies `size` bytes from file `from` at `offset` to file `to` at `offset`.
pub fn copy_file_range_req_encode(from: EntryId, to: EntryId, offset: u64, size: u64) -> Msg {
    debug_assert!(size <= u32::MAX as u64);

    let mut msg = Msg::new();
    msg.command = CMD_COPY_FILE_RANGE;

    msg.set_long_handle(from);
    msg.payload.set_arg_128(to);
    msg.payload.args_64_mut()[2] = offset;
    msg.flags = size as u32;

    msg
}

/// Returns (from, to, offset, size).
pub fn copy_file_range_req_decode(msg: Msg) -> (u128, u128, u64, u64) {
    let from = msg.get_long_handle();
    let to = msg.payload.arg_128();
    let offset = msg.payload.args_64()[2];
    let size = msg.flags as u64;

    (from, to, offset, size)
}

pub fn copy_file_range_resp_encode(msg_id: u64, copied: u64) -> Msg {
    let mut msg = Msg::new();
    msg.id = msg_id;
    msg.command = CMD_COPY_FILE_RANGE;
    msg.status = moto_rt::Error::Ok.into();

    msg.payload.args_64_mut()[0] = copied;
    msg
}

pub fn copy_file_range_resp_decode(msg: Msg) -> Result<u64> {
    msg.status()?;
    Ok(msg.payload.args_64()[0])
}

/// A spawn request: what sys-io needs to build a child, which stays stopped
/// until its parent has written the startup data and woken it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnRequest {
    pub entry_id: EntryId,
    pub capabilities: u64,
    pub detached: bool,
    pub debug_name: String,
}

pub const SPAWN_MAX_DEBUG_NAME: usize = 256;

pub fn spawn_msg_encode(req: &SpawnRequest, io_page: IoPage) -> Msg {
    assert!(req.debug_name.len() <= SPAWN_MAX_DEBUG_NAME);
    let mut msg = Msg::new();
    msg.command = CMD_SPAWN;
    msg.payload.set_arg_128(req.entry_id);

    let bytes = io_page.bytes_mut();
    bytes[0..8].copy_from_slice(&req.capabilities.to_ne_bytes());
    bytes[8..16].copy_from_slice(&u64::from(req.detached).to_ne_bytes());
    bytes[24..26].copy_from_slice(&(req.debug_name.len() as u16).to_ne_bytes());
    bytes[26..(26 + req.debug_name.len())].copy_from_slice(req.debug_name.as_bytes());

    msg.payload.shared_pages_mut()[SINGLE_PAGE_SLOT] = IoPage::into_u16(io_page);
    msg
}

pub fn spawn_msg_decode(msg: Msg, sender: &Sender) -> Result<SpawnRequest> {
    let io_page = sender.get_remote_page(msg.payload.shared_pages()[SINGLE_PAGE_SLOT])?;
    let bytes = io_page.bytes();
    let word = |idx: usize| u64::from_ne_bytes(bytes[idx * 8..idx * 8 + 8].try_into().unwrap());
    let detached = match word(1) {
        0 => false,
        1 => true,
        _ => return Err(moto_rt::Error::InvalidArgument),
    };
    let name_len = u16::from_ne_bytes([bytes[24], bytes[25]]) as usize;
    if name_len > SPAWN_MAX_DEBUG_NAME {
        return Err(moto_rt::Error::InvalidArgument);
    }
    let debug_name = core::str::from_utf8(&bytes[26..26 + name_len])
        .map_err(|_| moto_rt::Error::InvalidArgument)?
        .into();
    Ok(SpawnRequest {
        entry_id: msg.payload.arg_128(),
        capabilities: word(0),
        detached,
        debug_name,
    })
}

/// The child's process handle, valid in the requester's handle table.
pub fn spawn_resp_encode(msg_id: u64, process_handle: u64) -> Msg {
    let mut resp = empty_resp_encode(msg_id, Ok(()));
    resp.handle = process_handle;
    resp
}

pub fn spawn_resp_decode(msg: Msg) -> Result<u64> {
    msg.status()?;
    Ok(msg.handle)
}
