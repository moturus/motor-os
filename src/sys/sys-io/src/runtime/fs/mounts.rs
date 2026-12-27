//! Internal mount-qualified identities. No table borrow survives a lock await.

use super::FS;
use moto_sdk::async_fs::{EntryId, EntryKind, FileSystem, ROOT_ID, Role};
use moto_sdk::async_runtime::{LocalRwLock, LocalRwLockReadGuard, LocalRwLockWriteGuard};
use moto_sdk::sys_io::api_fs::{MountBlockSource, MountInfo, MountKind};
use std::cell::RefCell;
use std::io::{ErrorKind, Result};
use std::rc::Rc;

pub(super) type MountId = u32;
pub(crate) const MAX_MOUNT_ID: MountId = (1 << 24) - 1;
pub(crate) const LOCAL_MASK: u128 = (moto_sdk::async_fs::MAX_FS_BLOCKS - 1) as u128
    | (((moto_sdk::async_fs::MAX_FS_GENERATIONS - 1) as u128) << 64);

pub(crate) fn split(id: EntryId) -> (MountId, EntryId) {
    (
        (((id >> 112) | ((id >> 40) & 0xff0000)) as u32),
        id & LOCAL_MASK,
    )
}

pub(crate) fn join(mount: MountId, local: EntryId) -> EntryId {
    local | (((mount & 0xffff) as u128) << 112) | (((mount >> 16) as u128) << 56)
}

pub(crate) struct Mount {
    pub id: MountId,
    fs: Rc<LocalRwLock<FS>>,
    pub kind: MountKind,
    pub parent: Option<MountPoint>,
    pub corrupted: bool,
    pub read_only: bool,
    pub source: Option<MountBlockSource>,
}

pub(crate) struct MountPoint {
    pub mount: MountId,
    pub shadowed: EntryId,
    pub path: String,
}

impl Mount {
    pub fn path(&self) -> &str {
        self.parent
            .as_ref()
            .map_or("/", |parent| parent.path.as_str())
    }
}

pub(crate) struct MountTable {
    mounts: Vec<Mount>,
    pub(crate) next_id: MountId,
}

impl MountTable {
    pub fn new(root: FS) -> Self {
        Self {
            mounts: vec![Mount {
                id: 0,
                kind: root.kind(),
                fs: Rc::new(LocalRwLock::new(root)),
                parent: None,
                corrupted: false,
                read_only: false,
                source: None,
            }],
            next_id: 1,
        }
    }

    pub(crate) fn find(&self, id: MountId) -> Option<&Mount> {
        self.mounts.iter().find(|mount| mount.id == id)
    }

    pub(crate) fn find_mut(&mut self, id: MountId) -> Option<&mut Mount> {
        self.mounts.iter_mut().find(|mount| mount.id == id)
    }

    pub(super) fn find_by_mount_point(&self, parent: MountId, shadowed: EntryId) -> Option<&Mount> {
        self.iter().find(|mount| {
            mount
                .parent
                .as_ref()
                .is_some_and(|point| point.mount == parent && point.shadowed == shadowed)
        })
    }

    /// A shadowed directory's canonical identity is its mount's root.
    fn canonical(&self, mount: MountId, local: EntryId) -> (MountId, EntryId) {
        self.find_by_mount_point(mount, local)
            .map_or((mount, local), |alias| (alias.id, ROOT_ID))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Mount> {
        self.mounts.iter()
    }

    pub(crate) fn insert(&mut self, fs: FS, parent: MountPoint) -> Result<MountId> {
        if self.next_id > MAX_MOUNT_ID {
            return Err(ErrorKind::StorageFull.into());
        }
        self.healthy(parent.mount)?;
        if self
            .find_by_mount_point(parent.mount, parent.shadowed)
            .is_some()
        {
            return Err(ErrorKind::AlreadyExists.into());
        }
        let id = self.next_id;
        self.mounts.push(Mount {
            id,
            kind: fs.kind(),
            fs: Rc::new(LocalRwLock::new(fs)),
            parent: Some(parent),
            corrupted: false,
            read_only: false,
            source: None,
        });
        self.next_id += 1;
        Ok(id)
    }

    fn mark_corrupted(&mut self, id: MountId, local: EntryId) {
        if let Some(mount) = self.mounts.iter_mut().find(|mount| mount.id == id)
            && !mount.corrupted
        {
            log::error!(
                "FS mount {} ({:?}, {}) returned invalid local ID {local:x}; quarantined until reboot",
                mount.id,
                mount.kind,
                mount.path()
            );
            mount.corrupted = true;
        }
    }

    fn healthy(&self, id: MountId) -> Result<&Mount> {
        let mount = self.find(id).ok_or(ErrorKind::InvalidInput)?;
        if mount.corrupted {
            Err(ErrorKind::InvalidData.into())
        } else {
            Ok(mount)
        }
    }
}

/// A resolved entry owns the lock handle, so its guards never borrow the table.
/// `id` is canonical internal identity; only `local` is passed to the backend.
pub(crate) struct Resolved {
    pub mount: MountId,
    pub local: EntryId,
    pub id: EntryId,
    pub kind: MountKind,
    fs: Rc<LocalRwLock<FS>>,
    table: Rc<RefCell<MountTable>>,
    /// Aliasing/forwarding must also recheck the originating mount after waits.
    origin: Option<MountId>,
}

impl Resolved {
    /// Explicit mount access, also used for root-FS internals and forwarding.
    pub fn on_mount(
        table: &Rc<RefCell<MountTable>>,
        mount: MountId,
        local: EntryId,
    ) -> Result<Self> {
        let mounts = table.borrow();
        let found = mounts.healthy(mount)?;
        Ok(Self {
            mount,
            local,
            id: join(mount, local),
            kind: found.kind,
            fs: found.fs.clone(),
            table: table.clone(),
            origin: None,
        })
    }

    pub fn resolve(table: &Rc<RefCell<MountTable>>, internal: EntryId) -> Result<Self> {
        let (origin, local) = split(internal);
        let (mount, local) = {
            let mounts = table.borrow();
            mounts.healthy(origin)?;
            mounts.canonical(origin, local)
        };
        let mut resolved = Self::on_mount(table, mount, local)?;
        resolved.origin = (mount != origin).then_some(origin);
        Ok(resolved)
    }

    pub fn healthy(&self) -> Result<()> {
        let mounts = self.table.borrow();
        mounts.healthy(self.mount)?;
        if let Some(origin) = self.origin {
            mounts.healthy(origin)?;
        }
        Ok(())
    }

    pub async fn read(&self) -> Result<LocalRwLockReadGuard<'_, FS>> {
        self.healthy()?;
        let guard = self.fs.read().await;
        self.healthy()?;
        Ok(guard)
    }

    pub async fn write(&self) -> Result<LocalRwLockWriteGuard<'_, FS>> {
        self.writable()?;
        let guard = self.fs.write().await;
        self.writable()?;
        Ok(guard)
    }

    pub fn writable(&self) -> Result<()> {
        self.healthy()?;
        if self.table.borrow().healthy(self.mount)?.read_only {
            Err(super::map_native_error(moto_rt::Error::NotAllowed))
        } else {
            Ok(())
        }
    }

    /// Backend output validation; never apply this check to a client ID.
    pub fn check_local(&self, local: EntryId) -> Result<EntryId> {
        self.healthy()?;
        if local & !LOCAL_MASK != 0 {
            self.table.borrow_mut().mark_corrupted(self.mount, local);
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(local)
    }

    pub fn export(&self, local: EntryId) -> Result<EntryId> {
        self.check_local(local)?;
        let mounts = self.table.borrow();
        let (mount, local) = mounts.canonical(self.mount, local);
        mounts.healthy(mount)?;
        Ok(join(mount, local))
    }

    pub fn is_mount_root(&self) -> bool {
        self.mount != 0 && self.local == ROOT_ID
    }

    pub fn protect_root(&self) -> Result<()> {
        if self.is_mount_root() {
            Err(super::map_native_error(moto_rt::Error::NotAllowed))
        } else {
            Ok(())
        }
    }

    /// Name/sibling requests on a mounted root refer to the shadowed entry.
    pub fn namespace_entry(self) -> Result<Self> {
        if !self.is_mount_root() {
            return Ok(self);
        }
        self.healthy()?;
        let (mount, local) = {
            let mounts = self.table.borrow();
            let point = mounts
                .healthy(self.mount)?
                .parent
                .as_ref()
                .ok_or(ErrorKind::InvalidData)?;
            (point.mount, point.shadowed)
        };
        let mut forwarded = Self::on_mount(&self.table, mount, local)?;
        forwarded.origin = Some(self.mount);
        Ok(forwarded)
    }
}

/// An internal ID's canonical identity, ignoring quarantine. Only lock release
/// uses it: releasing a lock never touches a filesystem.
pub(super) fn canonical_unchecked(table: &Rc<RefCell<MountTable>>, internal: EntryId) -> EntryId {
    let (mount, local) = split(internal);
    let (mount, local) = table.borrow().canonical(mount, local);
    join(mount, local)
}

pub(crate) async fn stat_path(
    table: &Rc<RefCell<MountTable>>,
    role: Role,
    path: &str,
) -> Result<(EntryId, EntryKind)> {
    if !path.starts_with('/') {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut names = path.split('/').filter(|name| !name.is_empty()).peekable();
    // Even "/" goes through the root corruption gate.
    let mut entry = Resolved::resolve(table, ROOT_ID)?;
    let (mut id, mut kind) = (entry.id, EntryKind::Directory);
    while names.peek().is_some() {
        // Keep this mount's read lock until the walk crosses into another.
        let fs = entry.read().await?;
        let mut local = entry.local;
        for name in names.by_ref() {
            if kind != EntryKind::Directory {
                return Err(ErrorKind::NotFound.into());
            }
            // Another reader may have quarantined the mount meanwhile.
            entry.healthy()?;
            let (child, child_kind) = fs
                .stat(role, local, name)
                .await?
                .ok_or(ErrorKind::NotFound)?;
            (id, kind) = (entry.export(child)?, child_kind);
            let (mount, child_local) = split(id);
            if mount != entry.mount {
                break;
            }
            local = child_local;
        }
        drop(fs);
        if names.peek().is_some() {
            entry = Resolved::resolve(table, id)?;
        }
    }
    Ok((id, kind))
}

pub(crate) async fn flush(table: &Rc<RefCell<MountTable>>) -> Result<()> {
    let count = table.borrow().iter().count();
    let mut first_error = None;
    let mut corrupted = false;
    for index in 0..count {
        let id = {
            let mounts = table.borrow();
            let mount = mounts.iter().nth(index).unwrap();
            if mount.read_only && !mount.corrupted {
                continue;
            }
            mount.id
        };
        let result = async {
            let entry = Resolved::on_mount(table, id, ROOT_ID)?;
            let mut fs = entry.write().await?;
            fs.flush().await
        }
        .await;
        if let Err(err) = result {
            corrupted |= table.borrow().find(id).is_some_and(|mount| mount.corrupted);
            if first_error.is_none() {
                first_error = Some(err);
            }
        }
    }
    if corrupted {
        Err(ErrorKind::InvalidData.into())
    } else {
        first_error.map_or(Ok(()), Err)
    }
}

pub(crate) async fn info(table: &Rc<RefCell<MountTable>>, cursor: u32) -> Result<MountInfo> {
    let mut info = {
        let mounts = table.borrow();
        let mount = mounts
            .iter()
            .nth(cursor as usize)
            .ok_or(ErrorKind::InvalidInput)?;
        MountInfo {
            id: mount.id,
            kind: mount.kind,
            path: mount.path().to_owned(),
            corrupted: mount.corrupted,
            read_only: mount.read_only,
            source: mount.source,
            used: None,
            entries: None,
            cap: None,
        }
    };
    if !info.corrupted {
        let result = async {
            let entry = Resolved::on_mount(table, info.id, ROOT_ID)?;
            let fs = entry.read().await?;
            match &*fs {
                FS::MotorFs(fs) => {
                    let blocks = fs.num_blocks();
                    info.used = disk_usage(blocks, fs.empty_blocks().await?);
                    info.cap = blocks.checked_mul(moto_sdk::async_fs::BLOCK_SIZE as u64);
                }
                FS::MemFs(fs) => {
                    info.used = Some(fs.used_bytes());
                    info.entries = Some(fs.entry_count());
                    info.cap = Some(fs.max_size());
                }
            }
            entry.healthy()
        }
        .await;
        if let Err(err) = result {
            if !table
                .borrow()
                .find(info.id)
                .is_some_and(|mount| mount.corrupted)
            {
                return Err(err);
            }
            info.corrupted = true;
            info.used = None;
            info.entries = None;
            info.cap = None;
        }
    }
    Ok(info)
}

/// Disk usage from the device's block count and the superblock's free count.
/// A corrupt free count yields unknown usage instead of an underflow.
pub(crate) fn disk_usage(blocks: u64, free: u64) -> Option<u64> {
    blocks
        .checked_sub(free)
        .and_then(|used| used.checked_mul(moto_sdk::async_fs::BLOCK_SIZE as u64))
}

/// Free bytes from the device's block count and the superblock's free count.
/// A corrupt free count yields an unknown value instead of an overflow.
pub(crate) fn disk_free(blocks: u64, free: u64) -> Option<u64> {
    free.checked_mul(moto_sdk::async_fs::BLOCK_SIZE as u64)
        .filter(|_| free <= blocks)
}
