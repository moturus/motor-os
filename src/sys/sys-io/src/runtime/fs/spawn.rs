//! Building child processes on a client's behalf (CMD_SPAWN): sys-io
//! authorizes and locks the executable, loads it into a new address space,
//! adds the vDSO, and creates the process with the client as its parent. The
//! child stays stopped; its parent writes the startup data and wakes it.

pub(crate) mod elf;
pub(crate) mod pager;
mod vdso;

use super::FsRuntime;
use moto_sdk::async_fs::{AccessPermissions, EntryId, EntryKind, FileSystem, Role};
use moto_sdk::sys_io::api_fs;
use moto_sys::{SysHandle, SysMem, SysObj, syscalls::RaiiHandle};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::{ErrorKind, Result};

use elf::PAGE;

fn native(code: moto_rt::ErrorCode) -> std::io::Error {
    std::io::Error::from_raw_os_error(code as i32)
}

/// A zeroed buffer, or an error instead of aborting sys-io.
pub(super) fn try_zeroed(len: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| std::io::Error::from(ErrorKind::OutOfMemory))?;
    bytes.resize(len, 0);
    Ok(bytes)
}

/// Executables that must not change: each reference is a construction in
/// progress or a live demand-paged mapping of the file.
#[derive(Default)]
pub(crate) struct ExecLocks {
    refs: BTreeMap<EntryId, u32>,
}

impl ExecLocks {
    pub(crate) fn is_locked(&self, entry: EntryId) -> bool {
        self.refs.contains_key(&entry)
    }

    pub(crate) fn num_locked(&self) -> usize {
        self.refs.len()
    }

    fn acquire(&mut self, entry: EntryId) {
        *self.refs.entry(entry).or_insert(0) += 1;
    }

    fn release(&mut self, entry: EntryId) {
        let count = self
            .refs
            .get_mut(&entry)
            .expect("an executable lock reference");
        *count -= 1;
        if *count == 0 {
            self.refs.remove(&entry);
        }
    }
}

/// Counters for the stats responder.
#[derive(Default)]
pub(crate) struct SpawnStats {
    pub requests: Cell<u64>,
    /// Microseconds spent building children, in their relocation passes, and
    /// installing their vDSOs.
    pub build_us: Cell<u64>,
    pub scan_us: Cell<u64>,
    pub vdso_us: Cell<u64>,
}

impl SpawnStats {
    fn add_us(counter: &Cell<u64>, since: moto_rt::time::Instant) {
        counter.set(counter.get() + since.elapsed().as_micros() as u64);
    }
}

/// A construction reference on an executable, released on drop.
pub(crate) struct ConstructionLock {
    runtime: FsRuntime,
    entry: EntryId,
}

impl ConstructionLock {
    pub(crate) fn new(runtime: &FsRuntime, entry: EntryId) -> Self {
        runtime.exec_locks.borrow_mut().acquire(entry);
        Self {
            runtime: runtime.clone(),
            entry,
        }
    }
}

impl Drop for ConstructionLock {
    fn drop(&mut self) {
        self.runtime.exec_locks.borrow_mut().release(self.entry);
    }
}

/// Reads exactly `dst.len()` bytes at `offset`, block by block.
async fn read_exact_at(
    role: Role,
    entry: &super::mounts::Resolved,
    mut offset: u64,
    mut dst: &mut [u8],
) -> Result<()> {
    let block = moto_sdk::async_fs::BLOCK_SIZE as u64;
    let fs = entry.read().await?;
    while !dst.is_empty() {
        entry.healthy()?;
        let in_block = ((block - offset % block) as usize).min(dst.len());
        let (head, tail) = dst.split_at_mut(in_block);
        let read = fs.read(role, entry.local, offset, head).await?;
        if read != in_block {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        offset += in_block as u64;
        dst = tail;
    }
    Ok(())
}

/// Reads a file range in batches, prefetching each batch so its blocks are
/// fetched from the device concurrently.
pub(crate) async fn read_range(
    runtime: &FsRuntime,
    role: Role,
    entry: EntryId,
    offset: u64,
    dst: &mut [u8],
) -> Result<()> {
    const BATCH: usize = 64 * 4096;
    let block = moto_sdk::async_fs::BLOCK_SIZE as u64;
    let entry = runtime.resolve(entry)?;
    let mut done = 0;
    while done < dst.len() {
        if done != 0 {
            // Synchronous MemFs reads and hot cache hits never suspend; yield
            // between 256 KiB batches so large eager loads stay cooperative.
            moto_sdk::async_runtime::yield_to_io().await;
        }
        let len = (dst.len() - done).min(BATCH);
        let first_key = (offset + done as u64) / block;
        let last_key = (offset + (done + len) as u64 - 1) / block;
        if entry.kind == api_fs::MountKind::MotorFs {
            entry
                .read()
                .await?
                .prefetch(entry.local, first_key, last_key - first_key + 1)
                .await;
        }
        read_exact_at(
            role,
            &entry,
            offset + done as u64,
            &mut dst[done..done + len],
        )
        .await?;
        done += len;
    }
    Ok(())
}

async fn read_vec(
    runtime: &FsRuntime,
    role: Role,
    entry: EntryId,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>> {
    let mut bytes = try_zeroed(len as usize)?;
    read_range(runtime, role, entry, offset, &mut bytes).await?;
    Ok(bytes)
}

/// Bounds concurrent `build()` executions so active spawns cannot hold
/// unbounded eager aliases across awaits.
const MAX_CONCURRENT_SPAWNS: usize = 8;

/// Lightweight cooperative concurrency limit on active child builds.
#[derive(Default)]
pub(crate) struct SpawnLimiter {
    active: Cell<usize>,
    notify: moto_sdk::async_runtime::LocalNotify,
}

struct SpawnSlot<'a>(&'a SpawnLimiter);

impl Drop for SpawnSlot<'_> {
    fn drop(&mut self) {
        self.0.active.set(self.0.active.get() - 1);
        self.0.notify.notify_one();
    }
}

impl SpawnLimiter {
    async fn acquire(&self) -> SpawnSlot<'_> {
        loop {
            let active = self.active.get();
            if active < MAX_CONCURRENT_SPAWNS {
                self.active.set(active + 1);
                return SpawnSlot(self);
            }
            self.notify.notified().await;
        }
    }
}

/// One eagerly loaded segment: an optional eagerly mapped prefix
/// `[segment.page_start(), eager_end)` aliased at `local`, plus an optional
/// deferred pure-zero BSS tail `[eager_end, segment.page_end())` in normal
/// userspace (with any relocated tail pages held in `reloc_pages`).
struct EagerSegment {
    segment: elf::Segment,
    eager_end: u64,
    local: Option<u64>,
    reloc_pages: BTreeMap<u64, pager::PageBuf>,
}

/// Bounds temporary scratch pages for relocations targeting eager BSS tails.
const MAX_BSS_RELOC_PAGES: usize = 256;
/// Bounds eager zero tails in `CUSTOM_USERSPACE_REGION` (no demand paging).
const MAX_CUSTOM_ZERO_BYTES: u64 = PAGED_MIN_FILE;
/// Absolute safety cap on eagerly aliased bytes per image (above the 256 MiB
/// `MAX_INDEXED_PAGES` fallback threshold).
const MAX_EAGER_BYTES: u64 = 512 << 20;
/// Matches kernel `config::MAX_URL_SIZE`.
const MAX_ADDRESS_SPACE_URL: usize = 256;

/// The child's eagerly loaded segments (in ascending page order) and the
/// read-only segments left to the pager.
struct Aliases {
    segments: Vec<EagerSegment>,
    paged: Vec<elf::Segment>,
    bss_reloc_pages: usize,
    custom_zero_bytes: u64,
    eager_file_bytes: u64,
    max_file_bytes: u64,
}

impl Aliases {
    /// Applies an 8-byte `R_X86_64_RELATIVE` relocation into an eagerly loaded
    /// segment (its mapped prefix, its deferred zero tail, or straddling both).
    fn apply_reloc(&mut self, dst: u64, addend: u64) -> Result<bool> {
        let Some(dst_end) = dst.checked_add(8) else {
            return Err(ErrorKind::InvalidInput.into());
        };
        let idx = self
            .segments
            .partition_point(|s| s.segment.page_end() <= dst);
        let Some(seg) = self.segments.get_mut(idx) else {
            return Ok(false);
        };
        if dst < seg.segment.page_start() || dst_end > seg.segment.page_end() {
            return Ok(false);
        }
        if dst_end <= seg.eager_end {
            let local =
                seg.local.ok_or(ErrorKind::InvalidInput)? + (dst - seg.segment.page_start());
            unsafe { (local as usize as *mut u64).write_unaligned(addend) };
            return Ok(true);
        }
        let bytes = addend.to_le_bytes();
        if dst < seg.eager_end {
            let len = (seg.eager_end - dst) as usize;
            let local =
                seg.local.ok_or(ErrorKind::InvalidInput)? + (dst - seg.segment.page_start());
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), local as usize as *mut u8, len);
            }
        }
        let mut pos = dst.max(seg.eager_end);
        while pos < dst_end {
            let page = pos & !(PAGE - 1);
            let to = dst_end.min(page + PAGE);
            let buf = match seg.reloc_pages.entry(page) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    if self.bss_reloc_pages == MAX_BSS_RELOC_PAGES {
                        return Err(ErrorKind::OutOfMemory.into());
                    }
                    let page_buf = pager::PageBuf::new(1).ok_or(ErrorKind::OutOfMemory)?;
                    self.bss_reloc_pages += 1;
                    entry.insert(page_buf)
                }
            };
            let dst_off = (pos - page) as usize;
            let src_off = (pos - dst) as usize;
            let len = (to - pos) as usize;
            buf.bytes()[dst_off..dst_off + len].copy_from_slice(&bytes[src_off..src_off + len]);
            pos = to;
        }
        Ok(true)
    }
}

impl Drop for Aliases {
    fn drop(&mut self) {
        for seg in &self.segments {
            if let Some(local) = seg.local {
                SysMem::unmap(SysHandle::SELF, 0, u64::MAX, local).unwrap();
            }
        }
    }
}

/// Maps a segment's file-backed pages into the child through a local alias and
/// defers pure-zero BSS tails in normal userspace to demand-zero paging.
async fn load_segment(
    runtime: &FsRuntime,
    role: Role,
    entry: EntryId,
    space: SysHandle,
    segment: &elf::Segment,
    aliases: &mut Aliases,
) -> Result<()> {
    let mut flags = SysMem::F_SHARE_SELF | SysMem::F_READABLE;
    if segment.writable {
        flags |= SysMem::F_WRITABLE;
    }
    if segment.executable {
        flags |= SysMem::F_EXECUTABLE;
    }
    let file_page_end = segment.file_page_end();
    let eager_end = if segment.page_end() <= moto_sys::USERSPACE_REGION_END {
        file_page_end
    } else {
        let zero_bytes = segment.page_end() - file_page_end;
        aliases.custom_zero_bytes = aliases.custom_zero_bytes.saturating_add(zero_bytes);
        if aliases.custom_zero_bytes > MAX_CUSTOM_ZERO_BYTES {
            return Err(ErrorKind::OutOfMemory.into());
        }
        segment.page_end()
    };
    let file_bytes = file_page_end - segment.page_start();
    aliases.eager_file_bytes = aliases.eager_file_bytes.saturating_add(file_bytes);
    if aliases.eager_file_bytes > aliases.max_file_bytes
        || aliases
            .eager_file_bytes
            .saturating_add(aliases.custom_zero_bytes)
            > MAX_EAGER_BYTES
    {
        return Err(ErrorKind::OutOfMemory.into());
    }
    let eager_pages = (eager_end - segment.page_start()) / PAGE;
    let local = if eager_pages > 0 {
        let (remote, local) = SysMem::map2(
            space,
            flags,
            u64::MAX,
            segment.page_start(),
            PAGE,
            eager_pages,
        )
        .map_err(native)?;
        aliases.segments.push(EagerSegment {
            segment: *segment,
            eager_end,
            local: Some(local),
            reloc_pages: BTreeMap::new(),
        });
        if remote != segment.page_start() {
            return Err(ErrorKind::InvalidData.into());
        }
        Some(local)
    } else {
        aliases.segments.push(EagerSegment {
            segment: *segment,
            eager_end,
            local: None,
            reloc_pages: BTreeMap::new(),
        });
        None
    };
    if let Some(local) = local.filter(|_| segment.filesz > 0) {
        let dst = unsafe {
            core::slice::from_raw_parts_mut(
                (local + (segment.vaddr - segment.page_start())) as usize as *mut u8,
                segment.filesz as usize,
            )
        };
        read_range(runtime, role, entry, segment.offset, dst).await?;
    }
    Ok(())
}

/// How the pager finds a lazily relocated page's records, built by one
/// validating pass over the table at load: `first[i]` is the first record
/// that may overlap page `i` (destination at least the page start minus 7);
/// pages past the end of `first` start at `count`.
pub(crate) struct RelocIndex {
    pub table_offset: u64,
    pub first: Vec<u32>,
    /// One past this segment's last record, not the whole table's end.
    pub count: u32,
}

/// The most pages a relocation index spans (256 MiB of relocated data); a
/// larger span is loaded eagerly rather than indexed.
const MAX_INDEXED_PAGES: usize = 65536;

/// A writable segment being prepared for the pager.
struct LazyData {
    segment: elf::Segment,
    first: Vec<u32>,
    count: u32,
    last_dst: u64,
    /// One past the last byte any relocation writes.
    reloc_end: u64,
}

impl LazyData {
    fn new(segment: elf::Segment) -> Self {
        Self {
            segment,
            first: Vec::new(),
            count: 0,
            last_dst: 0,
            reloc_end: 0,
        }
    }

    /// Indexes record `idx`; false if the segment's records are unsorted or
    /// span too many pages to index.
    fn add(&mut self, idx: u64, dst: u64) -> bool {
        let Ok(count) = u32::try_from(idx + 1) else {
            return false;
        };
        if dst < self.last_dst {
            return false;
        }
        self.last_dst = dst;
        self.count = count;
        self.reloc_end = self.reloc_end.max(dst + 8);
        let pages = self.segment.num_pages() as usize;
        while self.first.len() < pages
            && (self.segment.page_start() + self.first.len() as u64 * PAGE).saturating_sub(7) <= dst
        {
            if self.first.len() == MAX_INDEXED_PAGES || self.first.try_reserve(1).is_err() {
                return false;
            }
            self.first.push(count - 1);
        }
        true
    }
}

/// One pass over the RELA table: validates every record, applies those that
/// land in eagerly loaded segments, and indexes those for lazily relocated
/// ones. Images are linked at their run address, so the addend is the value.
/// Returns a fallback plan when a segment cannot be served lazily.
async fn scan_relocations(
    runtime: &FsRuntime,
    role: Role,
    entry: EntryId,
    relocations: &elf::Relocations,
    aliases: &mut Aliases,
    lazy: &mut [LazyData],
) -> Result<Option<Plan>> {
    const CHUNK: u64 = 2730 * elf::RELA_ENTRY_SIZE;
    const YIELD_CHUNKS: u64 = 4;
    let mut buf = try_zeroed(relocations.size.min(CHUNK) as usize)?;
    let mut done = 0;
    let mut idx = 0_u64;
    while done < relocations.size {
        if done != 0 && (done / CHUNK).is_multiple_of(YIELD_CHUNKS) {
            // Small tables (<= ~256 KiB) scan without yielding; larger tables
            // yield periodically so synchronous MemFs/cache hits cannot stall sys-io.
            moto_sdk::async_runtime::yield_to_io().await;
        }
        let len = (relocations.size - done).min(CHUNK);
        read_range(
            runtime,
            role,
            entry,
            relocations.offset + done,
            &mut buf[..len as usize],
        )
        .await?;
        for record in buf[..len as usize]
            .as_chunks::<{ elf::RELA_ENTRY_SIZE as usize }>()
            .0
        {
            let (dst, kind, addend) = elf::rela_at(record);
            match kind {
                elf::R_X86_64_NONE => {}
                elf::R_X86_64_RELATIVE => {
                    if aliases.apply_reloc(dst, addend)? {
                        // Applied to an eagerly loaded prefix or deferred zero tail.
                    } else if let Some(data) = lazy.iter_mut().find(|d| {
                        dst >= d.segment.page_start()
                            && dst
                                .checked_add(8)
                                .is_some_and(|end| end <= d.segment.page_end())
                    }) {
                        if !data.add(idx, dst) {
                            return Ok(Some(Plan::PagedText));
                        }
                    } else if aliases.paged.iter().any(|s| {
                        dst >= s.page_start()
                            && dst.checked_add(8).is_some_and(|end| end <= s.page_end())
                    }) {
                        // A relocated read-only page cannot be demand-paged
                        // from the file: the caller loads the image eagerly.
                        return Ok(Some(Plan::Eager));
                    } else {
                        return Err(ErrorKind::InvalidInput.into());
                    }
                }
                _ => return Err(ErrorKind::InvalidInput.into()),
            }
            idx += 1;
        }
        done += len;
    }
    Ok(None)
}

/// The file's size, once the requester's role is allowed to run it.
async fn executable_size(runtime: &FsRuntime, role: Role, entry: EntryId) -> Result<u64> {
    let entry = runtime.resolve(entry)?;
    let metadata = entry.read().await?.metadata(role, entry.local).await?;
    if metadata.kind() != EntryKind::File {
        return Err(ErrorKind::InvalidInput.into());
    }
    if !matches!(
        metadata.access(role)?,
        AccessPermissions::Rwx | AccessPermissions::Rx
    ) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(metadata.size)
}

/// Files below this size are loaded eagerly: a demand fault costs more than
/// copying a few pages up front.
const PAGED_MIN_FILE: u64 = 1 << 20;

/// Builds the child; returns sys-io's own handle to it and the number of the
/// handle in the requester's table.
async fn build(
    runtime: &FsRuntime,
    role: Role,
    connection: SysHandle,
    req: &api_fs::SpawnRequest,
    space_url: &str,
) -> Result<(RaiiHandle, u64)> {
    // Hold the concurrency slot strictly across `build()`, never across the
    // caller's response-ring send, so stalled clients cannot starve spawns.
    let _slot = runtime.spawn_limiter.acquire().await;
    let entry = req.entry_id;
    // Authorize as the requester before reading a byte or locking the file.
    let file_size = executable_size(runtime, role, entry).await?;
    // No await separates authorization from locking on the cooperative FS
    // runtime. Mutations check this lock under the FS write guard, so even
    // writers already queued behind the metadata read must respect it.
    let _lock = ConstructionLock::new(runtime, entry);

    let header_bytes = read_vec(runtime, role, entry, 0, file_size.min(64)).await?;
    let header = elf::parse_header(&header_bytes, file_size)?;
    let table = read_vec(runtime, role, entry, header.phoff, header.phnum * 56).await?;
    let image = elf::parse_program_headers(&header, &table, file_size)?;
    let relocations = match image.dynamic {
        Some((offset, size)) => {
            let bytes = read_vec(runtime, role, entry, offset, size).await?;
            elf::parse_dynamic(&image, &bytes, file_size)?
        }
        None => elf::Relocations::default(),
    };

    let eager_bytes = image.segments.iter().fold(0_u64, |acc, segment| {
        acc.saturating_add(segment.file_pages().saturating_mul(PAGE))
    });
    let mut plan = if file_size < PAGED_MIN_FILE && eager_bytes < PAGED_MIN_FILE {
        Plan::Eager
    } else {
        Plan::PagedAll
    };
    // Images the paged plans cannot serve are rebuilt with a simpler plan:
    // unsorted relocations need eager data, relocated read-only pages an
    // eager image.
    let space = loop {
        match load_image(
            runtime,
            role,
            entry,
            file_size,
            space_url,
            &image,
            &relocations,
            plan,
        )
        .await?
        {
            Load::Ready(space) => break space,
            Load::Fallback(next) => plan = next,
        }
    };

    let vdso_started = moto_rt::time::Instant::now();
    vdso::load(space.syshandle()).map_err(native)?;
    SpawnStats::add_us(&runtime.spawn_stats.vdso_us, vdso_started);

    let url = format!(
        "process:entry_point={};capabilities={};detached={};requester={}",
        image.entry,
        req.capabilities,
        u64::from(req.detached),
        connection.as_u64()
    );
    let (own, theirs) = SysObj::create_res1(space.syshandle(), 0, &url).map_err(native)?;
    Ok((RaiiHandle::from(own), theirs))
}

/// How the image is loaded.
#[derive(Clone, Copy, PartialEq)]
enum Plan {
    Eager,
    /// Read-only segments paged, writable ones eager.
    PagedText,
    /// Writable segments paged and relocated on demand too.
    PagedAll,
}

enum Load {
    Ready(RaiiHandle),
    Fallback(Plan),
}

/// Creates the child's address space and loads the image into it.
#[allow(clippy::too_many_arguments)]
async fn load_image(
    runtime: &FsRuntime,
    role: Role,
    entry: EntryId,
    file_size: u64,
    space_url: &str,
    image: &elf::Image,
    relocations: &elf::Relocations,
    plan: Plan,
) -> Result<Load> {
    let space = RaiiHandle::from(SysObj::create(SysHandle::NONE, 0, space_url).map_err(native)?);

    let mut aliases = Aliases {
        segments: Vec::with_capacity(image.segments.len()),
        paged: Vec::new(),
        bss_reloc_pages: 0,
        custom_zero_bytes: 0,
        eager_file_bytes: 0,
        max_file_bytes: file_size.saturating_add((image.segments.len() as u64) * 2 * PAGE),
    };
    let mut lazy = Vec::new();
    for segment in &image.segments {
        if plan != Plan::Eager
            && segment.congruent()
            && segment.page_end() <= moto_sys::USERSPACE_REGION_END
        {
            if !segment.writable {
                aliases.paged.push(*segment);
                continue;
            }
            if plan == Plan::PagedAll {
                lazy.push(LazyData::new(*segment));
                continue;
            }
        }
        load_segment(
            runtime,
            role,
            entry,
            space.syshandle(),
            segment,
            &mut aliases,
        )
        .await?;
    }
    let scan_started = moto_rt::time::Instant::now();
    let fallback =
        scan_relocations(runtime, role, entry, relocations, &mut aliases, &mut lazy).await?;
    SpawnStats::add_us(&runtime.spawn_stats.scan_us, scan_started);
    if let Some(plan) = fallback {
        return Ok(Load::Fallback(plan));
    }

    // Reserve pure-zero BSS tails lazily and pre-fill any relocated tail pages.
    // All remaining pages zero-fill in the kernel without waking sys-io or
    // holding an executable lock after construction finishes.
    for seg in &mut aliases.segments {
        if seg.eager_end < seg.segment.page_end() {
            let pages = (seg.segment.page_end() - seg.eager_end) / PAGE;
            let id = SysMem::pager_reserve(
                space.syshandle(),
                seg.eager_end,
                pages,
                seg.segment.writable,
                seg.segment.executable,
            )
            .map_err(native)?;
            SysMem::pager_zero_from(id, seg.eager_end).map_err(native)?;
            for (page, buf) in core::mem::take(&mut seg.reloc_pages) {
                SysMem::pager_fill(id, page, buf.ptr as u64, 1).map_err(native)?;
            }
        }
    }

    // Reserve paged segments only now that the image is known to be
    // loadable this way. Each is registered at once: if the build fails
    // later, dropping the address space retires it and releases its lock.
    for segment in &aliases.paged {
        let id = SysMem::pager_reserve(
            space.syshandle(),
            segment.page_start(),
            segment.num_pages(),
            false,
            segment.executable,
        )
        .map_err(native)?;
        runtime
            .pager
            .add(id, pager::Mapping::new(entry, role, *segment, None));
    }
    for data in lazy {
        let segment = data.segment;
        let id = SysMem::pager_reserve(
            space.syshandle(),
            segment.page_start(),
            segment.num_pages(),
            true,
            false,
        )
        .map_err(native)?;
        let index = RelocIndex {
            table_offset: relocations.offset,
            first: data.first,
            count: data.count,
        };
        runtime
            .pager
            .add(id, pager::Mapping::new(entry, role, segment, Some(index)));
        // Pages past both the file bytes and every relocation are zeros.
        let zero_from = segment
            .file_page_end()
            .max(data.reloc_end.next_multiple_of(PAGE));
        if zero_from < segment.page_end() {
            SysMem::pager_zero_from(id, zero_from).map_err(native)?;
        }
    }
    Ok(Load::Ready(space))
}

pub(super) async fn on_cmd_spawn(
    msg: moto_sdk::ipc::io_channel::Msg,
    sender: &moto_sdk::ipc::io_channel::Sender,
    runtime: FsRuntime,
    capabilities: u64,
) -> Result<()> {
    let mut req = api_fs::spawn_msg_decode(msg, sender).map_err(crate::util::map_native_error)?;
    if !moto_sys::caps::can_spawn(capabilities, req.capabilities, req.detached) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    if req.debug_name.trim().is_empty() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let space_url = format!(
        "address_space:debug_name={}",
        moto_sys::url_encode(&req.debug_name)
    );
    if space_url.len() > MAX_ADDRESS_SPACE_URL {
        return Err(ErrorKind::InvalidInput.into());
    }
    req.entry_id = runtime.decode(req.entry_id)?.id;
    let stats = &runtime.spawn_stats;
    stats.requests.set(stats.requests.get() + 1);
    let started = moto_rt::time::Instant::now();
    let role = super::fs_role(capabilities);
    let (own, theirs) = build(&runtime, role, sender.remote_handle(), &req, &space_url).await?;
    SpawnStats::add_us(&stats.build_us, started);

    // A send into the ring succeeds even when the requester has already
    // closed the connection, so check after sending too. Abandoning kills
    // the child and withdraws the requester's handle only if nobody has woken
    // it, so a requester that read the response in time keeps its child.
    let delivered = sender
        .send(api_fs::spawn_resp_encode(msg.id, theirs))
        .await
        .is_ok()
        && SysObj::is_connected(sender.remote_handle()).unwrap_or(false);
    if !delivered {
        let _ = SysObj::put_remote_1(
            own.syshandle(),
            SysHandle::from_u64(theirs),
            SysObj::ABANDON_DELEGATED,
        );
    }
    Ok(())
}
