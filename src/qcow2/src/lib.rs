//! Minimal zero-dependency pure-Rust QCOW2 disk image library.
//!
//! Supports creating, reading, writing, zeroing, and resizing QCOW2 v2/v3 images
//! without external crates or platform-specific I/O APIs.
//!
//! Unsupported QCOW2 features (backing files, encryption, compressed clusters,
//! extended L2 entries, external data files, and writing to images with internal
//! snapshots) are explicitly detected and rejected rather than misread.

mod cache;
mod header;
mod refcount;

use cache::{ClusterCache, read_padded_at, write_full_at};
use header::{
    Header, L2_ZERO_FLAG, MAX_HOST_OFFSET, MAX_REFCOUNT_TABLE_BYTES, OFFSET_MASK, OFLAG_COMPRESSED,
    OFLAG_COPIED, V3_HEADER_LEN, invalid_data, is_cluster_aligned, l1_clusters_for, read_be_u64,
    required_l1_entries, write_be_u64,
};
use refcount::{RefcountTable, write_refcount};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub use header::{
    DEFAULT_CLUSTER_BITS, DEFAULT_REFCOUNT_ORDER, MAGIC, MAX_CLUSTER_BITS, MAX_REFCOUNT_ORDER,
    MIN_CLUSTER_BITS, SECTOR_SIZE,
};

const L2_CACHE_CAPACITY: usize = 64;

/// Options for creating a new QCOW2 v3 image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateOptions {
    /// Log2 of the cluster size in bytes (`9..=21`; default `16` = 64 KiB).
    pub cluster_bits: u32,
    /// Log2 of the refcount entry width in bits (`0..=6`; default `4` = 16-bit).
    pub refcount_order: u32,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            cluster_bits: DEFAULT_CLUSTER_BITS,
            refcount_order: DEFAULT_REFCOUNT_ORDER,
        }
    }
}

/// Returns true if `bytes` begins with the 4-byte QCOW2 magic (`QFI\xfb`).
pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == MAGIC.to_be_bytes()
}

/// Returns true if the file at `path` begins with the QCOW2 magic bytes.
pub fn is_qcow2(path: &Path) -> io::Result<bool> {
    let mut magic = [0u8; 4];
    let mut file = File::open(path)?;
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(has_magic(&magic)),
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(err),
    }
}

/// Parsed L2 descriptor for a single guest cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum L2Entry {
    /// Unallocated: reads as zeroes, no host cluster assigned.
    Unallocated,
    /// Explicit zero cluster; may still carry a preallocated host cluster.
    Zero { host_offset: u64, copied: bool },
    /// Standard allocated data cluster.
    Standard { host_offset: u64, copied: bool },
}

/// What zeroing guest ranges will do, validated but not yet applied (the first
/// phase of two-phase zeroing).
#[derive(Default)]
struct ZeroPlan {
    /// `(host offset, length)` byte ranges to overwrite with zeroes in place.
    partial_zeros: Vec<(u64, usize)>,
    /// Whole clusters to unlink and free: `(L2 table offset, L2 index, host offset)`.
    unlinks: Vec<(u64, usize, u64)>,
    /// Host clusters mapped in the planned ranges, to catch one mapped twice.
    seen_hosts: HashSet<u64>,
}

/// Minimal self-covering layout of a fresh image:
/// `[0: header] [1..: refcount table] [..: refcount blocks] [..: L1 table]`.
struct InitialLayout {
    l1_size: u32,
    l1_clusters: u64,
    rt_clusters: u32,
    rb_clusters: u64,
}

impl InitialLayout {
    /// Validates the request without touching any file, so that a rejected
    /// call can never clobber an existing image.
    fn new(virtual_size: u64, options: CreateOptions) -> io::Result<Self> {
        if !(MIN_CLUSTER_BITS..=MAX_CLUSTER_BITS).contains(&options.cluster_bits) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "cluster_bits must be in 9..=21",
            ));
        }
        if options.refcount_order > MAX_REFCOUNT_ORDER {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "refcount_order must be in 0..=6",
            ));
        }

        let cluster_size = 1u64 << options.cluster_bits;
        let entries_per_cluster = cluster_size / 8;
        let rpb = (cluster_size * 8) >> options.refcount_order;
        let l1_size = required_l1_entries(virtual_size, options.cluster_bits)?;
        let l1_clusters = l1_clusters_for(l1_size, cluster_size);

        let mut rt_clusters = 1u32;
        let mut rb_clusters = 1u64;
        loop {
            let total_meta = 1u64 + u64::from(rt_clusters) + rb_clusters + l1_clusters;
            let need_rbs = total_meta.div_ceil(rpb);
            let need_rt = u32::try_from(need_rbs.div_ceil(entries_per_cluster))
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "metadata too large"))?;
            if u64::from(need_rt) * cluster_size > MAX_REFCOUNT_TABLE_BYTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "initial refcount table exceeds limit",
                ));
            }
            if need_rbs == rb_clusters && need_rt == rt_clusters {
                break;
            }
            rb_clusters = need_rbs;
            rt_clusters = need_rt;
        }

        Ok(Self {
            l1_size,
            l1_clusters,
            rt_clusters,
            rb_clusters,
        })
    }
}

/// A QCOW2 disk image backed by a host [`File`].
pub struct Qcow2File {
    file: File,
    writable: bool,
    header: Header,
    header_dirty: bool,
    l1_table: Vec<u64>,
    l2_clusters: HashSet<u64>,
    l1_dirty: bool,
    l2_cache: ClusterCache,
    refcounts: RefcountTable,
    cursor: u64,
}

impl Qcow2File {
    /// Opens an existing QCOW2 image read-only.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::open(path)?;
        Self::from_file(file, false)
    }

    /// Opens an existing QCOW2 image for reading and writing.
    pub fn open_rw(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        Self::from_file(file, true)
    }

    /// Wraps an already-opened [`File`] as a QCOW2 image.
    ///
    /// `file` must be opened with read permission, and when `writable` is
    /// `true`, with write permission as well (`OpenOptions::new().read(true).write(true)`).
    pub fn from_file(mut file: File, writable: bool) -> io::Result<Self> {
        if writable {
            let _ = file.write(&[])?;
        }
        let header = Header::read_from(&mut file, writable)?;
        let cluster_size = header.cluster_size();
        let host_len = file.seek(SeekFrom::End(0))?;
        // QEMU writes only the active `l1_size * 8` bytes for a sparse L1 table
        // rather than padding the final L1 cluster to `cluster_size`.
        let l1_bytes = u64::from(header.l1_size) * 8;
        if header.l1_size > 0 && header.l1_table_offset + l1_bytes > host_len {
            return Err(invalid_data(
                "QCOW2 L1 table lies beyond the end of the file",
            ));
        }
        let mut refcounts = RefcountTable::load(&mut file, &header, host_len, writable)?;
        let mut l2_clusters = HashSet::new();

        let l1_table = if header.l1_size == 0 {
            Vec::new()
        } else {
            let mut raw = vec![0u8; l1_bytes as usize];
            read_padded_at(&mut file, header.l1_table_offset, &mut raw)?;
            let mut table = Vec::with_capacity(header.l1_size as usize);
            for &chunk in raw.as_chunks::<8>().0 {
                let entry = u64::from_be_bytes(chunk);
                validate_l1_entry(entry, cluster_size)?;
                let l2_off = entry & OFFSET_MASK;
                if l2_off != 0 {
                    let l2_cluster = l2_off >> header.cluster_bits;
                    if refcounts.is_metadata_cluster(l2_cluster, &header) {
                        return Err(invalid_data("QCOW2 L2 table overlaps header or tables"));
                    }
                    // Every L2 table is its own cluster inside the file, so the
                    // work of scanning them is bounded by the file's size.
                    if l2_off + cluster_size > host_len {
                        return Err(invalid_data(
                            "QCOW2 L2 table lies beyond the end of the file",
                        ));
                    }
                    if !l2_clusters.insert(l2_cluster) {
                        return Err(invalid_data("duplicate QCOW2 L2 table offset in L1"));
                    }
                    if writable {
                        let rc = refcounts.get_refcount(&mut file, l2_cluster)?;
                        if rc == 0 {
                            return Err(invalid_data("QCOW2 L2 table cluster has refcount 0"));
                        }
                        if (entry & OFLAG_COPIED) != 0 && rc != 1 {
                            return Err(invalid_data(format!(
                                "QCOW2 COPIED L2 table cluster has invalid refcount {rc}"
                            )));
                        }
                    }
                }
                table.push(entry);
            }
            table
        };

        Ok(Self {
            file,
            writable,
            header,
            header_dirty: false,
            l1_table,
            l2_clusters,
            l1_dirty: false,
            l2_cache: ClusterCache::new(cluster_size as usize, L2_CACHE_CAPACITY),
            refcounts,
            cursor: 0,
        })
    }

    /// Creates a new sparse QCOW2 v3 image with default options (64 KiB clusters,
    /// 16-bit refcounts), truncating any existing file at `path`.
    ///
    /// `virtual_size` must be a multiple of 512 bytes. The arguments are
    /// validated first, so a rejected call leaves `path` untouched.
    pub fn create(path: impl AsRef<Path>, virtual_size: u64) -> io::Result<Self> {
        Self::create_with_options(path, virtual_size, CreateOptions::default())
    }

    /// Creates a new sparse QCOW2 v3 image with explicit [`CreateOptions`],
    /// under the same rules as [`Self::create`].
    pub fn create_with_options(
        path: impl AsRef<Path>,
        virtual_size: u64,
        options: CreateOptions,
    ) -> io::Result<Self> {
        let layout = InitialLayout::new(virtual_size, options)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        Self::format_with_layout(file, virtual_size, options, layout)
    }

    /// Formats an already-opened read-write [`File`] as a fresh sparse QCOW2 v3 image.
    ///
    /// `file` must be opened with both read and write permissions
    /// (`OpenOptions::new().read(true).write(true)`), not write-only (`File::create`).
    /// As with [`Self::create`], a rejected call leaves `file` untouched.
    pub fn format_file(
        mut file: File,
        virtual_size: u64,
        options: CreateOptions,
    ) -> io::Result<Self> {
        let layout = InitialLayout::new(virtual_size, options)?;
        let _ = file.read(&mut [])?;
        let _ = file.write(&[])?;
        Self::format_with_layout(file, virtual_size, options, layout)
    }

    fn format_with_layout(
        mut file: File,
        virtual_size: u64,
        options: CreateOptions,
        layout: InitialLayout,
    ) -> io::Result<Self> {
        let InitialLayout {
            l1_size,
            l1_clusters,
            rt_clusters,
            rb_clusters,
        } = layout;
        let cluster_size = 1u64 << options.cluster_bits;
        let entries_per_cluster = (cluster_size / 8) as usize;
        let rpb = (cluster_size * 8) >> options.refcount_order;

        let rt_start_cluster = 1u64;
        let rb_start_cluster = rt_start_cluster + u64::from(rt_clusters);
        let l1_start_cluster = rb_start_cluster + rb_clusters;
        let total_meta = l1_start_cluster + l1_clusters;

        let rt_offset = rt_start_cluster << options.cluster_bits;
        let l1_offset = if l1_size == 0 {
            0
        } else {
            l1_start_cluster << options.cluster_bits
        };

        let header = Header {
            version: 3,
            cluster_bits: options.cluster_bits,
            size: virtual_size,
            l1_size,
            l1_table_offset: l1_offset,
            refcount_table_offset: rt_offset,
            refcount_table_clusters: rt_clusters,
            nb_snapshots: 0,
            snapshots_offset: 0,
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: options.refcount_order,
            header_length: V3_HEADER_LEN,
        };

        file.set_len(0)?;
        file.set_len(total_meta << options.cluster_bits)?;
        header.write_to(&mut file)?;

        // Write the populated prefix of the refcount table; the trailing zero
        // entries are already zero-filled by `set_len` above.
        let rt_len = rt_clusters as usize * entries_per_cluster;
        let rb_count = rb_clusters as usize;
        let mut rt_vec = vec![0u64; rt_len];
        let mut rt_raw = vec![0u8; rb_count * 8];
        for (i, slot) in rt_vec[..rb_count].iter_mut().enumerate() {
            let off = (rb_start_cluster + i as u64) << options.cluster_bits;
            *slot = off;
            write_be_u64(&mut rt_raw, i * 8, off);
        }
        write_full_at(&mut file, rt_offset, &rt_raw)?;

        // Mark all initial metadata clusters (0..total_meta) with refcount 1.
        let mut rb_buf = vec![0u8; cluster_size as usize];
        for rb_idx in 0..rb_clusters {
            rb_buf.fill(0);
            let block_start = rb_idx * rpb;
            let count = (total_meta - block_start).min(rpb) as usize;
            for idx in 0..count {
                write_refcount(&mut rb_buf, idx, options.refcount_order, 1);
            }
            write_full_at(
                &mut file,
                (rb_start_cluster + rb_idx) << options.cluster_bits,
                &rb_buf,
            )?;
        }

        let refcounts = RefcountTable::from_initial(
            rt_vec,
            rt_offset,
            rt_clusters,
            options.cluster_bits,
            options.refcount_order,
            total_meta - 1,
        );

        Ok(Self {
            file,
            writable: true,
            header,
            header_dirty: false,
            l1_table: vec![0u64; l1_size as usize],
            l2_clusters: HashSet::new(),
            l1_dirty: false,
            l2_cache: ClusterCache::new(cluster_size as usize, L2_CACHE_CAPACITY),
            refcounts,
            cursor: 0,
        })
    }

    /// Virtual disk size in bytes.
    pub fn virtual_size(&self) -> u64 {
        self.header.size
    }

    /// Cluster size in bytes.
    pub fn cluster_size(&self) -> usize {
        self.header.cluster_size() as usize
    }

    /// Whether this image was opened or created with write permission.
    pub fn is_writable(&self) -> bool {
        self.writable
    }

    /// Reads `buf.len()` bytes starting at `offset` within the virtual disk.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "read offset overflow"))?;
        if end > self.header.size {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "read beyond virtual disk size",
            ));
        }

        let cluster_size = self.header.cluster_size();
        let l2_entries = self.header.l2_entries();
        let mut pos = 0usize;

        while pos < buf.len() {
            let cur = offset + pos as u64;
            let guest_cluster = cur >> self.header.cluster_bits;
            let in_cluster = (cur & (cluster_size - 1)) as usize;
            let l1_idx = (guest_cluster / l2_entries) as usize;
            let l2_idx = (guest_cluster % l2_entries) as usize;

            if self.l1_table[l1_idx] & OFFSET_MASK == 0 {
                // Skip straight to the end of this unallocated L1 range.
                let next_l1_off = (l1_idx as u64 + 1) * self.header.l1_entry_coverage();
                let take = (next_l1_off - cur).min((buf.len() - pos) as u64) as usize;
                buf[pos..pos + take].fill(0);
                pos += take;
                continue;
            }

            let take = (cluster_size as usize - in_cluster).min(buf.len() - pos);
            match self.lookup_l2(l1_idx, l2_idx)? {
                L2Entry::Unallocated | L2Entry::Zero { .. } => {
                    buf[pos..pos + take].fill(0);
                }
                L2Entry::Standard { host_offset, .. } => {
                    read_padded_at(
                        &mut self.file,
                        host_offset + in_cluster as u64,
                        &mut buf[pos..pos + take],
                    )?;
                }
            }
            pos += take;
        }
        Ok(())
    }

    /// Writes `buf` starting at `offset` within the virtual disk.
    ///
    /// All-zero writes targeting unallocated or zero-flagged clusters do not
    /// allocate host clusters, keeping images sparse.
    pub fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.require_writable()?;
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "write offset overflow"))?;
        if end > self.header.size {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "write beyond virtual disk size",
            ));
        }
        let cluster_size = self.header.cluster_size();
        let l2_entries = self.header.l2_entries();
        let mut pos = 0usize;

        while pos < buf.len() {
            let cur = offset + pos as u64;
            let guest_cluster = cur >> self.header.cluster_bits;
            let in_cluster = (cur & (cluster_size - 1)) as usize;
            let take = (cluster_size as usize - in_cluster).min(buf.len() - pos);
            let chunk = &buf[pos..pos + take];
            let l1_idx = (guest_cluster / l2_entries) as usize;
            let l2_idx = (guest_cluster % l2_entries) as usize;

            match self.lookup_l2(l1_idx, l2_idx)? {
                L2Entry::Unallocated => {
                    if !is_all_zero(chunk) {
                        let l2_offset = self.ensure_l2_table(l1_idx)?;
                        let host_offset = self.alloc_clusters(1)?;
                        if let Err(err) = self.write_fresh_cluster(host_offset, in_cluster, chunk) {
                            let _ = self.refcounts.free_clusters(&mut self.file, host_offset, 1);
                            return Err(err);
                        }
                        self.set_l2_raw(l2_offset, l2_idx, OFLAG_COPIED | host_offset)?;
                    }
                }
                L2Entry::Zero {
                    host_offset,
                    copied,
                } => {
                    if !is_all_zero(chunk) {
                        if host_offset != 0 {
                            self.validate_copied_data_cluster(
                                host_offset,
                                copied,
                                "writing to shared QCOW2 cluster is not supported",
                            )?;
                        }
                        let l2_offset = self.ensure_l2_table(l1_idx)?;
                        let (target, fresh) = if host_offset != 0 {
                            (host_offset, false)
                        } else {
                            (self.alloc_clusters(1)?, true)
                        };
                        // A zero-flagged cluster's on-disk bytes are undefined, so
                        // write the entire cluster with zeroes outside `chunk`.
                        if let Err(err) = self.write_fresh_cluster(target, in_cluster, chunk) {
                            if fresh {
                                let _ = self.refcounts.free_clusters(&mut self.file, target, 1);
                            }
                            return Err(err);
                        }
                        self.set_l2_raw(l2_offset, l2_idx, OFLAG_COPIED | target)?;
                    }
                }
                L2Entry::Standard {
                    host_offset,
                    copied,
                } => {
                    self.require_writable_l2(l1_idx)?;
                    self.validate_copied_data_cluster(
                        host_offset,
                        copied,
                        "writing to shared QCOW2 cluster is not supported",
                    )?;
                    self.begin_modification()?;
                    write_full_at(&mut self.file, host_offset + in_cluster as u64, chunk)?;
                }
            }
            pos += take;
        }
        Ok(())
    }

    /// Zeroes `len` bytes starting at `offset`, freeing whole allocated clusters.
    pub fn write_zeroes_at(&mut self, offset: u64, len: u64) -> io::Result<()> {
        self.require_writable()?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "zero range overflow"))?;
        if end > self.header.size {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "zero range beyond virtual disk size",
            ));
        }
        self.zero_range_internal(
            offset,
            end,
            self.header.size,
            "modifying shared QCOW2 cluster is not supported",
        )
    }

    /// Resizes the virtual disk to `new_size` bytes (supporting both growing and shrinking).
    ///
    /// `new_size` must be a multiple of 512 bytes. An error normally leaves the
    /// virtual size unchanged, though a failed shrink may already have discarded
    /// data past `new_size`. Only a failure to release clusters after the new
    /// size was persisted is reported with the resize in effect.
    pub fn resize(&mut self, new_size: u64) -> io::Result<()> {
        self.require_writable()?;
        let new_l1_size = required_l1_entries(new_size, self.header.cluster_bits)?;
        let old_size = self.header.size;
        if new_size == old_size {
            return Ok(());
        }

        if new_size > old_size {
            // Clear any bytes past `old_size` inside a partially used final cluster
            // as well as any pre-existing L2 mappings in `(old_size..new_size)`.
            let cluster_size = self.header.cluster_size();
            let clear_end = new_size.max(old_size.next_multiple_of(cluster_size));
            self.zero_range_internal(
                old_size,
                clear_end,
                clear_end,
                "resizing across shared QCOW2 cluster is not supported",
            )?;
            self.begin_modification()?;
            if new_l1_size > self.header.l1_size {
                self.grow_l1_table(new_l1_size, new_size)?;
            } else {
                self.header.size = new_size;
                self.header_dirty = true;
                self.cursor = self.cursor.min(new_size);
            }
        } else {
            self.shrink_to(new_size, new_l1_size)?;
        }

        Ok(())
    }

    /// Returns the first byte offset `>= offset` belonging to an allocated,
    /// non-zero data cluster, or `None` if the remainder of the disk is all zeroes.
    pub fn next_allocated_offset(&mut self, offset: u64) -> io::Result<Option<u64>> {
        if offset >= self.header.size {
            return Ok(None);
        }
        let cluster_size = self.header.cluster_size();
        let l2_entries = self.header.l2_entries();
        let mut guest_cluster = offset >> self.header.cluster_bits;
        let total_clusters = self.header.size.div_ceil(cluster_size);

        while guest_cluster < total_clusters {
            let l1_idx = (guest_cluster / l2_entries) as usize;
            if self.l1_table[l1_idx] & OFFSET_MASK == 0 {
                guest_cluster = (l1_idx as u64 + 1) * l2_entries;
                continue;
            }
            let l2_idx = (guest_cluster % l2_entries) as usize;
            if matches!(self.lookup_l2(l1_idx, l2_idx)?, L2Entry::Standard { .. }) {
                let cluster_start = guest_cluster << self.header.cluster_bits;
                return Ok(Some(cluster_start.max(offset)));
            }
            guest_cluster += 1;
        }
        Ok(None)
    }

    /// Flushes all cached metadata to disk and calls `sync_all()` on the host file.
    pub fn flush(&mut self) -> io::Result<()> {
        if !self.writable {
            return Ok(());
        }
        self.flush_metadata()?;
        self.file.sync_all()
    }

    fn flush_metadata(&mut self) -> io::Result<()> {
        self.flush_refcounts()?;
        self.l2_cache.flush_all(&mut self.file)?;
        if self.l1_dirty {
            self.write_l1_table()?;
            self.l1_dirty = false;
        }
        if self.header_dirty {
            self.header.write_to(&mut self.file)?;
            self.header_dirty = false;
        }
        Ok(())
    }

    fn require_writable(&self) -> io::Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "QCOW2 image is opened read-only",
            ))
        }
    }

    /// Clears the autoclear feature bits right before the image first changes,
    /// so calls that modify nothing leave them (and what they protect) intact.
    fn begin_modification(&mut self) -> io::Result<()> {
        self.header.clear_autoclear_features(&mut self.file)
    }

    fn is_any_metadata_cluster(&self, cluster: u64) -> bool {
        self.refcounts.is_metadata_cluster(cluster, &self.header)
            || self.l2_clusters.contains(&cluster)
    }

    fn validate_copied_data_cluster(
        &mut self,
        host_offset: u64,
        copied: bool,
        shared_msg: &'static str,
    ) -> io::Result<()> {
        if !copied {
            return Err(io::Error::new(ErrorKind::Unsupported, shared_msg));
        }
        let cluster = host_offset >> self.header.cluster_bits;
        let rc = self.refcounts.get_refcount(&mut self.file, cluster)?;
        if rc != 1 {
            return Err(invalid_data(format!(
                "QCOW2 COPIED data cluster has invalid refcount {rc}"
            )));
        }
        Ok(())
    }

    fn alloc_clusters(&mut self, count: u64) -> io::Result<u64> {
        let offset = self.refcounts.alloc_clusters(&mut self.file, count)?;
        if let Err(err) = self.commit_refcount_table_move() {
            let _ = self.refcounts.free_clusters(&mut self.file, offset, count);
            return Err(err);
        }
        Ok(offset)
    }

    /// Points the header at a refcount table that relocated while growing,
    /// then frees the old table. `self.header` keeps describing the old table
    /// until the header write succeeds, so a failed attempt is retried here.
    fn commit_refcount_table_move(&mut self) -> io::Result<()> {
        let old_offset = self.header.refcount_table_offset;
        if old_offset == self.refcounts.table_offset() {
            return Ok(());
        }
        let old_clusters = u64::from(self.header.refcount_table_clusters);
        let mut moved = self.header.clone();
        moved.refcount_table_offset = self.refcounts.table_offset();
        moved.refcount_table_clusters = self.refcounts.table_clusters();
        moved.write_to(&mut self.file)?;
        self.header = moved;
        self.header_dirty = false;
        self.refcounts
            .free_clusters(&mut self.file, old_offset, old_clusters)
    }

    /// Persists refcounts ahead of L2/L1 tables so references never outrun
    /// allocations. A relocated refcount table is committed first: refcounts
    /// reachable only through it must not be referenced under the old header.
    fn flush_refcounts(&mut self) -> io::Result<()> {
        self.commit_refcount_table_move()?;
        self.refcounts.flush(&mut self.file)
    }

    /// Ensures a dirty L2 table is never evicted to disk ahead of dirty refcounts.
    fn flush_refcounts_if_l2_evicts(&mut self, l2_offset: u64) -> io::Result<()> {
        if self.l2_cache.will_evict_dirty(l2_offset) {
            self.flush_refcounts()?;
        }
        Ok(())
    }

    fn lookup_l2(&mut self, l1_idx: usize, l2_idx: usize) -> io::Result<L2Entry> {
        let l1_entry = self.l1_table[l1_idx];
        let l2_offset = l1_entry & OFFSET_MASK;
        if l2_offset == 0 {
            return Ok(L2Entry::Unallocated);
        }
        self.flush_refcounts_if_l2_evicts(l2_offset)?;
        let block = self.l2_cache.get_or_load(&mut self.file, l2_offset)?;
        let raw = read_be_u64(block, l2_idx * 8);
        let entry = decode_l2_entry(raw, self.header.cluster_size(), self.header.version)?;
        if let L2Entry::Zero { host_offset, .. } | L2Entry::Standard { host_offset, .. } = entry
            && host_offset != 0
            && self.is_any_metadata_cluster(host_offset >> self.header.cluster_bits)
        {
            return Err(invalid_data("QCOW2 data cluster overlaps metadata"));
        }
        Ok(entry)
    }

    fn require_writable_l2(&self, l1_idx: usize) -> io::Result<u64> {
        let entry = self.l1_table[l1_idx];
        let l2_offset = entry & OFFSET_MASK;
        if l2_offset != 0 && (entry & OFLAG_COPIED) == 0 {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "modifying shared QCOW2 L2 table is not supported",
            ));
        }
        Ok(l2_offset)
    }

    /// Returns the L2 table that the caller is about to modify for `l1_idx`,
    /// allocating it if needed.
    fn ensure_l2_table(&mut self, l1_idx: usize) -> io::Result<u64> {
        let existing = self.require_writable_l2(l1_idx)?;
        self.begin_modification()?;
        if existing != 0 {
            return Ok(existing);
        }
        let l2_offset = self.alloc_clusters(1)?;
        let stage: io::Result<()> = (|| {
            self.flush_refcounts_if_l2_evicts(l2_offset)?;
            let zeros = vec![0u8; self.header.cluster_size() as usize];
            self.l2_cache.insert_dirty(&mut self.file, l2_offset, zeros)
        })();
        if let Err(err) = stage {
            let _ = self.refcounts.free_clusters(&mut self.file, l2_offset, 1);
            return Err(err);
        }
        self.l2_clusters
            .insert(l2_offset >> self.header.cluster_bits);
        self.l1_table[l1_idx] = OFLAG_COPIED | l2_offset;
        self.l1_dirty = true;
        Ok(l2_offset)
    }

    fn set_l2_raw(&mut self, l2_offset: u64, l2_idx: usize, entry: u64) -> io::Result<()> {
        self.flush_refcounts_if_l2_evicts(l2_offset)?;
        let block = self.l2_cache.get_or_load_mut(&mut self.file, l2_offset)?;
        write_be_u64(block, l2_idx * 8, entry);
        Ok(())
    }

    fn write_fresh_cluster(
        &mut self,
        host_offset: u64,
        in_cluster: usize,
        chunk: &[u8],
    ) -> io::Result<()> {
        let cluster_size = self.header.cluster_size() as usize;
        if in_cluster == 0 && chunk.len() == cluster_size {
            write_full_at(&mut self.file, host_offset, chunk)
        } else {
            let mut full = vec![0u8; cluster_size];
            full[in_cluster..in_cluster + chunk.len()].copy_from_slice(chunk);
            write_full_at(&mut self.file, host_offset, &full)
        }
    }

    /// Two-phase zeroing across `[offset, end)` so any validation or unsupported
    /// feature error leaves L2 tables and cluster data untouched.
    fn zero_range_internal(
        &mut self,
        offset: u64,
        end: u64,
        virtual_limit: u64,
        shared_msg: &'static str,
    ) -> io::Result<()> {
        let mut plan = ZeroPlan::default();
        self.plan_zero_range(&mut plan, offset, end, virtual_limit, shared_msg)?;
        self.apply_zero_plan(plan)
    }

    /// Phase 1: validates every cluster touched in `[offset, end)` and records
    /// in `plan` how to zero it, without mutating anything.
    fn plan_zero_range(
        &mut self,
        plan: &mut ZeroPlan,
        offset: u64,
        end: u64,
        virtual_limit: u64,
        shared_msg: &'static str,
    ) -> io::Result<()> {
        let covered_limit = (self.l1_table.len() as u64) * self.header.l1_entry_coverage();
        let scan_end = end.min(covered_limit);
        let cluster_size = self.header.cluster_size();
        let l2_entries = self.header.l2_entries();
        let mut cur = offset;

        while cur < scan_end {
            let guest_cluster = cur >> self.header.cluster_bits;
            let in_cluster = (cur & (cluster_size - 1)) as usize;
            let l1_idx = (guest_cluster / l2_entries) as usize;
            let l2_idx = (guest_cluster % l2_entries) as usize;

            if self.l1_table[l1_idx] & OFFSET_MASK == 0 {
                let next_l1_off = (l1_idx as u64 + 1) * self.header.l1_entry_coverage();
                cur = next_l1_off.min(scan_end);
                continue;
            }

            let take = ((cluster_size as usize - in_cluster) as u64).min(scan_end - cur) as usize;
            let full_cluster = in_cluster == 0
                && (take == cluster_size as usize || cur + take as u64 == virtual_limit);
            let host_offset = match self.lookup_l2(l1_idx, l2_idx)? {
                L2Entry::Unallocated => 0,
                L2Entry::Zero {
                    host_offset,
                    copied,
                } => {
                    if full_cluster && host_offset != 0 {
                        let l2_offset = self.require_writable_l2(l1_idx)?;
                        self.validate_copied_data_cluster(host_offset, copied, shared_msg)?;
                        plan.unlinks.push((l2_offset, l2_idx, host_offset));
                    }
                    host_offset
                }
                L2Entry::Standard {
                    host_offset,
                    copied,
                } => {
                    let l2_offset = self.require_writable_l2(l1_idx)?;
                    self.validate_copied_data_cluster(host_offset, copied, shared_msg)?;
                    if full_cluster {
                        plan.unlinks.push((l2_offset, l2_idx, host_offset));
                    } else {
                        plan.partial_zeros
                            .push((host_offset + in_cluster as u64, take));
                    }
                    host_offset
                }
            };
            // A host cluster backs one guest cluster: freeing or zeroing it
            // through one mapping would corrupt any other one in the plan.
            if host_offset != 0 && !plan.seen_hosts.insert(host_offset) {
                return Err(invalid_data("duplicate QCOW2 host cluster in L2"));
            }
            cur += take as u64;
        }
        Ok(())
    }

    /// Phase 2: applies partial zero writes and L2 unlinks, then flushes before freeing.
    fn apply_zero_plan(&mut self, plan: ZeroPlan) -> io::Result<()> {
        if plan.partial_zeros.is_empty() && plan.unlinks.is_empty() {
            return Ok(());
        }
        self.begin_modification()?;
        for (disk_off, len) in plan.partial_zeros {
            let zeros = vec![0u8; len];
            write_full_at(&mut self.file, disk_off, &zeros)?;
        }
        for &(l2_offset, l2_idx, _) in &plan.unlinks {
            self.set_l2_raw(l2_offset, l2_idx, 0)?;
        }
        if !plan.unlinks.is_empty() {
            self.flush_refcounts()?;
            self.l2_cache.flush_all(&mut self.file)?;
            for (_, _, host_offset) in plan.unlinks {
                self.refcounts
                    .free_clusters(&mut self.file, host_offset, 1)?;
            }
        }
        Ok(())
    }

    fn grow_l1_table(&mut self, new_l1_size: u32, new_size: u64) -> io::Result<()> {
        let cluster_size = self.header.cluster_size();
        let old_l1_offset = self.header.l1_table_offset;
        let old_l1_clusters = self.header.l1_clusters();
        let new_l1_clusters = l1_clusters_for(new_l1_size, cluster_size);

        let new_l1_offset = self.alloc_clusters(new_l1_clusters)?;
        let mut next_l1 = self.l1_table.clone();
        next_l1.resize(new_l1_size as usize, 0);

        // Flush refcounts and cached L2 tables before writing the new L1 table
        // and switching the header.
        let commit: io::Result<Header> = (|| {
            self.flush_refcounts()?;
            self.l2_cache.flush_all(&mut self.file)?;
            let mut next_header = self.header.clone();
            next_header.l1_table_offset = new_l1_offset;
            next_header.l1_size = new_l1_size;
            next_header.size = new_size;
            write_l1_table_to(&mut self.file, &next_header, &next_l1)?;
            next_header.write_to(&mut self.file)?;
            Ok(next_header)
        })();
        let next_header = match commit {
            Ok(next_header) => next_header,
            Err(err) => {
                let _ =
                    self.refcounts
                        .free_clusters(&mut self.file, new_l1_offset, new_l1_clusters);
                return Err(err);
            }
        };

        self.l1_table = next_l1;
        self.header = next_header;
        self.l1_dirty = false;
        self.header_dirty = false;
        self.cursor = self.cursor.min(new_size);

        if old_l1_clusters > 0 && old_l1_offset != 0 {
            self.refcounts
                .free_clusters(&mut self.file, old_l1_offset, old_l1_clusters)?;
        }
        Ok(())
    }

    /// Shrinks in two steps that each leave a consistent image: discard the
    /// kept L2 tables' mappings past `new_size`, then drop the L1 entries that
    /// became unused together with everything they map.
    fn shrink_to(&mut self, new_size: u64, new_l1_size: u32) -> io::Result<()> {
        const SHARED: &str = "shrinking across shared QCOW2 cluster is not supported";
        let keep = new_l1_size as usize;
        let coverage = self.header.l1_entry_coverage();
        let kept_end = keep as u64 * coverage;
        let covered = self.l1_table.len() as u64 * coverage;

        // Validate everything up front so that an unsupported image is left
        // untouched. Clusters mapped by the L2 tables about to be dropped are
        // only freed along with those tables, which thus need no rewriting.
        for l1_idx in keep..self.l1_table.len() {
            self.require_writable_l2(l1_idx)?;
        }
        let mut plan = ZeroPlan::default();
        self.plan_zero_range(&mut plan, new_size, kept_end, kept_end, SHARED)?;
        let kept_unlinks = plan.unlinks.len();
        self.plan_zero_range(&mut plan, kept_end, covered, covered, SHARED)?;
        let dropped_data = plan.unlinks.split_off(kept_unlinks);

        self.apply_zero_plan(plan)?;
        self.begin_modification()?;
        // A pending refcount-table move would write the header as soon as the
        // flush below starts; settle it while the header still has the old size.
        self.commit_refcount_table_move()?;

        // Persist the shorter L1 table and header BEFORE freeing what they
        // stop referencing, so a crash can never leave dangling refs. If that
        // fails, restore them: the image keeps its old size and every L2 table
        // stays cached and reachable.
        let old_l1_clusters = self.header.l1_clusters();
        let old_l1_offset = self.header.l1_table_offset;
        let old_l1_size = self.header.l1_size;
        let old_size = self.header.size;
        let dropped = self.l1_table.split_off(keep);
        let l1_shrunk = !dropped.is_empty();
        self.header.size = new_size;
        self.header.l1_size = new_l1_size;
        if new_l1_size == 0 {
            self.header.l1_table_offset = 0;
        }
        self.header_dirty = true;
        if l1_shrunk {
            self.l1_dirty = true;
        }
        if let Err(err) = self.flush_metadata() {
            self.l1_table.extend(dropped);
            self.header.size = old_size;
            self.header.l1_size = old_l1_size;
            self.header.l1_table_offset = old_l1_offset;
            self.header_dirty = true;
            if l1_shrunk {
                self.l1_dirty = true;
            }
            return Err(err);
        }

        // The shorter size and L1 table are now on disk; update in-memory
        // invariants before fallible cluster release can return an error.
        self.cursor = self.cursor.min(new_size);
        for &entry in &dropped {
            let l2_offset = entry & OFFSET_MASK;
            if l2_offset != 0 {
                self.l2_cache.remove(l2_offset);
                self.l2_clusters
                    .remove(&(l2_offset >> self.header.cluster_bits));
            }
        }

        for (_, _, host_offset) in dropped_data {
            self.refcounts
                .free_clusters(&mut self.file, host_offset, 1)?;
        }
        for entry in dropped {
            let l2_offset = entry & OFFSET_MASK;
            if l2_offset != 0 {
                self.refcounts.free_clusters(&mut self.file, l2_offset, 1)?;
            }
        }
        let new_l1_clusters = self.header.l1_clusters();
        if old_l1_clusters > new_l1_clusters && old_l1_offset != 0 {
            self.refcounts.free_clusters(
                &mut self.file,
                old_l1_offset + new_l1_clusters * self.header.cluster_size(),
                old_l1_clusters - new_l1_clusters,
            )?;
        }
        self.refcounts.truncate_unused_tail(&mut self.file)
    }

    fn write_l1_table(&mut self) -> io::Result<()> {
        write_l1_table_to(&mut self.file, &self.header, &self.l1_table)
    }
}

fn write_l1_table_to(file: &mut File, header: &Header, l1_table: &[u64]) -> io::Result<()> {
    if header.l1_size == 0 {
        return Ok(());
    }
    let cluster_size = header.cluster_size() as usize;
    let padded_bytes = header.l1_clusters() as usize * cluster_size;
    let mut raw = vec![0u8; padded_bytes];
    for (i, &entry) in l1_table.iter().enumerate() {
        write_be_u64(&mut raw, i * 8, entry);
    }
    write_full_at(file, header.l1_table_offset, &raw)
}

impl Drop for Qcow2File {
    fn drop(&mut self) {
        if self.writable {
            let _ = self.flush_metadata();
        }
    }
}

impl Read for Qcow2File {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cursor >= self.header.size || buf.is_empty() {
            return Ok(0);
        }
        let take = (self.header.size - self.cursor).min(buf.len() as u64) as usize;
        self.read_at(self.cursor, &mut buf[..take])?;
        self.cursor += take as u64;
        Ok(take)
    }
}

impl Write for Qcow2File {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.require_writable()?;
        if self.cursor >= self.header.size {
            return Ok(0);
        }
        let take = (self.header.size - self.cursor).min(buf.len() as u64) as usize;
        self.write_at(self.cursor, &buf[..take])?;
        self.cursor += take as u64;
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        Qcow2File::flush(self)
    }
}

impl Seek for Qcow2File {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target: i128 = match pos {
            SeekFrom::Start(off) => i128::from(off),
            SeekFrom::End(delta) => i128::from(self.header.size) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.cursor) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "cannot seek before start of QCOW2 image",
            ));
        }
        let target = u64::try_from(target)
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "seek offset overflow"))?;
        self.cursor = target;
        Ok(target)
    }
}

fn validate_l1_entry(entry: u64, cluster_size: u64) -> io::Result<()> {
    if (entry & !(OFFSET_MASK | OFLAG_COPIED)) != 0 {
        return Err(invalid_data("QCOW2 L1 entry has reserved bits set"));
    }
    let offset = entry & OFFSET_MASK;
    if offset == 0 {
        if (entry & OFLAG_COPIED) != 0 {
            return Err(invalid_data("unallocated QCOW2 L1 entry has COPIED set"));
        }
        return Ok(());
    }
    if offset < cluster_size
        || !is_cluster_aligned(offset, cluster_size)
        || offset >= MAX_HOST_OFFSET
    {
        return Err(invalid_data("invalid QCOW2 L2 table offset in L1 entry"));
    }
    Ok(())
}

fn decode_l2_entry(raw: u64, cluster_size: u64, version: u32) -> io::Result<L2Entry> {
    if (raw & OFLAG_COMPRESSED) != 0 {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "compressed QCOW2 clusters are not supported",
        ));
    }
    if (raw & !(OFFSET_MASK | OFLAG_COPIED | L2_ZERO_FLAG)) != 0 {
        return Err(invalid_data("QCOW2 L2 entry has reserved bits set"));
    }
    let host_offset = raw & OFFSET_MASK;
    let copied = (raw & OFLAG_COPIED) != 0;
    let zero = (raw & L2_ZERO_FLAG) != 0;
    if zero && version == 2 {
        return Err(invalid_data("QCOW2 v2 L2 entry has reserved zero bit set"));
    }

    if host_offset == 0 {
        if copied {
            return Err(invalid_data("unallocated QCOW2 L2 entry has COPIED set"));
        }
        return Ok(if zero {
            L2Entry::Zero {
                host_offset: 0,
                copied: false,
            }
        } else {
            L2Entry::Unallocated
        });
    }

    if host_offset < cluster_size
        || !is_cluster_aligned(host_offset, cluster_size)
        || host_offset >= MAX_HOST_OFFSET
    {
        return Err(invalid_data(
            "invalid QCOW2 host cluster offset in L2 entry",
        ));
    }
    Ok(if zero {
        L2Entry::Zero {
            host_offset,
            copied,
        }
    } else {
        L2Entry::Standard {
            host_offset,
            copied,
        }
    })
}

pub(crate) fn is_all_zero(bytes: &[u8]) -> bool {
    let (chunks, rem) = bytes.as_chunks::<64>();
    chunks.iter().all(|c| *c == [0u8; 64]) && rem.iter().all(|&b| b == 0)
}
