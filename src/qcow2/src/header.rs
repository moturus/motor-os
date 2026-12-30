//! QCOW2 v2/v3 header parsing, validation, and serialization.

use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};

pub const MAGIC: u32 = 0x5146_49fb; // "QFI\xfb"
pub const MIN_CLUSTER_BITS: u32 = 9; // 512 bytes
pub const MAX_CLUSTER_BITS: u32 = 21; // 2 MiB
pub const DEFAULT_CLUSTER_BITS: u32 = 16; // 64 KiB
pub const MAX_REFCOUNT_ORDER: u32 = 6; // 64-bit refcounts
pub const DEFAULT_REFCOUNT_ORDER: u32 = 4; // 16-bit refcounts

pub const V2_HEADER_LEN: u32 = 72;
pub const V3_HEADER_LEN: u32 = 104;

pub const OFLAG_COPIED: u64 = 1 << 63;
pub const OFLAG_COMPRESSED: u64 = 1 << 62;
pub const L2_ZERO_FLAG: u64 = 1 << 0;
pub const OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;

pub const INCOMPAT_DIRTY: u64 = 1 << 0;
pub const INCOMPAT_CORRUPT: u64 = 1 << 1;

/// Safety limits to prevent OOM when opening malformed or hostile images.
pub const MAX_L1_ENTRIES: u32 = 1 << 22; // 32 MiB L1 table
/// Matches QEMU's `QCOW_MAX_REFTABLE_SIZE` (8 MiB).
pub const MAX_REFCOUNT_TABLE_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum host byte offset representable in L1/L2 offset fields (bits 9..=55).
pub const MAX_HOST_OFFSET: u64 = 1 << 56;
/// QEMU addresses the virtual disk in 512-byte sectors.
pub const SECTOR_SIZE: u64 = 512;

#[derive(Clone, Debug)]
pub(crate) struct Header {
    pub version: u32,
    pub cluster_bits: u32,
    pub size: u64,
    pub l1_size: u32,
    pub l1_table_offset: u64,
    pub refcount_table_offset: u64,
    pub refcount_table_clusters: u32,
    pub nb_snapshots: u32,
    pub snapshots_offset: u64,
    pub incompatible_features: u64,
    pub compatible_features: u64,
    pub autoclear_features: u64,
    pub refcount_order: u32,
    pub header_length: u32,
}

impl Header {
    pub fn cluster_size(&self) -> u64 {
        1u64 << self.cluster_bits
    }

    pub fn l2_entries(&self) -> u64 {
        self.cluster_size() / 8
    }

    pub fn l1_entry_coverage(&self) -> u64 {
        self.l2_entries() * self.cluster_size()
    }

    pub fn l1_clusters(&self) -> u64 {
        l1_clusters_for(self.l1_size, self.cluster_size())
    }

    pub fn read_from(file: &mut File, writable: bool) -> io::Result<Self> {
        file.seek(SeekFrom::Start(0))?;
        let mut raw = [0u8; V3_HEADER_LEN as usize];
        read_exact_or_short(file, &mut raw[..V2_HEADER_LEN as usize])?;

        let magic = read_be_u32(&raw, 0);
        if magic != MAGIC {
            return Err(invalid_data("not a QCOW2 image (bad magic)"));
        }
        let version = read_be_u32(&raw, 4);
        if version != 2 && version != 3 {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                format!("unsupported QCOW2 version {version}"),
            ));
        }

        let backing_file_offset = read_be_u64(&raw, 8);
        let cluster_bits = read_be_u32(&raw, 20);
        let size = read_be_u64(&raw, 24);
        let crypt_method = read_be_u32(&raw, 32);
        let l1_size = read_be_u32(&raw, 36);
        let l1_table_offset = read_be_u64(&raw, 40);
        let refcount_table_offset = read_be_u64(&raw, 48);
        let refcount_table_clusters = read_be_u32(&raw, 56);
        let nb_snapshots = read_be_u32(&raw, 60);
        let snapshots_offset = read_be_u64(&raw, 64);

        let (
            incompatible_features,
            compatible_features,
            autoclear_features,
            refcount_order,
            header_length,
        ) = if version == 3 {
            read_exact_or_short(file, &mut raw[V2_HEADER_LEN as usize..])?;
            (
                read_be_u64(&raw, 72),
                read_be_u64(&raw, 80),
                read_be_u64(&raw, 88),
                read_be_u32(&raw, 96),
                read_be_u32(&raw, 100),
            )
        } else {
            (0, 0, 0, DEFAULT_REFCOUNT_ORDER, V2_HEADER_LEN)
        };

        if backing_file_offset != 0 {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "QCOW2 backing files are not supported",
            ));
        }
        if crypt_method != 0 {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "encrypted QCOW2 images are not supported",
            ));
        }
        if !(MIN_CLUSTER_BITS..=MAX_CLUSTER_BITS).contains(&cluster_bits) {
            return Err(invalid_data(format!(
                "invalid QCOW2 cluster_bits {cluster_bits}"
            )));
        }
        if refcount_order > MAX_REFCOUNT_ORDER {
            return Err(invalid_data(format!(
                "invalid QCOW2 refcount_order {refcount_order}"
            )));
        }

        let cluster_size = 1u64 << cluster_bits;
        if version == 3
            && (header_length < V3_HEADER_LEN
                || !header_length.is_multiple_of(8)
                || u64::from(header_length) > cluster_size)
        {
            return Err(invalid_data(format!(
                "invalid QCOW2 v3 header_length {header_length}"
            )));
        }

        if incompatible_features != 0 {
            if (incompatible_features & (INCOMPAT_DIRTY | INCOMPAT_CORRUPT)) != 0 {
                return Err(invalid_data(format!(
                    "QCOW2 image has dirty or corrupt bit set (0x{incompatible_features:x})"
                )));
            }
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                format!("unsupported QCOW2 incompatible features (0x{incompatible_features:x})"),
            ));
        }

        // When compression_type incompat bit (bit 3) is 0, header byte 104
        // (if present in header_length >= 112) must be 0 (default zlib).
        if version == 3 && header_length >= 112 {
            let mut extra = [0u8; 8];
            read_exact_or_short(file, &mut extra)?;
            if extra[0] != 0 {
                return Err(invalid_data(format!(
                    "non-zero QCOW2 compression_type {} without incompatible feature bit",
                    extra[0]
                )));
            }
        }

        if writable && nb_snapshots != 0 {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "writing to QCOW2 images with internal snapshots is not supported",
            ));
        }

        let header = Self {
            version,
            cluster_bits,
            size,
            l1_size,
            l1_table_offset,
            refcount_table_offset,
            refcount_table_clusters,
            nb_snapshots,
            snapshots_offset,
            incompatible_features,
            compatible_features,
            autoclear_features,
            refcount_order,
            header_length,
        };
        header.validate_tables()?;
        Ok(header)
    }

    fn validate_tables(&self) -> io::Result<()> {
        let cluster_size = self.cluster_size();
        if self.l1_size > MAX_L1_ENTRIES {
            return Err(invalid_data("QCOW2 L1 table exceeds limit"));
        }
        let req_l1 = self.size.div_ceil(self.l1_entry_coverage());
        if u64::from(self.l1_size) < req_l1 {
            return Err(invalid_data("QCOW2 L1 table too small for virtual size"));
        }
        if self.l1_size > 0 {
            validate_cluster_span(
                self.l1_table_offset,
                self.l1_clusters(),
                cluster_size,
                "L1 table",
            )?;
        } else if self.l1_table_offset != 0
            && (!is_cluster_aligned(self.l1_table_offset, cluster_size)
                || self.l1_table_offset >= MAX_HOST_OFFSET)
        {
            return Err(invalid_data("invalid QCOW2 L1 table offset"));
        }

        if self.nb_snapshots > 0 {
            validate_cluster_span(self.snapshots_offset, 1, cluster_size, "snapshot table")?;
        } else if self.snapshots_offset != 0
            && (!is_cluster_aligned(self.snapshots_offset, cluster_size)
                || self.snapshots_offset >= MAX_HOST_OFFSET)
        {
            return Err(invalid_data("invalid QCOW2 snapshot table offset"));
        }

        let rt_bytes = u64::from(self.refcount_table_clusters)
            .checked_mul(cluster_size)
            .ok_or_else(|| invalid_data("QCOW2 refcount table size overflow"))?;
        if self.refcount_table_clusters == 0 || rt_bytes > MAX_REFCOUNT_TABLE_BYTES {
            return Err(invalid_data("invalid QCOW2 refcount_table_clusters"));
        }
        validate_cluster_span(
            self.refcount_table_offset,
            u64::from(self.refcount_table_clusters),
            cluster_size,
            "refcount table",
        )?;
        Ok(())
    }

    /// Serializes the fixed header bytes (72 for v2, 104 for v3) into `buf`.
    fn serialize(&self, buf: &mut [u8]) -> usize {
        write_be_u32(buf, 0, MAGIC);
        write_be_u32(buf, 4, self.version);
        write_be_u64(buf, 8, 0); // backing_file_offset
        write_be_u32(buf, 16, 0); // backing_file_size
        write_be_u32(buf, 20, self.cluster_bits);
        write_be_u64(buf, 24, self.size);
        write_be_u32(buf, 32, 0); // crypt_method
        write_be_u32(buf, 36, self.l1_size);
        write_be_u64(buf, 40, self.l1_table_offset);
        write_be_u64(buf, 48, self.refcount_table_offset);
        write_be_u32(buf, 56, self.refcount_table_clusters);
        write_be_u32(buf, 60, self.nb_snapshots);
        let snap_off = if self.nb_snapshots == 0 {
            0
        } else {
            self.snapshots_offset
        };
        write_be_u64(buf, 64, snap_off);

        if self.version == 3 {
            write_be_u64(buf, 72, self.incompatible_features);
            write_be_u64(buf, 80, self.compatible_features);
            write_be_u64(buf, 88, self.autoclear_features);
            write_be_u32(buf, 96, self.refcount_order);
            write_be_u32(buf, 100, self.header_length);
            V3_HEADER_LEN as usize
        } else {
            V2_HEADER_LEN as usize
        }
    }

    /// Writes the fixed header bytes (72 for v2, 104 for v3), preserving any
    /// v3 header extensions that live at `header_length..`.
    pub fn write_to(&self, file: &mut File) -> io::Result<()> {
        let mut buf = [0u8; V3_HEADER_LEN as usize];
        let len = self.serialize(&mut buf);
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&buf[..len])
    }

    /// Clears unknown autoclear feature bits in the fixed v3 header before
    /// modifying an image, preserving header additional fields and extensions.
    pub fn clear_autoclear_features(&mut self, file: &mut File) -> io::Result<()> {
        if self.version != 3 || self.autoclear_features == 0 {
            return Ok(());
        }
        let mut cleared = self.clone();
        cleared.autoclear_features = 0;
        cleared.write_to(file)?;
        self.autoclear_features = 0;
        Ok(())
    }
}

/// Number of L1 entries needed to map a new virtual disk of `virtual_size` bytes.
///
/// The size must be a whole number of sectors: QEMU rounds the header size
/// down to one, so a trailing partial sector would be invisible to it.
pub(crate) fn required_l1_entries(virtual_size: u64, cluster_bits: u32) -> io::Result<u32> {
    if !virtual_size.is_multiple_of(SECTOR_SIZE) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "virtual size must be a multiple of 512 bytes",
        ));
    }
    let cluster_size = 1u64 << cluster_bits;
    let entries = virtual_size.div_ceil((cluster_size / 8) * cluster_size);
    let entries = u32::try_from(entries)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "virtual size too large"))?;
    if entries > MAX_L1_ENTRIES {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "virtual size exceeds maximum L1 table size",
        ));
    }
    Ok(entries)
}

pub(crate) fn l1_clusters_for(l1_size: u32, cluster_size: u64) -> u64 {
    (u64::from(l1_size) * 8).div_ceil(cluster_size)
}

pub(crate) fn is_cluster_aligned(offset: u64, cluster_size: u64) -> bool {
    offset & (cluster_size - 1) == 0
}

pub(crate) fn validate_cluster_span(
    offset: u64,
    clusters: u64,
    cluster_size: u64,
    label: &str,
) -> io::Result<()> {
    if offset < cluster_size || !is_cluster_aligned(offset, cluster_size) {
        return Err(invalid_data(format!("invalid QCOW2 {label} offset")));
    }
    let bytes = clusters
        .checked_mul(cluster_size)
        .ok_or_else(|| invalid_data(format!("QCOW2 {label} size overflow")))?;
    let end = offset
        .checked_add(bytes)
        .ok_or_else(|| invalid_data(format!("QCOW2 {label} offset overflow")))?;
    if end > MAX_HOST_OFFSET {
        return Err(invalid_data(format!(
            "QCOW2 {label} exceeds addressable offset"
        )));
    }
    Ok(())
}

pub(crate) fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, msg.into())
}

fn read_exact_or_short(file: &mut File, buf: &mut [u8]) -> io::Result<()> {
    file.read_exact(buf).map_err(|err| {
        if err.kind() == ErrorKind::UnexpectedEof {
            invalid_data("truncated QCOW2 header")
        } else {
            err
        }
    })
}

pub(crate) fn read_be_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

pub(crate) fn read_be_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

pub(crate) fn write_be_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_be_bytes());
}

pub(crate) fn write_be_u64(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_be_bytes());
}
