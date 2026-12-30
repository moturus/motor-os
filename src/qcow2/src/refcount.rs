//! QCOW2 refcount table, multi-width refcount blocks (1..=64 bits), and cluster allocator.

use crate::cache::{ClusterCache, read_padded_at, write_full_at};
use crate::header::{
    Header, MAX_HOST_OFFSET, MAX_REFCOUNT_TABLE_BYTES, invalid_data, is_cluster_aligned,
    read_be_u64, write_be_u64,
};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, ErrorKind};

const REFBLOCK_CACHE_CAPACITY: usize = 16;

pub(crate) struct RefcountTable {
    table: Vec<u64>,
    /// Host cluster of every refcount block, mapped to its refcount-table index.
    refblock_slots: HashMap<u64, usize>,
    table_offset: u64,
    table_clusters: u32,
    table_dirty: bool,
    cluster_bits: u32,
    refcount_order: u32,
    blocks: ClusterCache,
    free_hint: u64,
    highest_used: u64,
}

impl RefcountTable {
    pub fn load(
        file: &mut File,
        header: &Header,
        host_len: u64,
        writable: bool,
    ) -> io::Result<Self> {
        let cluster_size = header.cluster_size();
        let max_cluster = MAX_HOST_OFFSET >> header.cluster_bits;
        let rpb = (cluster_size * 8) >> header.refcount_order;
        let rt_bytes = u64::from(header.refcount_table_clusters) * cluster_size;
        if header.refcount_table_offset + rt_bytes > host_len {
            return Err(invalid_data(
                "QCOW2 refcount table lies beyond the end of the file",
            ));
        }

        let rt_start = header.refcount_table_offset >> header.cluster_bits;
        let rt_end = rt_start + u64::from(header.refcount_table_clusters);
        let l1_start = header.l1_table_offset >> header.cluster_bits;
        let l1_end = l1_start + header.l1_clusters();
        if header.l1_size > 0 && rt_start < l1_end && l1_start < rt_end {
            return Err(invalid_data("QCOW2 refcount table overlaps L1 table"));
        }

        let mut raw = vec![0u8; rt_bytes as usize];
        read_padded_at(file, header.refcount_table_offset, &mut raw)?;

        let mut table = Vec::with_capacity((rt_bytes / 8) as usize);
        let mut refblock_slots = HashMap::new();
        for (rt_idx, &chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
            let entry = u64::from_be_bytes(chunk);
            if entry != 0 {
                if entry < cluster_size
                    || !is_cluster_aligned(entry, cluster_size)
                    || entry >= MAX_HOST_OFFSET
                {
                    return Err(invalid_data("invalid QCOW2 refcount table entry"));
                }
                if (rt_idx as u64).saturating_mul(rpb) >= max_cluster {
                    return Err(invalid_data(
                        "QCOW2 refcount block covers beyond addressable host offset",
                    ));
                }
                if entry + cluster_size > host_len {
                    return Err(invalid_data(
                        "QCOW2 refcount block lies beyond the end of the file",
                    ));
                }
                let rb_cluster = entry >> header.cluster_bits;
                if (rb_cluster >= rt_start && rb_cluster < rt_end)
                    || (header.l1_size > 0 && rb_cluster >= l1_start && rb_cluster < l1_end)
                    || refblock_slots.insert(rb_cluster, rt_idx).is_some()
                {
                    return Err(invalid_data(
                        "QCOW2 refcount block overlaps metadata or another refblock",
                    ));
                }
            }
            table.push(entry);
        }

        if table.is_empty() || table[0] == 0 {
            return Err(invalid_data("QCOW2 refcount block 0 is missing"));
        }

        let mut rt = Self {
            table,
            refblock_slots,
            table_offset: header.refcount_table_offset,
            table_clusters: header.refcount_table_clusters,
            table_dirty: false,
            cluster_bits: header.cluster_bits,
            refcount_order: header.refcount_order,
            blocks: ClusterCache::new(cluster_size as usize, REFBLOCK_CACHE_CAPACITY),
            free_hint: 1,
            highest_used: 0,
        };

        // Every active metadata cluster must have refcount >= 1 so allocations
        // can never overwrite live metadata on hostile or corrupted images.
        rt.require_referenced(file, 0, 1, "header")?;
        rt.require_referenced(
            file,
            rt_start,
            u64::from(header.refcount_table_clusters),
            "refcount table",
        )?;
        if header.l1_size > 0 {
            rt.require_referenced(file, l1_start, header.l1_clusters(), "L1 table")?;
        }
        for i in 0..rt.table.len() {
            let off = rt.table[i];
            if off != 0 {
                rt.require_referenced(file, off >> header.cluster_bits, 1, "refcount block")?;
            }
        }

        let highest = rt.scan_highest_used(file, rt.table.len())?;
        if highest >= max_cluster {
            return Err(invalid_data(
                "QCOW2 refcount marks cluster beyond addressable host offset",
            ));
        }
        if writable {
            rt.highest_used = highest;
        }
        Ok(rt)
    }

    pub fn is_metadata_cluster(&self, cluster: u64, header: &Header) -> bool {
        if cluster == 0 {
            return true;
        }
        let rt_start = self.table_offset >> self.cluster_bits;
        let rt_end = rt_start + u64::from(self.table_clusters);
        if cluster >= rt_start && cluster < rt_end {
            return true;
        }
        if header.l1_size > 0 {
            let l1_start = header.l1_table_offset >> self.cluster_bits;
            let l1_end = l1_start + header.l1_clusters();
            if cluster >= l1_start && cluster < l1_end {
                return true;
            }
        }
        self.refblock_slots.contains_key(&cluster)
    }

    fn require_referenced(
        &mut self,
        file: &mut File,
        start_cluster: u64,
        count: u64,
        label: &str,
    ) -> io::Result<()> {
        for c in start_cluster..start_cluster + count {
            if self.get_refcount(file, c)? == 0 {
                return Err(invalid_data(format!(
                    "QCOW2 {label} cluster has refcount 0"
                )));
            }
        }
        Ok(())
    }

    pub fn from_initial(
        table: Vec<u64>,
        table_offset: u64,
        table_clusters: u32,
        cluster_bits: u32,
        refcount_order: u32,
        highest_used: u64,
    ) -> Self {
        let refblock_slots = table
            .iter()
            .enumerate()
            .filter(|&(_, &off)| off != 0)
            .map(|(rt_idx, &off)| (off >> cluster_bits, rt_idx))
            .collect();
        Self {
            table,
            refblock_slots,
            table_offset,
            table_clusters,
            table_dirty: false,
            cluster_bits,
            refcount_order,
            blocks: ClusterCache::new(1usize << cluster_bits, REFBLOCK_CACHE_CAPACITY),
            free_hint: highest_used + 1,
            highest_used,
        }
    }

    pub fn table_offset(&self) -> u64 {
        self.table_offset
    }

    pub fn table_clusters(&self) -> u32 {
        self.table_clusters
    }

    pub fn has_dirty(&self) -> bool {
        self.table_dirty || self.blocks.has_dirty()
    }

    pub fn cluster_size(&self) -> u64 {
        1u64 << self.cluster_bits
    }

    pub fn refcounts_per_block(&self) -> u64 {
        (self.cluster_size() * 8) >> self.refcount_order
    }

    pub fn entries_per_table_cluster(&self) -> usize {
        (self.cluster_size() / 8) as usize
    }

    pub fn get_refcount(&mut self, file: &mut File, cluster: u64) -> io::Result<u64> {
        let rpb = self.refcounts_per_block();
        let Ok(rt_idx) = usize::try_from(cluster / rpb) else {
            return Ok(0);
        };
        let Some(&rb_offset) = self.table.get(rt_idx) else {
            return Ok(0);
        };
        if rb_offset == 0 {
            return Ok(0);
        }
        let block = self.blocks.get_or_load(file, rb_offset)?;
        Ok(read_refcount(
            block,
            (cluster % rpb) as usize,
            self.refcount_order,
        ))
    }

    /// Allocates `count` contiguous host clusters with refcount 1 and returns
    /// their host offset.
    ///
    /// If the refcount table had to relocate to grow, the new table is already
    /// on disk and [`Self::table_offset`] has changed: the caller must point
    /// the header at it before freeing the old table clusters.
    pub fn alloc_clusters(&mut self, file: &mut File, count: u64) -> io::Result<u64> {
        if count == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "cannot allocate zero clusters",
            ));
        }
        let max_cluster = MAX_HOST_OFFSET >> self.cluster_bits;
        let (start, first_free) = self.find_free_run(file, count, max_cluster)?;
        let end = start + count;
        let next_hint = first_free.unwrap_or(end);

        let mut missing_rbs = Vec::new();
        self.collect_missing_rbs(start, end, &mut missing_rbs)?;

        if missing_rbs.is_empty() {
            for c in start..end {
                self.set_refcount_existing(file, c, 1)?;
            }
            self.highest_used = self.highest_used.max(end - 1);
            self.free_hint = next_hint;
            return Ok(start << self.cluster_bits);
        }

        // Place new refcount blocks (and, if needed, a grown refcount table)
        // strictly beyond every currently used cluster and beyond `[start, end)`.
        let meta_base = (self.highest_used + 1).max(end);
        let entries_per_cluster = self.entries_per_table_cluster();
        let max_rt_clusters = (MAX_REFCOUNT_TABLE_BYTES / self.cluster_size()) as usize;
        let mut new_rt: Option<(u64, u32)> = None;

        // Converges in <= 3 iterations because each refblock covers >= 64 clusters
        // and each refcount-table cluster indexes >= 64 refblocks.
        loop {
            let before = missing_rbs.len();
            let rbs_end = meta_base
                .checked_add(missing_rbs.len() as u64)
                .ok_or_else(|| io::Error::other("QCOW2 cluster index overflow"))?;
            self.collect_missing_rbs(meta_base, rbs_end, &mut missing_rbs)?;
            if missing_rbs.len() != before {
                continue;
            }

            let max_rt_idx = *missing_rbs.iter().max().unwrap();
            let need_growth = max_rt_idx >= self.table.len() || new_rt.is_some();
            if !need_growth {
                break;
            }

            let min_clusters = (max_rt_idx + 1).div_ceil(entries_per_cluster);
            if min_clusters > max_rt_clusters {
                return Err(io::Error::other("QCOW2 refcount table exceeds limit"));
            }
            let grown = (self.table_clusters as usize)
                .saturating_mul(2)
                .min(max_rt_clusters)
                .max(min_clusters);
            let rt_clusters = u32::try_from(grown)
                .map_err(|_| io::Error::other("QCOW2 refcount table too large"))?;

            let rt_start = rbs_end;
            let rt_end = rt_start
                .checked_add(u64::from(rt_clusters))
                .ok_or_else(|| io::Error::other("QCOW2 cluster index overflow"))?;
            if rt_end > max_cluster {
                return Err(io::Error::other("QCOW2 exceeds addressable host size"));
            }

            let before_rt = missing_rbs.len();
            self.collect_missing_rbs(rt_start, rt_end, &mut missing_rbs)?;
            if missing_rbs.len() != before_rt {
                new_rt = Some((rt_start, rt_clusters));
                continue;
            }

            new_rt = Some((rt_start, rt_clusters));
            break;
        }

        let rbs_end = meta_base + missing_rbs.len() as u64;
        if rbs_end > max_cluster {
            return Err(io::Error::other("QCOW2 exceeds addressable host size"));
        }

        // Materialize each new zeroed refblock in cache and prepare table updates.
        let mut new_rb_offsets = Vec::with_capacity(missing_rbs.len());
        for (i, &rt_idx) in missing_rbs.iter().enumerate() {
            let rb_cluster = meta_base + i as u64;
            let rb_offset = rb_cluster << self.cluster_bits;
            if let Err(err) =
                self.blocks
                    .insert_dirty(file, rb_offset, vec![0u8; self.cluster_size() as usize])
            {
                for &(_, inserted_off) in &new_rb_offsets {
                    self.blocks.remove(inserted_off);
                }
                return Err(err);
            }
            new_rb_offsets.push((rt_idx, rb_offset));
        }

        if let Some((rt_start, rt_clusters)) = new_rt {
            let new_len = rt_clusters as usize * entries_per_cluster;
            let mut next_table = self.table.clone();
            next_table.resize(new_len, 0);
            for &(rt_idx, rb_offset) in &new_rb_offsets {
                next_table[rt_idx] = rb_offset;
            }
            let rt_end = rt_start + u64::from(rt_clusters);
            let new_rt_offset = rt_start << self.cluster_bits;

            let stage: io::Result<()> = (|| {
                for c in start..end {
                    self.set_refcount_in_table(&next_table, file, c, 1)?;
                }
                for c in meta_base..rbs_end {
                    self.set_refcount_in_table(&next_table, file, c, 1)?;
                }
                for c in rt_start..rt_end {
                    self.set_refcount_in_table(&next_table, file, c, 1)?;
                }
                // Persist refblocks before writing the new refcount table.
                self.blocks.flush_all(file)?;
                write_table_slice_at(file, new_rt_offset, &next_table)
            })();
            if let Err(err) = stage {
                self.rollback_failed_alloc(
                    file,
                    &new_rb_offsets,
                    (start..end)
                        .chain(meta_base..rbs_end)
                        .chain(rt_start..rt_end),
                );
                return Err(err);
            }

            for &(rt_idx, rb_offset) in &new_rb_offsets {
                self.refblock_slots
                    .insert(rb_offset >> self.cluster_bits, rt_idx);
            }
            self.table = next_table;
            self.table_offset = new_rt_offset;
            self.table_clusters = rt_clusters;
            self.table_dirty = false;
            self.highest_used = self.highest_used.max(rt_end - 1);
            self.free_hint = next_hint;
        } else {
            let mut next_table = self.table.clone();
            for &(rt_idx, rb_offset) in &new_rb_offsets {
                next_table[rt_idx] = rb_offset;
            }
            let stage: io::Result<()> = (|| {
                for c in start..end {
                    self.set_refcount_in_table(&next_table, file, c, 1)?;
                }
                for c in meta_base..rbs_end {
                    self.set_refcount_in_table(&next_table, file, c, 1)?;
                }
                Ok(())
            })();
            if let Err(err) = stage {
                self.rollback_failed_alloc(
                    file,
                    &new_rb_offsets,
                    (start..end).chain(meta_base..rbs_end),
                );
                return Err(err);
            }
            for &(rt_idx, rb_offset) in &new_rb_offsets {
                self.refblock_slots
                    .insert(rb_offset >> self.cluster_bits, rt_idx);
            }
            self.table = next_table;
            self.table_dirty = true;
            self.highest_used = self.highest_used.max(rbs_end - 1);
            self.free_hint = next_hint;
        }

        Ok(start << self.cluster_bits)
    }

    pub fn free_clusters(
        &mut self,
        file: &mut File,
        host_offset: u64,
        count: u64,
    ) -> io::Result<()> {
        if count == 0 {
            return Ok(());
        }
        let first = host_offset >> self.cluster_bits;
        let rpb = self.refcounts_per_block();
        for c in first..first + count {
            let rt_idx = usize::try_from(c / rpb)
                .map_err(|_| invalid_data("refcount index overflow on free"))?;
            let rb_offset = self
                .table
                .get(rt_idx)
                .copied()
                .filter(|&off| off != 0)
                .ok_or_else(|| invalid_data("freeing cluster with missing refcount block"))?;
            let block = self.blocks.get_or_load_mut(file, rb_offset)?;
            let idx = (c % rpb) as usize;
            let rc = read_refcount(block, idx, self.refcount_order);
            if rc == 0 {
                return Err(invalid_data("double free of QCOW2 cluster"));
            }
            write_refcount(block, idx, self.refcount_order, rc - 1);
        }
        if first < self.free_hint {
            self.free_hint = first.max(1);
        }
        Ok(())
    }

    /// Releases unused trailing refcount blocks, then shrinks the host file to
    /// drop its unreferenced tail.
    pub fn truncate_unused_tail(&mut self, file: &mut File) -> io::Result<()> {
        let rpb = self.refcounts_per_block();
        // Blocks above the one tracking the highest used cluster are empty and
        // stay empty, so each rescan resumes there instead of at the top.
        let mut scan_end = self.table.len();
        let highest = loop {
            let highest = self.scan_highest_used(file, scan_end)?;
            if !self.release_refblock_at(file, highest)? {
                break highest;
            }
            scan_end = (highest / rpb) as usize + 1;
        };
        self.flush(file)?;
        self.highest_used = highest;
        let min_len = self
            .highest_used
            .checked_add(1)
            .and_then(|clusters| clusters.checked_mul(self.cluster_size()))
            .ok_or_else(|| invalid_data("QCOW2 host size overflow"))?;
        if file.metadata()?.len() > min_len {
            file.set_len(min_len)?;
        }
        Ok(())
    }

    /// Unlinks the refcount block stored at `cluster` if nothing outside it
    /// needs it, so that it stops pinning the host file length. A self-tracking
    /// block that also tracks empty non-self refcount blocks (e.g. refilled
    /// table holes) unlinks those blocks first and then unlinks itself.
    fn release_refblock_at(&mut self, file: &mut File, cluster: u64) -> io::Result<bool> {
        let Some(&rt_idx) = self.refblock_slots.get(&cluster) else {
            return Ok(false);
        };
        let rb_offset = cluster << self.cluster_bits;
        let rpb = self.refcounts_per_block();
        let tracks_itself = cluster / rpb == rt_idx as u64;

        if !tracks_itself {
            if self.get_refcount(file, cluster)? != 1 {
                return Ok(false);
            }
            if self
                .blocks
                .get_or_load(file, rb_offset)?
                .iter()
                .any(|&b| b != 0)
            {
                return Ok(false);
            }
            self.release_non_self_refblock(file, cluster, rt_idx)?;
            return Ok(true);
        }

        let self_idx = (cluster % rpb) as usize;
        let block_start = rt_idx as u64 * rpb;
        let mut self_rc = 0u64;
        let mut other_rbs = Vec::new();
        {
            let block = self.blocks.get_or_load(file, rb_offset)?;
            let can_release = all_nonzero_refcounts(block, self.refcount_order, |idx, rc| {
                if rc != 1 {
                    return false;
                }
                if idx == self_idx {
                    self_rc = rc;
                    return true;
                }
                let other_cluster = block_start + idx as u64;
                let Some(&other_rt_idx) = self.refblock_slots.get(&other_cluster) else {
                    return false;
                };
                debug_assert_ne!(other_rt_idx, rt_idx);
                other_rbs.push((other_cluster, other_rt_idx));
                true
            });
            if !can_release || self_rc != 1 {
                return Ok(false);
            }
        }

        for &(other_cluster, _) in &other_rbs {
            let other_off = other_cluster << self.cluster_bits;
            if self
                .blocks
                .get_or_load(file, other_off)?
                .iter()
                .any(|&b| b != 0)
            {
                return Ok(false);
            }
        }

        // Persist each tracked non-self block's table clear and decrement its
        // refcount in `rb_offset` before unlinking this block, so a crash or
        // partial error cannot leave stale table slots or leaked refcounts.
        if !other_rbs.is_empty() {
            // Keep `rb_offset` resident so `free_clusters` updates it in memory
            // (and `unlink_refblock_in_memory` drops it without writing).
            self.blocks.get_or_load(file, rb_offset)?;
            for (other_cluster, other_rt_idx) in other_rbs {
                self.release_non_self_refblock(file, other_cluster, other_rt_idx)?;
            }
        }

        // This block tracked only itself (and blocks already cleared on disk),
        // so deferring its table clear to the final `flush()` avoids per-block
        // table writes while staying crash-safe before `set_len`.
        self.unlink_refblock_in_memory(cluster, rt_idx);
        self.table_dirty = true;
        Ok(true)
    }

    fn unlink_refblock_in_memory(&mut self, cluster: u64, rt_idx: usize) {
        self.table[rt_idx] = 0;
        self.blocks.remove(cluster << self.cluster_bits);
        self.refblock_slots.remove(&cluster);
        self.free_hint = self.free_hint.min(cluster);
    }

    /// Clears a non-self-tracking refblock's table entry directly on disk
    /// before decrementing its cluster's refcount, without clearing
    /// `self.table_dirty` for any other deferred table changes.
    fn release_non_self_refblock(
        &mut self,
        file: &mut File,
        cluster: u64,
        rt_idx: usize,
    ) -> io::Result<()> {
        if let Err(err) = write_full_at(file, self.table_offset + rt_idx as u64 * 8, &[0u8; 8]) {
            // Whatever reached the disk, the next flush rewrites the full table.
            self.table_dirty = true;
            return Err(err);
        }
        self.unlink_refblock_in_memory(cluster, rt_idx);
        self.free_clusters(file, cluster << self.cluster_bits, 1)
    }

    pub fn flush(&mut self, file: &mut File) -> io::Result<()> {
        self.blocks.flush_all(file)?;
        if self.table_dirty {
            self.write_table_at(file, self.table_offset)?;
            self.table_dirty = false;
        }
        Ok(())
    }

    fn write_table_at(&self, file: &mut File, offset: u64) -> io::Result<()> {
        write_table_slice_at(file, offset, &self.table)
    }

    /// Returns `(run_start, first_skipped_free)` where `first_skipped_free` is
    /// the earliest free cluster before `run_start` (when `count > 1` skips holes).
    fn find_free_run(
        &mut self,
        file: &mut File,
        count: u64,
        max_cluster: u64,
    ) -> io::Result<(u64, Option<u64>)> {
        let rpb = self.refcounts_per_block();
        let mut run_start = self.free_hint.max(1);
        let mut run_len = 0u64;
        let mut first_free: Option<u64> = None;
        let mut c = run_start;

        while run_len < count {
            if c >= max_cluster {
                return Err(io::Error::other("QCOW2 image ran out of addressable space"));
            }
            let rt_idx = c / rpb;
            let rb_off = usize::try_from(rt_idx)
                .ok()
                .and_then(|i| self.table.get(i).copied())
                .unwrap_or(0);

            if rb_off == 0 {
                // Entire refblock range is unallocated (refcount 0).
                if first_free.is_none() {
                    first_free = Some(c);
                }
                let block_end = ((rt_idx + 1) * rpb).min(max_cluster);
                let take = (block_end - c).min(count - run_len);
                run_len += take;
                c += take;
                continue;
            }

            let block = self.blocks.get_or_load(file, rb_off)?;
            let mut idx = (c % rpb) as usize;
            let rpb_usize = rpb as usize;
            while idx < rpb_usize && run_len < count && c < max_cluster {
                if read_refcount(block, idx, self.refcount_order) == 0 {
                    if first_free.is_none() {
                        first_free = Some(c);
                    }
                    run_len += 1;
                } else {
                    run_start = c + 1;
                    run_len = 0;
                }
                idx += 1;
                c += 1;
            }
        }
        let skipped = first_free.filter(|&f| f < run_start);
        Ok((run_start, skipped))
    }

    fn collect_missing_rbs(
        &self,
        start: u64,
        end: u64,
        missing: &mut Vec<usize>,
    ) -> io::Result<()> {
        if start >= end {
            return Ok(());
        }
        let rpb = self.refcounts_per_block();
        let first_rt = start / rpb;
        let last_rt = (end - 1) / rpb;
        for rt in first_rt..=last_rt {
            let rt_idx = usize::try_from(rt)
                .map_err(|_| io::Error::other("QCOW2 refcount table index overflow"))?;
            let exists = self.table.get(rt_idx).copied().unwrap_or(0) != 0;
            if !exists && !missing.contains(&rt_idx) {
                missing.push(rt_idx);
            }
        }
        Ok(())
    }

    fn set_refcount_existing(&mut self, file: &mut File, cluster: u64, val: u64) -> io::Result<()> {
        let rpb = self.refcounts_per_block();
        let rb_offset = self.table[(cluster / rpb) as usize];
        set_refcount_at(
            &mut self.blocks,
            file,
            rb_offset,
            (cluster % rpb) as usize,
            self.refcount_order,
            val,
        )
    }

    fn set_refcount_in_table(
        &mut self,
        table: &[u64],
        file: &mut File,
        cluster: u64,
        val: u64,
    ) -> io::Result<()> {
        let rpb = self.refcounts_per_block();
        let rb_offset = table[(cluster / rpb) as usize];
        set_refcount_at(
            &mut self.blocks,
            file,
            rb_offset,
            (cluster % rpb) as usize,
            self.refcount_order,
            val,
        )
    }

    fn rollback_failed_alloc(
        &mut self,
        file: &mut File,
        new_rb_offsets: &[(usize, u64)],
        clusters: impl IntoIterator<Item = u64>,
    ) {
        for &(_, rb_offset) in new_rb_offsets {
            self.blocks.remove(rb_offset);
        }
        let rpb = self.refcounts_per_block();
        for c in clusters {
            if let Ok(rt_idx) = usize::try_from(c / rpb)
                && self.table.get(rt_idx).copied().unwrap_or(0) != 0
            {
                let _ = self.set_refcount_existing(file, c, 0);
            }
        }
    }

    /// Highest cluster with a non-zero refcount among the refcount blocks at
    /// table indexes below `scan_end`.
    fn scan_highest_used(&mut self, file: &mut File, scan_end: usize) -> io::Result<u64> {
        let rpb = self.refcounts_per_block();
        for rt_idx in (0..scan_end).rev() {
            let rb_offset = self.table[rt_idx];
            if rb_offset == 0 {
                continue;
            }
            let block = self.blocks.get_or_load(file, rb_offset)?;
            let Some(last_byte) = block.iter().rposition(|&b| b != 0) else {
                continue;
            };
            let idx = last_nonzero_entry_in_byte(last_byte, block[last_byte], self.refcount_order);
            return Ok(rt_idx as u64 * rpb + idx as u64);
        }
        Ok(0)
    }
}

fn set_refcount_at(
    blocks: &mut ClusterCache,
    file: &mut File,
    rb_offset: u64,
    idx_in_block: usize,
    order: u32,
    val: u64,
) -> io::Result<()> {
    debug_assert!(rb_offset != 0);
    let block = blocks.get_or_load_mut(file, rb_offset)?;
    write_refcount(block, idx_in_block, order, val);
    Ok(())
}

fn write_table_slice_at(file: &mut File, offset: u64, table: &[u64]) -> io::Result<()> {
    let mut raw = vec![0u8; table.len() * 8];
    for (i, &entry) in table.iter().enumerate() {
        write_be_u64(&mut raw, i * 8, entry);
    }
    write_full_at(file, offset, &raw)
}

fn all_nonzero_refcounts(block: &[u8], order: u32, mut f: impl FnMut(usize, u64) -> bool) -> bool {
    match order {
        0..=2 => {
            let per_byte = 8usize >> order;
            let mask = (1u8 << (1u32 << order)) - 1;
            for (byte_idx, &byte) in block.iter().enumerate() {
                if byte == 0 {
                    continue;
                }
                for sub in 0..per_byte {
                    let rc = (byte >> (sub << order)) & mask;
                    if rc != 0 && !f(byte_idx * per_byte + sub, u64::from(rc)) {
                        return false;
                    }
                }
            }
            true
        }
        3 => block
            .iter()
            .enumerate()
            .all(|(i, &b)| b == 0 || f(i, u64::from(b))),
        4 => block.as_chunks::<2>().0.iter().enumerate().all(|(i, &c)| {
            let rc = u16::from_be_bytes(c);
            rc == 0 || f(i, u64::from(rc))
        }),
        5 => block.as_chunks::<4>().0.iter().enumerate().all(|(i, &c)| {
            let rc = u32::from_be_bytes(c);
            rc == 0 || f(i, u64::from(rc))
        }),
        6 => block.as_chunks::<8>().0.iter().enumerate().all(|(i, &c)| {
            let rc = u64::from_be_bytes(c);
            rc == 0 || f(i, rc)
        }),
        _ => unreachable!("refcount_order validated to 0..=6"),
    }
}

fn last_nonzero_entry_in_byte(byte_idx: usize, byte: u8, order: u32) -> usize {
    match order {
        0 => byte_idx * 8 + (7 - byte.leading_zeros() as usize),
        1 => byte_idx * 4 + ((7 - byte.leading_zeros() as usize) / 2),
        2 => byte_idx * 2 + usize::from((byte & 0xf0) != 0),
        3 => byte_idx,
        4 => byte_idx / 2,
        5 => byte_idx / 4,
        6 => byte_idx / 8,
        _ => unreachable!("refcount_order validated to 0..=6"),
    }
}

/// Reads a single refcount entry from a refblock. Sub-byte widths (1, 2, 4 bits)
/// are packed LSB-first within each byte; widths >= 8 bits are big-endian.
pub(crate) fn read_refcount(block: &[u8], idx: usize, order: u32) -> u64 {
    match order {
        0 => u64::from((block[idx / 8] >> (idx % 8)) & 0x1),
        1 => u64::from((block[idx / 4] >> ((idx % 4) * 2)) & 0x3),
        2 => u64::from((block[idx / 2] >> ((idx % 2) * 4)) & 0xf),
        3 => u64::from(block[idx]),
        4 => u64::from(u16::from_be_bytes([block[idx * 2], block[idx * 2 + 1]])),
        5 => u64::from(u32::from_be_bytes([
            block[idx * 4],
            block[idx * 4 + 1],
            block[idx * 4 + 2],
            block[idx * 4 + 3],
        ])),
        6 => read_be_u64(block, idx * 8),
        _ => unreachable!("refcount_order validated to 0..=6"),
    }
}

/// Writes a single refcount entry into a refblock.
pub(crate) fn write_refcount(block: &mut [u8], idx: usize, order: u32, val: u64) {
    match order {
        0 => {
            let shift = idx % 8;
            block[idx / 8] = (block[idx / 8] & !(1 << shift)) | (((val as u8) & 0x1) << shift);
        }
        1 => {
            let shift = (idx % 4) * 2;
            block[idx / 4] = (block[idx / 4] & !(0x3 << shift)) | (((val as u8) & 0x3) << shift);
        }
        2 => {
            let shift = (idx % 2) * 4;
            block[idx / 2] = (block[idx / 2] & !(0xf << shift)) | (((val as u8) & 0xf) << shift);
        }
        3 => block[idx] = val as u8,
        4 => block[idx * 2..idx * 2 + 2].copy_from_slice(&(val as u16).to_be_bytes()),
        5 => block[idx * 4..idx * 4 + 4].copy_from_slice(&(val as u32).to_be_bytes()),
        6 => write_be_u64(block, idx * 8, val),
        _ => unreachable!("refcount_order validated to 0..=6"),
    }
}
