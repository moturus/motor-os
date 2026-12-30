//! Small fixed-capacity LRU cache for metadata clusters (L2 tables and refcount blocks).

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};

struct CacheEntry {
    data: Vec<u8>,
    dirty: bool,
    stamp: u64,
}

pub(crate) struct ClusterCache {
    cluster_size: usize,
    capacity: usize,
    tick: u64,
    entries: HashMap<u64, CacheEntry>,
}

impl ClusterCache {
    pub fn new(cluster_size: usize, capacity: usize) -> Self {
        Self {
            cluster_size,
            capacity: capacity.max(1),
            tick: 0,
            entries: HashMap::with_capacity(capacity.max(1)),
        }
    }

    pub fn has_dirty(&self) -> bool {
        self.entries.values().any(|entry| entry.dirty)
    }

    /// True if accessing or inserting `offset` will evict a dirty cached cluster.
    pub fn will_evict_dirty(&self, offset: u64) -> bool {
        if self.entries.contains_key(&offset) || self.entries.len() < self.capacity {
            return false;
        }
        self.entries
            .values()
            .min_by_key(|entry| entry.stamp)
            .is_some_and(|victim| victim.dirty)
    }

    pub fn get_or_load(&mut self, file: &mut File, offset: u64) -> io::Result<&[u8]> {
        self.ensure_loaded(file, offset)?;
        Ok(&self.entries.get(&offset).unwrap().data)
    }

    pub fn get_or_load_mut(&mut self, file: &mut File, offset: u64) -> io::Result<&mut [u8]> {
        self.ensure_loaded(file, offset)?;
        let entry = self.entries.get_mut(&offset).unwrap();
        entry.dirty = true;
        Ok(&mut entry.data)
    }

    /// Inserts a freshly allocated metadata cluster without reading disk.
    pub fn insert_dirty(&mut self, file: &mut File, offset: u64, data: Vec<u8>) -> io::Result<()> {
        debug_assert_eq!(data.len(), self.cluster_size);
        if !self.entries.contains_key(&offset) && self.entries.len() >= self.capacity {
            self.evict_one(file)?;
        }
        let stamp = self.next_tick();
        self.entries.insert(
            offset,
            CacheEntry {
                data,
                dirty: true,
                stamp,
            },
        );
        Ok(())
    }

    /// Drops an entry (e.g. when freeing a cluster) without writing it back.
    pub fn remove(&mut self, offset: u64) {
        self.entries.remove(&offset);
    }

    pub fn flush_all(&mut self, file: &mut File) -> io::Result<()> {
        let mut dirty_offsets: Vec<u64> = self
            .entries
            .iter()
            .filter_map(|(&off, entry)| entry.dirty.then_some(off))
            .collect();
        dirty_offsets.sort_unstable();
        for offset in dirty_offsets {
            if let Some(entry) = self.entries.get_mut(&offset) {
                write_full_at(file, offset, &entry.data)?;
                entry.dirty = false;
            }
        }
        Ok(())
    }

    fn ensure_loaded(&mut self, file: &mut File, offset: u64) -> io::Result<()> {
        let stamp = self.next_tick();
        if let Some(entry) = self.entries.get_mut(&offset) {
            entry.stamp = stamp;
            return Ok(());
        }
        if self.entries.len() >= self.capacity {
            self.evict_one(file)?;
        }
        let mut data = vec![0u8; self.cluster_size];
        read_padded_at(file, offset, &mut data)?;
        self.entries.insert(
            offset,
            CacheEntry {
                data,
                dirty: false,
                stamp,
            },
        );
        Ok(())
    }

    fn evict_one(&mut self, file: &mut File) -> io::Result<()> {
        let Some((&victim_offset, _)) = self.entries.iter().min_by_key(|(_, entry)| entry.stamp)
        else {
            return Ok(());
        };
        if let Some(entry) = self.entries.get(&victim_offset)
            && entry.dirty
        {
            write_full_at(file, victim_offset, &entry.data)?;
        }
        self.entries.remove(&victim_offset);
        Ok(())
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }
}

/// Reads `buf.len()` bytes from `offset`, zero-filling any tail beyond host EOF.
pub(crate) fn read_padded_at(file: &mut File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => {
                buf[filled..].fill(0);
                break;
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

pub(crate) fn write_full_at(file: &mut File, offset: u64, buf: &[u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(buf)
}
