//! Per-class free lists sharded by CPU. A free pushes the slot on the list
//! of the caller's shard and an allocation pops from it. A slot on a list
//! stays marked in use in its block, so listing changes no block state and
//! the slab paths are untouched. Each list has a spinlock that is only ever
//! tried, never spun on: a busy list is skipped and the caller uses its
//! next tier. Memory on a list is reachable from every thread -- an
//! allocation that would otherwise grow its slab first takes from the other
//! shards' lists, and reclaim drains them -- so the lists pin nothing the
//! way a private cache would.
//!
//! The list runs through the slots themselves: word 0 holds the next slot's
//! address XOR the slot's own address shifted right by 12, so a stale or
//! overwritten link is unlikely to decode to a usable pointer. Word 1 holds
//! the touched membership word from before this push. Both fit the smallest
//! slot.

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};

use crate::sync::SpinLock;

const MEMBER_WORDS: usize = 6;

/// One list on its own cache line.
#[repr(align(64))]
pub(crate) struct ShardList {
    lock: SpinLock,
    len: AtomicU32,
    /// Written under `lock`; read without it only as a hint.
    head: AtomicPtr<u8>,
    /// Blocked Bloom filter over listed slots (six 64-bit buckets).
    members: [AtomicUsize; MEMBER_WORDS],
}

const _: () = assert!(core::mem::size_of::<ShardList>() == 64);

impl ShardList {
    pub const fn new() -> Self {
        Self {
            lock: SpinLock::new(),
            len: AtomicU32::new(0),
            head: AtomicPtr::new(core::ptr::null_mut()),
            members: [const { AtomicUsize::new(0) }; MEMBER_WORDS],
        }
    }

    /// At most 64 slots or 16 KiB per list. Larger classes keep none.
    pub fn limit(entry_sz_log2: u32) -> u32 {
        ((16 * 1024) >> entry_sz_log2).min(64)
    }

    #[inline(always)]
    fn hash(slot: *mut u8) -> usize {
        let idx = (slot as usize) >> 4;
        (idx ^ (idx >> 24)).wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }

    #[inline(always)]
    fn probe(slot: *mut u8) -> (usize, usize) {
        let h = Self::hash(slot);
        let word = ((h >> 58) * MEMBER_WORDS) >> 6;
        let mask = (1usize << ((h >> 52) & 63))
            | (1usize << ((h >> 46) & 63))
            | (1usize << ((h >> 40) & 63))
            | (1usize << ((h >> 34) & 63));
        (word, mask)
    }

    fn next_of(slot: *mut u8, entry_sz_log2: u32) -> *mut u8 {
        let next = unsafe { *slot.cast::<usize>() } ^ (slot as usize >> 12);
        let align = (1usize << entry_sz_log2).min(crate::PAGE_4K);
        assert!(next & (align - 1) == 0, "FRUSA: corrupted free list");
        next as *mut u8
    }

    // A filter hit requires an exact check. Read only links we wrote when
    // listing a slot, never the incoming allocation's uninitialized bytes.
    #[cold]
    fn check_absent(&self, slot: *mut u8, entry_sz_log2: u32, len: u32) {
        let mut cur = self.head.load(Ordering::Relaxed);
        for _ in 0..len {
            assert!(!cur.is_null(), "FRUSA: corrupted free list");
            assert_ne!(cur, slot, "FRUSA: double free");
            cur = Self::next_of(cur, entry_sz_log2);
        }
        assert!(cur.is_null(), "FRUSA: corrupted free list");
    }

    /// Takes the most recently pushed slot, or null when the list is empty
    /// or busy. A link that does not decode to a slot boundary of the
    /// class is corruption.
    #[inline(always)]
    pub fn pop(&self, entry_sz_log2: u32) -> *mut u8 {
        if self.head.load(Ordering::Relaxed).is_null() {
            return core::ptr::null_mut();
        }
        let Some(_guard) = self.lock.try_lock() else {
            return core::ptr::null_mut();
        };
        let slot = self.head.load(Ordering::Relaxed);
        if slot.is_null() {
            return slot;
        }
        let next = Self::next_of(slot, entry_sz_log2);
        let (word, _) = Self::probe(slot);
        // Restoring the bucket snapshot preserves bits set by older slots.
        let previous = unsafe { *slot.cast::<usize>().add(1) };
        self.members[word].store(previous, Ordering::Relaxed);
        self.head.store(next, Ordering::Relaxed);
        self.len
            .store(self.len.load(Ordering::Relaxed) - 1, Ordering::Relaxed);
        slot
    }

    /// Lists `slot` unless the list is full or busy. Returns whether it did.
    #[inline(always)]
    pub fn push(&self, slot: *mut u8, entry_sz_log2: u32) -> bool {
        let limit = Self::limit(entry_sz_log2);
        if limit == 0 {
            return false;
        }
        let (word, mask) = Self::probe(slot);
        if self.len.load(Ordering::Relaxed) >= limit
            && self.members[word].load(Ordering::Relaxed) & mask != mask
        {
            return false;
        }
        let Some(_guard) = self.lock.try_lock() else {
            return false;
        };
        let len = self.len.load(Ordering::Relaxed);
        let members = self.members[word].load(Ordering::Relaxed);
        if members & mask == mask {
            self.check_absent(slot, entry_sz_log2, len);
        }
        if len >= limit {
            return false;
        }
        let words = slot.cast::<usize>();
        unsafe {
            words.write(self.head.load(Ordering::Relaxed) as usize ^ (slot as usize >> 12));
            words.add(1).write(members);
        }
        self.members[word].store(members | mask, Ordering::Relaxed);
        self.head.store(slot, Ordering::Relaxed);
        self.len.store(len + 1, Ordering::Relaxed);
        true
    }

    #[cfg(test)]
    pub fn len(&self) -> u32 {
        self.len.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn hold_for_test(&self) -> crate::sync::SpinGuard<'_> {
        self.lock.lock()
    }

    #[cfg(test)]
    pub fn filter_hits_for_test(&self, slot: *mut u8) -> bool {
        let (word, mask) = Self::probe(slot);
        self.members[word].load(Ordering::Relaxed) & mask == mask
    }

    #[cfg(test)]
    pub fn probe_for_test(slot: *mut u8) -> (usize, usize) {
        Self::probe(slot)
    }
}
