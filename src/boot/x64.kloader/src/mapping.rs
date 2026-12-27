//! The bootstrap maps low memory at zero. One additional L4 slot maps
//! physical addresses at a fixed offset, in 1 GiB pages, including holes.
//! A translation alone does not establish that a range is usable RAM.

use vstd::prelude::*;

verus! {

pub const PAGING_DIRECT_MAP_OFFSET: u64 = 0x4000_0000_0000;
pub const LIMIT: u64 = 0x0080_0000_0000;
pub const DIRECT_SLOT: usize = (PAGING_DIRECT_MAP_OFFSET / LIMIT) as usize;
pub const PAGE: u64 = 0x4000_0000;
pub const RAM: u32 = 1;

#[repr(C)]
pub struct PvhMemMapEntry {
    pub addr: u64,
    pub size: u64,
    pub entry_type: u32,
    pub reserved: u32,
}

pub open spec fn entry_end(e: PvhMemMapEntry) -> int {
    e.addr as int + e.size
}

pub fn memory_end(map: &[PvhMemMapEntry]) -> (result: Option<u64>)
    ensures
        match result {
            None => exists|i: int| 0 <= i < map.len() && entry_end(#[trigger] map@[i]) > u64::MAX,
            Some(end) =>
                (forall|i: int| 0 <= i < map.len() ==> entry_end(#[trigger] map@[i]) <= end)
                && ((map.len() == 0 && end == 0) || exists|i: int|
                    0 <= i < map.len() && entry_end(#[trigger] map@[i]) == end),
        },
{
    let mut i = 0;
    let mut end = 0;
    while i < map.len()
        invariant
            i <= map.len(),
            forall|j: int| 0 <= j < i ==> entry_end(#[trigger] map@[j]) <= end,
            (i == 0 && end == 0) || exists|j: int| 0 <= j < i && entry_end(#[trigger] map@[j]) == end,
        decreases map.len() - i,
    {
        let e = &map[i];
        if e.addr > u64::MAX - e.size {
            return None;
        }
        let next = e.addr + e.size;
        if next > end {
            end = next;
        }
        i += 1;
    }
    Some(end)
}

pub open spec fn contains_ram(e: PvhMemMapEntry, start: u64, end: u64) -> bool {
    e.entry_type == RAM && e.addr <= start < end <= entry_end(e) <= u64::MAX
}

// The VMM supplies a nonoverlapping map. Require one RAM entry to
// cover the whole allocation rather than assuming adjacent RAM.
pub fn usable(map: &[PvhMemMapEntry], start: u64, end: u64) -> (result: bool)
    ensures
        result == (exists|i: int| 0 <= i < map.len() && contains_ram(#[trigger] map@[i], start, end)),
{
    let mut i = 0;
    while i < map.len()
        invariant
            i <= map.len(),
            forall|j: int| 0 <= j < i ==> !contains_ram(#[trigger] map@[j], start, end),
        decreases map.len() - i,
    {
        let e = &map[i];
        if e.entry_type == RAM && e.addr <= start && start < end
            && e.addr <= u64::MAX - e.size && end <= e.addr + e.size {
            return true;
        }
        i += 1;
    }
    false
}

pub fn root_entry(table_phys: u64) -> (entry: u64)
    requires
        0 < table_phys < PAGE,
        table_phys % 4096 == 0,
    ensures
        entry & 0x000f_ffff_ffff_f000u64 == table_phys,
        entry & 0xfffu64 == 3,
        entry == table_phys as int + 3,
{
    assert((table_phys | 3u64) & 0x000f_ffff_ffff_f000u64 == table_phys
        && (table_phys | 3u64) & 0xfffu64 == 3
        && (table_phys | 3u64) == table_phys + 3) by (bit_vector)
        requires table_phys < 0x4000_0000u64, table_phys % 4096u64 == 0;
    table_phys | 3
}

pub open spec fn pte(i: int, max_addr: u64) -> int {
    if i * PAGE < max_addr { i * PAGE + 0x83 } else { 0 }
}

// Model the x86-64 walk from L4 to a 1 GiB leaf. This also covers the
// padding after the last byte of the memory map, up to a page boundary.
pub open spec fn translates(table: Seq<u64>, pa: u64) -> bool {
    let va = (PAGING_DIRECT_MAP_OFFSET + pa) as u64;
    let leaf = table[((va >> 30) & 511u64) as int];
    &&& PAGING_DIRECT_MAP_OFFSET as int + pa < 0x8000_0000_0000
    &&& ((va >> 39) & 511u64) == DIRECT_SLOT
    &&& (leaf & 0x83u64) == 0x83
    &&& (leaf & 0x000f_ffff_c000_0000u64) | (va & 0x3fff_ffffu64) == pa
}

proof fn walk(table: Seq<u64>, max_addr: u64, pa: u64)
    requires
        table.len() == 512,
        forall|i: int| 0 <= i < 512 ==> #[trigger] table[i] == pte(i, max_addr),
        pa < LIMIT,
        pa / PAGE * PAGE < max_addr,
    ensures
        translates(table, pa),
{
    let va = (PAGING_DIRECT_MAP_OFFSET + pa) as u64;
    let slot = (va >> 30) & 511u64;
    assert(((va >> 39) & 511u64) == 128
        && slot == pa / 0x4000_0000u64 && slot < 512) by (bit_vector)
        requires
            pa < 0x0080_0000_0000u64,
            va == 0x4000_0000_0000u64 + pa,
            slot == (va >> 30) & 511u64;
    let leaf = table[slot as int];
    assert(leaf == slot * PAGE + 0x83);
    assert((leaf & 0x83u64) == 0x83
        && (leaf & 0x000f_ffff_c000_0000u64) | (va & 0x3fff_ffffu64) == pa) by (bit_vector)
        requires
            pa < 0x0080_0000_0000u64,
            va == 0x4000_0000_0000u64 + pa,
            leaf == pa / 0x4000_0000u64 * 0x4000_0000u64 + 0x83;
}

pub fn fill(table: &mut [u64; 512], max_addr: u64)
    ensures
        forall|i: int| 0 <= i < 512 ==> #[trigger] final(table)@[i] == pte(i, max_addr),
        forall|pa: u64| pa < LIMIT && pa / PAGE * PAGE < max_addr
            ==> #[trigger] translates(final(table)@, pa),
{
    let mut i = 0;
    while i < 512
        invariant
            i <= 512,
            forall|j: int| 0 <= j < i ==> #[trigger] table@[j] == pte(j, max_addr),
        decreases 512 - i,
    {
        let base = (i as u64) * PAGE;
        // Present, writable, huge. Low bits of a page base are clear.
        table[i] = if base < max_addr { base + 0x83 } else { 0 };
        i += 1;
    }
    assert forall|pa: u64| pa < LIMIT && pa / PAGE * PAGE < max_addr
        implies #[trigger] translates(table@, pa) by {
        walk(table@, max_addr, pa);
    }
}

} // verus!

#[cfg(test)]
#[path = "mapping_tests.rs"]
mod tests;
