//! Physical intervals are always half-open. Use physical addresses for
//! overlap tests even when the same bytes have two virtual aliases.
use crate::mapping::{self, PvhMemMapEntry, LIMIT, PAGING_DIRECT_MAP_OFFSET};
use crate::stacks::{KERNEL_PHYS_START, STACK_BOTTOM};
use vstd::prelude::*;

verus! {

pub const BASE: u64 = PAGING_DIRECT_MAP_OFFSET + KERNEL_PHYS_START;
pub const HEADER_SIZE: usize = 28;

pub struct Region {
    pub start: u64,
    pub len: u64,
}

impl Region {
    pub open spec fn end(&self) -> int { self.start + self.len }
}

pub open spec fn fits(initrd: &Region, limit: u64, span: usize) -> bool {
    &&& HEADER_SIZE <= initrd.len
    &&& initrd.end() <= limit <= LIMIT
    &&& 0 < span
    &&& KERNEL_PHYS_START + span <= limit
    &&& initrd.end() <= STACK_BOTTOM || KERNEL_PHYS_START + span <= initrd.start
}

pub open spec fn covered(map: Seq<PvhMemMapEntry>, initrd: &Region, limit: u64, span: usize) -> bool {
    &&& fits(initrd, limit, span)
    &&& exists|i: int| 0 <= i < map.len() && mapping::contains_ram(
        #[trigger] map[i], STACK_BOTTOM, (KERNEL_PHYS_START + span) as u64)
}

// Check first for the entire embedded ELF (including section headers),
// then for the PT_LOAD memory size, which can extend beyond the file.
pub fn fits_in_ram(map: &[PvhMemMapEntry], initrd: &Region, limit: u64, span: usize) -> (ok: bool)
    ensures ok == covered(map@, initrd, limit, span),
{
    if initrd.len < HEADER_SIZE as u64 || limit > LIMIT || initrd.start > limit
        || initrd.len > limit - initrd.start || span == 0
        || limit < KERNEL_PHYS_START || span as u64 > limit - KERNEL_PHYS_START {
        return false;
    }
    let end = KERNEL_PHYS_START + span as u64;
    if initrd.start + initrd.len > STACK_BOTTOM && initrd.start < end {
        return false;
    }
    mapping::usable(map, STACK_BOTTOM, end)
}

pub open spec fn valid_header(header: Seq<u8>, initrd: &Region) -> bool {
    let magic = crate::elf::dword(header, 0);
    let loader_end = crate::elf::dword(header, 8);
    let start = crate::elf::dword(header, 12);
    let end = crate::elf::dword(header, 16);
    magic == 0xf402_100f && 512 <= loader_end <= start < end <= initrd.len
}

// Read only the initrd header. On BIOS, a borrow of the whole initrd would
// also cover the loader's own writable statics.
pub fn bios_kernel(header: &[u8], initrd: &Region) -> (result: Option<Region>)
    requires header.len() == HEADER_SIZE, initrd.end() <= LIMIT,
    ensures
        result.is_some() == valid_header(header@, initrd),
        match result {
            None => true,
            Some(r) => initrd.start + HEADER_SIZE <= r.start && r.len > 0
                && r.end() <= initrd.end()
                && r.start == initrd.start + vstd::bytes::spec_u32_from_le_bytes(header@.subrange(12,16))
                && r.end() == initrd.start + vstd::bytes::spec_u32_from_le_bytes(header@.subrange(16,20)),
        },
{
    let magic = vstd::bytes::u32_from_le_bytes(&header[..4]);
    let loader_end = vstd::bytes::u32_from_le_bytes(&header[8..12]);
    let start = vstd::bytes::u32_from_le_bytes(&header[12..16]);
    let end = vstd::bytes::u32_from_le_bytes(&header[16..20]);
    if magic != 0xf402_100f || loader_end < 512 || start < loader_end
        || start >= end || end as u64 > initrd.len {
        return None;
    }
    Some(Region { start: initrd.start + start as u64, len: (end - start) as u64 })
}

// end is the high-water mark of the entire map, including reserved areas.
pub open spec fn mappable(map: Seq<PvhMemMapEntry>, phys: u64, end: u64) -> bool {
    &&& 0 < phys < mapping::PAGE && phys % 4096 == 0
    &&& 0 < end <= PAGING_DIRECT_MAP_OFFSET
    &&& forall|i:int| 0 <= i < map.len() ==> mapping::entry_end(#[trigger] map[i]) <= end
    &&& exists|i:int| 0 <= i < map.len() && mapping::entry_end(#[trigger] map[i]) == end
}

pub open spec fn cap(end: u64) -> u64 {
    if end <= LIMIT { end } else { LIMIT }
}

pub fn configure(map: &[PvhMemMapEntry], table: &mut [u64;512], phys: u64) -> (r: Option<(u64,u64)>)
    ensures
        forall|end:u64| #[trigger] mappable(map@, phys, end) ==> r == Some((cap(end), (phys + 3) as u64)),
        match r {
            None => true,
            Some((limit, pte)) => {
                &&& 0 < limit <= LIMIT
                &&& pte == phys + 3
                &&& 0 < phys < mapping::PAGE && phys % 4096 == 0
                &&& forall|i: int| 0 <= i < 512 ==> #[trigger] final(table)@[i] == mapping::pte(i, limit)
                &&& forall|pa: u64| pa < limit ==> #[trigger] mapping::translates(final(table)@, pa)
            },
        },
{
    if phys == 0 || phys >= mapping::PAGE || !phys.is_multiple_of(4096) {
        return None;
    }
    let end = mapping::memory_end(map)?;
    if end == 0 || end > PAGING_DIRECT_MAP_OFFSET { return None; }
    let limit = if end > LIMIT { LIMIT } else { end };
    mapping::fill(table, limit);
    Some((limit, mapping::root_entry(phys)))
}

} // verus!
