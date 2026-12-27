//! Relocate in place only after all read borrows of the ELF have ended.
use crate::image::{self, Image};
use crate::layout::BASE;
use vstd::prelude::*;

verus! {

#[repr(C)]
pub struct KernelBootupInfo {
    pub pvh_addr: u64,
    pub start_tsc: u64,
    pub max_ram_offset: u64,
    pub num_cpus: u32,
}

pub struct Handoff {
    pub entry: u64,
    pub info: KernelBootupInfo,
}

pub open spec fn initialized(file: Seq<u8>, desc: &Image) -> Seq<u8> {
    file.take(desc.file_len as int) + Seq::new((desc.mem_len - desc.file_len) as nat, |_: int| 0u8)
}

fn zero_tail(dst: &mut [u8], start: usize)
    requires start <= old(dst).len(),
    ensures
        final(dst).len() == old(dst).len(),
        final(dst)@ == old(dst)@.take(start as int)
            + Seq::new((old(dst).len() - start) as nat, |_: int| 0u8),
{
    let mut i = start;
    while i < dst.len()
        invariant
            start <= i <= dst.len() == old(dst).len(),
            forall|j:int| 0 <= j < start ==> #[trigger] dst@[j] == old(dst)@[j],
            forall|j:int| start <= j < i ==> #[trigger] dst@[j] == 0,
        decreases dst.len() - i,
    {
        dst[i] = 0;
        i += 1;
    }
    assert(dst@ =~= old(dst)@.take(start as int)
        + Seq::new((old(dst).len() - start) as nat, |_: int| 0u8));
}

// With PVH the file is already at the destination. On BIOS the initrd
// supplies a disjoint source. No mutable alias of an ELF slice is needed.
pub fn install(dst: &mut [u8], source: Option<&[u8]>, desc: &Image) -> (ok: bool)
    requires
        old(dst).len() == desc.mem_len,
        desc.file_len <= desc.mem_len,
        source matches Some(s) ==> s.len() == desc.file_len,
    ensures
        final(dst).len() == desc.mem_len,
        ({
            let file = match source { Some(s) => s@, None => old(dst)@ };
            let init = initialized(file, desc);
            &&& ok == desc.valid(init, BASE)
            &&& ok ==> final(dst)@ == desc.applied(init, BASE, desc.rela_count as nat)
        }),
{
    let ghost file = match source { Some(s) => s@, None => dst@ };
    if let Some(src) = source {
        dst[..desc.file_len].copy_from_slice(src);
    }
    assert(dst@.take(desc.file_len as int) =~= file.take(desc.file_len as int));
    zero_tail(dst, desc.file_len);
    assert(dst@ == initialized(file, desc));
    image::relocate(dst, desc, BASE)
}

pub fn handoff(desc: &Image, cpus: u8, pvh: u64, start: u64) -> (r: Handoff)
    requires
        1 <= cpus <= crate::stacks::MAX_CPUS, desc.entry < desc.file_len <= desc.mem_len,
        BASE + desc.mem_len <= u64::MAX,
    ensures
        r.entry == BASE + desc.entry,
        BASE <= r.entry < BASE + desc.mem_len,
        r.info.num_cpus == cpus,
        r.info.pvh_addr == pvh,
        r.info.start_tsc == start,
        r.info.max_ram_offset == desc.mem_len,
{
    Handoff {
        entry: BASE + desc.entry as u64,
        info: KernelBootupInfo {
            pvh_addr: pvh,
            start_tsc: start,
            max_ram_offset: desc.mem_len as u64,
            num_cpus: cpus as u32,
        },
    }
}

} // verus!
