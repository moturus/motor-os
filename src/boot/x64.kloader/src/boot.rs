//! Boot sequencing. The platform implements physical memory access, page
//! table publication and x2APIC I/O. No ELF reference survives relocation.
use crate::layout::{self, Region, HEADER_SIZE};
use crate::loader::{self, Handoff};
use crate::mapping::{self, PvhMemMapEntry};
use crate::stacks::{self, KERNEL_PHYS_START};
use crate::{acpi, elf, mailbox};
use vstd::prelude::*;

verus! {

pub struct Inputs<'a> {
    pub map: &'a [PvhMemMapEntry],
    pub initrd: Region,
    pub pvh: u64,
    pub rsdp: u64,
    pub start: u64,
    pub embedded_len: usize,
}

pub struct Trampoline<'a> {
    pub code: &'a [u8],
    pub root: u64,
    pub ap_start: u64,
}

// Ghost snapshots. The input view models only bytes read from supplied
// firmware and images, with arbitrary contents elsewhere. Output records bytes at
// the end of the mutable borrow, before any CPU enters the kernel.
pub open spec fn region(ram: Seq<u8>, addr: u64, n: usize) -> Seq<u8> {
    Seq::new(n as nat, |i:int| ram[addr + i])
}

pub open spec fn mapped(leaves: Seq<u64>, addr: u64, n: usize) -> bool {
    &&& addr + n <= mapping::LIMIT
    &&& forall|pa: u64| addr <= pa < addr + n ==> #[trigger] mapping::translates(leaves, pa)
}

pub trait ReadRam {
    spec fn input(&self) -> Seq<u8>;
    spec fn leaves(&self) -> Seq<u64>;

    fn bytes(&self, phys: u64, n: usize) -> (s: &[u8])
        requires usize::BITS == 64, mapped(self.leaves(), phys, n),
        ensures s.len() == n, s@ == region(self.input(), phys, n);
}

pub trait Platform: ReadRam {
    spec fn loaded(&self) -> Seq<u8>;
    spec fn signals(&self) -> Seq<u8>;
    spec fn published(&self) -> Seq<u8>;

    fn activate(&mut self, slot: usize, root: u64, table: &[u64;512])
        requires slot == mapping::DIRECT_SLOT < 512, root % 4096 == 3, root < mapping::PAGE,
        ensures final(self).signals() == old(self).signals(), final(self).input() == old(self).input(), final(self).leaves() == table@;

    // src == 0 means the VMM placed the ELF directly at KERNEL_PHYS_START.
    fn buffers(&mut self, src: u64, filesz: usize, memsz: usize)
        -> (out: (&mut [u8], Option<&[u8]>))
        requires
            usize::BITS == 64, 0 < filesz <= memsz,
            mapped(old(self).leaves(), KERNEL_PHYS_START, memsz),
            src == 0 || (mapped(old(self).leaves(), src, filesz) &&
                (src + filesz <= stacks::STACK_BOTTOM || KERNEL_PHYS_START + memsz <= src)),
        ensures
            out.0.len() == memsz,
            out.0@ == region(old(self).input(), KERNEL_PHYS_START, memsz),
            match out.1 {
                None => src == 0,
                Some(s) => src != 0 && s.len() == filesz && s@ == region(old(self).input(), src, filesz),
            },
            final(self).loaded() == final(out.0)@,
            final(self).signals() == old(self).signals(),
            final(self).leaves() == old(self).leaves();

    fn publish(&mut self, page: &[u8;4096])
        ensures
            final(self).signals() == old(self).signals(), final(self).published() == page@,
            final(self).loaded() == old(self).loaded(), final(self).leaves() == old(self).leaves();

    fn signal(&mut self, id: u8)
        requires 1 <= id < stacks::MAX_CPUS, old(self).signals().len() == id - 1,
        ensures
            final(self).signals() == old(self).signals().push(id),
            final(self).published() == old(self).published(),
            final(self).loaded() == old(self).loaded(), final(self).leaves() == old(self).leaves();
}

pub open spec fn ready(page: Seq<u8>, ap: &Trampoline, entry: u64, count: u8) -> bool {
    &&& mailbox::valid(ap.code@, ap.root)
    &&& page.take(8) == ap.code@.take(8)
    &&& page.subrange(32, ap.code.len() as int) == ap.code@.skip(32)
    &&& crate::image::word(page, 8) == ap.root
    &&& crate::image::word(page, 16) == ap.ap_start
    &&& crate::image::word(page, 24) == entry
    &&& forall|i:int| 0 <= i < 64 ==> #[trigger] crate::image::word(page, mailbox::TABLE + 8*i)
        == stacks::top(i, count)
}

pub open spec fn sent(ids: Seq<u8>, count: int) -> bool {
    &&& ids.len() == count - 1
    &&& forall|i:int| 0 <= i < count - 1 ==> #[trigger] ids[i] == i + 1
}

fn start_aps<P: Platform>(hw: &mut P, ap: &Trampoline, entry: u64, count: u8) -> (ok: bool)
    requires
        layout::BASE <= entry < mapping::PAGING_DIRECT_MAP_OFFSET + mapping::LIMIT,
        1 < count <= stacks::MAX_CPUS,
        old(hw).signals().len() == 0,
    ensures
        ok == mailbox::valid(ap.code@, ap.root),
        ok ==> sent(final(hw).signals(), count as int) && ready(final(hw).published(), ap, entry, count),
        !ok ==> final(hw).signals().len() == 0,
        final(hw).loaded() == old(hw).loaded(), final(hw).leaves() == old(hw).leaves(),
{
    let mut tops = [0u64;64];
    stacks::fill(&mut tops, count);
    let mut page = [0u8;4096];
    if !mailbox::prepare(&mut page, ap.code, ap.root, ap.ap_start, entry, &tops) {
        return false;
    }
    assert forall|i:int| 0 <= i < 64 implies #[trigger] crate::image::word(page@, mailbox::TABLE + 8*i)
        == stacks::top(i, count) by { assert(tops@[i] == stacks::top(i, count)); }
    assert(ready(page@, ap, entry, count));
    hw.publish(&page);
    let mut id = 1u8;
    while id < count
        invariant
            1 <= id <= count <= stacks::MAX_CPUS, sent(hw.signals(), id as int),
            ready(hw.published(), ap, entry, count),
            hw.loaded() == old(hw).loaded(), hw.leaves() == old(hw).leaves(),
        decreases count - id,
    {
        hw.signal(id);
        id += 1;
    }
    true
}

// Select the embedded ELF or the range named by the BIOS initrd header.
pub open spec fn selected(ram: Seq<u8>, inputs: &Inputs, addr: u64, n: usize) -> bool {
    let magic = vstd::bytes::spec_u32_from_le_bytes(region(ram, KERNEL_PHYS_START, 4));
    let rd = inputs.initrd.start;
    if magic == 0x464c_457f {
        addr == KERNEL_PHYS_START && n == inputs.embedded_len
    } else {
        let header = region(ram, rd, HEADER_SIZE);
        &&& layout::valid_header(header, &inputs.initrd)
        &&& addr == rd + elf::dword(header, 12)
        &&& addr + n == rd + elf::dword(header, 16)
        &&& rd + HEADER_SIZE <= addr < addr + n <= inputs.initrd.end()
    }
}

pub open spec fn installed(ram: Seq<u8>, inputs: &Inputs, h: &Handoff,
    out: Seq<u8>, addr: u64, n: usize, desc: crate::image::Image) -> bool {
    let file = region(ram, addr, n);
    let init = loader::initialized(file, &desc);
    &&& selected(ram, inputs, addr, n)
    &&& exists|idx: int| elf::supported(file, desc, idx)
    &&& desc.valid(init, layout::BASE)
    &&& out == desc.applied(init, layout::BASE, desc.rela_count as nat)
    &&& h.entry == layout::BASE + desc.entry
    &&& h.info.max_ram_offset == desc.mem_len
}

// A witness describes the input alone. This is a sufficient condition
// for reaching the handoff, independent of any execution of the loader.
pub ghost struct Plan {
    pub end: u64,
    pub count: u8,
    pub address: u64,
    pub length: usize,
    pub image: crate::image::Image,
    pub section: int,
}

pub open spec fn supported(ram: Seq<u8>, inputs: &Inputs, phys: u64, ap: &Trampoline, p: Plan) -> bool {
    let limit = layout::cap(p.end);
    let file = region(ram, p.address, p.length);
    &&& usize::BITS == 64 && inputs.embedded_len >= 4
    &&& layout::mappable(inputs.map@, phys, p.end)
    &&& layout::covered(inputs.map@, &inputs.initrd, limit, inputs.embedded_len)
    &&& acpi::discoverable(ram, limit, inputs.rsdp, p.count)
    &&& selected(ram, inputs, p.address, p.length)
    &&& elf::supported(file, p.image, p.section)
    &&& layout::covered(inputs.map@, &inputs.initrd, limit, p.image.mem_len)
    &&& p.image.valid(loader::initialized(file, &p.image), layout::BASE)
    &&& p.count > 1 ==> mailbox::valid(ap.code@, ap.root)
}

/// Run once on the BSP, before any AP executes.
///
/// # Safety
/// The caller must supply the actual PVH inputs, reserved loader memory
/// and a machine implementing the documented physical views and I/O.
/// Firmware addresses are trusted to refer to stable, readable regions.
pub unsafe fn boot<P: Platform>(hw: &mut P, inputs: &Inputs, phys: u64, ap: &Trampoline)
    -> (r: Option<Handoff>)
    requires old(hw).signals().len() == 0,
    ensures
        (exists|p: Plan| #[trigger] supported(old(hw).input(), inputs, phys, ap, p)) ==> r.is_some(),
        r.is_none() ==> final(hw).signals().len() == 0,
        r matches Some(h) ==> {
            &&& h.info.pvh_addr == inputs.pvh
            &&& h.info.start_tsc == inputs.start
            &&& 1 <= h.info.num_cpus <= stacks::MAX_CPUS
            &&& sent(final(hw).signals(), h.info.num_cpus as int)
            &&& h.info.num_cpus > 1 ==> ready(final(hw).published(), ap, h.entry, h.info.num_cpus as u8)
            &&& layout::BASE <= h.entry < layout::BASE + h.info.max_ram_offset
            &&& KERNEL_PHYS_START + h.info.max_ram_offset <= mapping::LIMIT
            &&& inputs.initrd.end() <= stacks::STACK_BOTTOM
                || KERNEL_PHYS_START + h.info.max_ram_offset <= inputs.initrd.start
            &&& exists|i:int| 0 <= i < inputs.map.len() && mapping::contains_ram(
                #[trigger] inputs.map@[i], stacks::STACK_BOTTOM,
                (KERNEL_PHYS_START + h.info.max_ram_offset) as u64)
            &&& exists|limit:u64| KERNEL_PHYS_START + h.info.max_ram_offset <= limit <= mapping::LIMIT
                && #[trigger] acpi::counted(old(hw).input(), limit,
                    inputs.rsdp, h.info.num_cpus as u8)
                && (forall|pa:u64| pa < limit ==> #[trigger] mapping::translates(final(hw).leaves(), pa))
            &&& exists|addr:u64, n:usize, desc:crate::image::Image| #[trigger] installed(
                    old(hw).input(), inputs, &h, final(hw).loaded(), addr, n, desc)
        },
{
    let ghost ram = old(hw).input();
    let ghost good = exists|p:Plan| #[trigger] supported(ram, inputs, phys, ap, p);
    let ghost plan = choose|p:Plan| #[trigger] supported(ram, inputs, phys, ap, p);
    assert(good ==> supported(ram, inputs, phys, ap, plan));
    if usize::BITS != 64 || inputs.embedded_len < 4 { return None; }
    let mut table = [0u64;512];
    let (limit, root) = layout::configure(inputs.map, &mut table, phys)?;
    assert(good ==> limit == layout::cap(plan.end));
    let rd = &inputs.initrd;
    if !layout::fits_in_ram(inputs.map, rd, limit, inputs.embedded_len) {
        return None;
    }
    hw.activate(mapping::DIRECT_SLOT, root, &table);
    let cpus = acpi::application_processors(hw, inputs.rsdp, limit)?;
    assert(good ==> cpus == plan.count);
    let magic = hw.bytes(KERNEL_PHYS_START, 4);
    let (addr, n, src) = if vstd::bytes::u32_from_le_bytes(magic) == 0x464c_457f {
        (KERNEL_PHYS_START, inputs.embedded_len, 0u64)
    } else {
        let header = hw.bytes(rd.start, HEADER_SIZE);
        let file = layout::bios_kernel(header, rd)?;
        (file.start, file.len as usize, file.start)
    };
    assert(selected(ram, inputs, addr, n));
    assert(good ==> addr == plan.address && n == plan.length);
    let desc = elf::parse(hw.bytes(addr, n))?;
    proof {
        if good {
            let file = region(ram, addr, n);
            let i = choose|i:int| elf::supported(file, desc, i);
            elf::unique(file, desc, i, plan.image, plan.section);
        }
    }
    if !layout::fits_in_ram(inputs.map, rd, limit, desc.mem_len) { return None; }
    {
        let (dst, source) = hw.buffers(src, desc.file_len, desc.mem_len);
        let ghost file = match source { Some(s) => s@, None => dst@ };
        assert(file.take(desc.file_len as int) =~= region(ram, addr, n).take(desc.file_len as int));
        if !loader::install(dst, source, &desc) { return None; }
    }
    let h = loader::handoff(&desc, cpus, inputs.pvh, inputs.start);
    if cpus > 1 && !start_aps(hw, ap, h.entry, cpus) {
        return None;
    }
    assert(installed(ram, inputs, &h, hw.loaded(), addr, n, desc));
    assert(acpi::counted(old(hw).input(), limit, inputs.rsdp, h.info.num_cpus as u8));
    Some(h)
}

} // verus!
