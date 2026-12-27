//! Read only the ACPI tables needed to start the other vCPUs. Firmware
//! supplies readable, stable regions in the direct map during discovery.
use crate::{mapping, ReadRam};
use vstd::prelude::*;

verus! {

const SDT_HEADER: usize = 36;
const MADT_HEADER: usize = 44;
const MAX_CPUS: usize = 64;

spec fn dword(b: Seq<u8>, i: int) -> u32 {
    vstd::bytes::spec_u32_from_le_bytes(b.subrange(i, i + 4))
}

#[inline]
fn read32(b: &[u8], i: usize) -> (x: u32)
    requires i + 4 <= b.len(),
    ensures x == dword(b@, i as int),
{
    vstd::bytes::u32_from_le_bytes(&b[i..i + 4])
}

spec fn sum(bytes: Seq<u8>, n: nat) -> u8
    recommends n <= bytes.len(),
    decreases n,
{
    if n == 0 { 0 } else { sum(bytes, (n - 1) as nat).wrapping_add(bytes[n - 1]) }
}

fn checksum(bytes: &[u8]) -> (ok: bool)
    ensures ok == (sum(bytes@, bytes@.len()) == 0),
{
    let mut total = 0u8;
    let mut i = 0;
    while i < bytes.len()
        invariant i <= bytes.len(), total == sum(bytes@, i as nat),
        decreases bytes.len() - i,
    {
        total = total.wrapping_add(bytes[i]);
        i += 1;
    }
    total == 0
}

// Interpret MADT records in order. Ignore unknown records and disabled
// processors, but reject duplicates or an enabled ID outside our stack slots.
spec fn census(m: Seq<u8>, at: int, seen: Seq<bool>) -> Option<Seq<bool>>
    decreases m.len() - at,
{
    if at == m.len() {
        Some(seen)
    } else if at < 0 || at + 2 > m.len() {
        None
    } else {
        let len = m[at + 1] as int;
        let kind = m[at];
        if len < 2 || at + len > m.len() || (kind == 0 && len < 8) || (kind == 9 && len < 16) {
            None
        } else if (kind == 0 && m[at + 4] & 1 == 1) || (kind == 9 && m[at + 8] & 1 == 1) {
            let id = if kind == 0 { m[at + 3] as int } else { dword(m, at + 4) as int };
            if id >= seen.len() || seen[id] { None }
            else { census(m, at + len, seen.update(id, true)) }
        } else {
            census(m, at + len, seen)
        }
    }
}

spec fn enabled(m: Seq<u8>) -> Option<Seq<bool>> {
    census(m, MADT_HEADER as int, Seq::new(MAX_CPUS as nat, |i: int| false))
}

fn cpu_ids(m: &[u8]) -> (ids: Option<[bool; MAX_CPUS]>)
    requires m.len() >= MADT_HEADER,
    ensures match ids {
        Some(a) => enabled(m@) == Some(a@),
        None => enabled(m@) == None,
    },
{
    let mut at = MADT_HEADER;
    let mut seen = [false; MAX_CPUS];
    assert(seen@ =~= Seq::new(MAX_CPUS as nat, |i: int| false));
    while at < m.len()
        invariant at <= m.len(), census(m@, at as int, seen@) == enabled(m@),
        decreases m.len() - at,
    {
        if m.len() - at < 2 {
            return None;
        }
        let len = m[at + 1] as usize;
        let kind = m[at];
        if len < 2 || len > m.len() - at || (kind == 0 && len < 8) || (kind == 9 && len < 16) {
            return None;
        }
        // Processor Local APIC (0) and Processor Local x2APIC (9).
        // Only the Enabled bit in the flags fields denotes an active CPU.
        if (kind == 0 && m[at + 4] & 1 == 1) || (kind == 9 && m[at + 8] & 1 == 1) {
            let id = if kind == 0 { m[at + 3] as usize } else { read32(m, at + 4) as usize };
            if id >= MAX_CPUS || seen[id] {
                return None;
            }
            seen[id] = true;
        }
        at += len;
    }
    Some(seen)
}

spec fn dense(ids: Seq<bool>, n: u8) -> bool {
    &&& 1 <= n <= MAX_CPUS
    &&& forall|i: int| 0 <= i < MAX_CPUS ==> ids[i] == (i < n)
}

fn cpu_count(ids: &[bool; MAX_CPUS]) -> (result: Option<u8>)
    ensures
        result matches Some(n) ==> 1 <= n <= MAX_CPUS,
        forall|n: u8| result == Some(n) <==> #[trigger] dense(ids@, n),
{
    let mut i = 0;
    while i < MAX_CPUS && ids[i]
        invariant i <= MAX_CPUS, forall|j: int| 0 <= j < i ==> ids@[j],
        decreases MAX_CPUS - i,
    {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let count = i;
    while i < MAX_CPUS
        invariant
            1 <= count <= i <= MAX_CPUS,
            count == MAX_CPUS || !ids@[count as int],
            forall|j: int| 0 <= j < i ==> ids@[j] == (j < count),
        decreases MAX_CPUS - i,
    {
        if ids[i] {
            return None;
        }
        i += 1;
    }
    assert forall|n: u8| dense(ids@, n) implies n == count by {
        if n < count { assert(ids@[n as int]); }
    }
    Some(count as u8)
}

// Little-endian signatures.
const RSDP: u64 = 0x2052_5450_2044_5352; // "RSD PTR "
const RSDT: u32 = 0x5444_5352;
const XSDT: u32 = 0x5444_5358;
const APIC: u32 = 0x4349_5041;

// The BIOS search windows and all references from valid firmware tables
// must be readable. The mapped high-water mark alone does not imply this.
struct Firmware<'a, P: ReadRam> {
    hw: &'a P,
    end: u64,
}

spec fn valid_table(b: Seq<u8>, signature: u32) -> bool {
    &&& b.len() >= SDT_HEADER
    &&& dword(b, 0) == signature
    &&& dword(b, 4) == b.len()
    &&& sum(b, b.len()) == 0
}

spec fn qword(b: Seq<u8>, i: int) -> u64 {
    vstd::bytes::spec_u64_from_le_bytes(b.subrange(i, i + 8))
}

// The RSDP selects a 32-bit RSDT or a 64-bit XSDT. Check both checksums
// before using the extension, and prefer a nonzero XSDT if one is supplied.
spec fn selected(ram: Seq<u8>, end: u64, p: u64, addr: u64, ext: bool) -> bool {
    let old = crate::boot::region(ram, p, 20);
    let new = crate::boot::region(ram, p, 36);
    let len = dword(new, 20) as usize;
    &&& p + 20 <= end && qword(old, 0) == RSDP && sum(old, 20) == 0
    &&& old[15] != 0 ==> len >= 36 && p + len <= end
        && sum(crate::boot::region(ram, p, len), len as nat) == 0
    &&& ext == (old[15] != 0 && qword(new, 24) != 0)
    &&& addr != 0 && addr == if ext { qword(new, 24) } else { dword(old, 16) as u64 }
}

spec fn from_rsdp(ram: Seq<u8>, end: u64, rsdp: u64, addr: u64, ext: bool) -> bool {
    if rsdp != 0 {
        selected(ram, end, rsdp, addr, ext)
    } else {
        exists|p: u64| p % 16 == 0 && (0xe0000 <= p < 0x100000 || 0x80000 <= p < 0xa0000)
            && selected(ram, end, p, addr, ext)
    }
}

spec fn links_to(ram: Seq<u8>, end: u64, rsdp: u64, addr: u64, ext: bool,
                 len: usize, i: usize, ptr: u64) -> bool {
    let root = crate::boot::region(ram, addr, len);
    let width = if ext { 8int } else { 4int };
    &&& from_rsdp(ram, end, rsdp, addr, ext)
    &&& addr + len <= end && valid_table(root, if ext { XSDT } else { RSDT })
    &&& SDT_HEADER <= i && i + width <= len && (i - SDT_HEADER) % width == 0
    &&& ptr == if ext { qword(root, i as int) } else { dword(root, i as int) as u64 }
}

spec fn reachable(ram: Seq<u8>, end: u64, rsdp: u64, ptr: u64) -> bool {
    exists|addr: u64, ext: bool, len: usize, i: usize|
        links_to(ram, end, rsdp, addr, ext, len, i, ptr)
}

spec fn supported_end(end: u64) -> bool {
    usize::BITS == 64 && end <= mapping::LIMIT
}

spec fn table_at(ram: Seq<u8>, end: u64, addr: u64, sig: u32, len: usize) -> bool {
    addr + len <= end && valid_table(crate::boot::region(ram, addr, len), sig)
}

// Include the first byte checked by the BIOS signature prefilter.
spec fn candidate(ram: Seq<u8>, end: u64, p: u64) -> bool {
    &&& p % 16 == 0 && crate::boot::region(ram, p, 20)[0] == 0x52
    &&& exists|addr: u64, ext: bool| selected(ram, end, p, addr, ext)
}

spec fn searchable(ram: Seq<u8>, end: u64, rsdp: u64) -> bool {
    if rsdp != 0 {
        exists|addr: u64, ext: bool| selected(ram, end, rsdp, addr, ext)
    } else {
        let ebda = vstd::bytes::spec_u16_from_le_bytes(crate::boot::region(ram, 0x40e, 2)) * 16;
        &&& end >= 0x100000
        &&& exists|p: u64| candidate(ram, end, p) && (0xe0000 <= p < 0x100000 ||
            if 0x80000 <= ebda <= 0x9fc00 { ebda <= p < ebda + 1024 }
            else { 0x80000 <= p < 0xa0000 })
    }
}

// A witness from the selected RSDT or XSDT to its first MADT.
#[allow(dead_code)] // A ghost witness, never instantiated at runtime.
ghost struct Route {
    root: u64,
    xsdt: bool,
    size: usize,
    at: usize,
    madt: u64,
    len: usize,
}

spec fn non_apic(ram: Seq<u8>, end: u64, root: Seq<u8>, ext: bool, i: usize) -> bool {
    let ptr = if ext { qword(root, i as int) } else { dword(root, i as int) as u64 };
    ptr + 8 <= end && dword(crate::boot::region(ram, ptr, 8), 0) != APIC
}

spec fn route(ram: Seq<u8>, end: u64, rsdp: u64, p: Route) -> bool {
    let root = crate::boot::region(ram, p.root, p.size);
    let width = if p.xsdt { 8int } else { 4int };
    &&& searchable(ram, end, rsdp)
    &&& forall|a: u64, x: bool| #[trigger] from_rsdp(ram, end, rsdp, a, x) ==> a == p.root && x == p.xsdt
    &&& links_to(ram, end, rsdp, p.root, p.xsdt, p.size, p.at, p.madt)
    &&& (p.size - SDT_HEADER) % width == 0
    &&& forall|i: usize| SDT_HEADER <= i < p.at && (i - SDT_HEADER) % width == 0
        ==> #[trigger] non_apic(ram, end, root, p.xsdt, i)
    &&& p.len >= MADT_HEADER && table_at(ram, end, p.madt, APIC, p.len)
}

// A sufficient input condition for success. For a legacy search, require a
// valid RSDP in a scanned window and agreement among all valid RSDPs in
// the BIOS and extended data areas. Entries before the selected MADT must
// point to non-APIC tables. All conditions refer to the initial RAM image.
pub closed spec fn discoverable(ram: Seq<u8>, end: u64, rsdp: u64, n: u8) -> bool {
    exists|p: Route| #[trigger] route(ram, end, rsdp, p) && counted_table(ram, end, p.madt, p.len, n)
}

impl<P: ReadRam> Firmware<'_, P> {
    spec fn wf(&self) -> bool {
        forall|pa: u64| pa < self.end ==> #[trigger] mapping::translates(self.hw.leaves(), pa)
    }

    fn region(&self, addr: u64, n: usize) -> (r: Option<&[u8]>)
        requires self.wf(),
        ensures r matches Some(s) ==> s.len() == n && addr + n <= self.end
            && s@ == crate::boot::region(self.hw.input(), addr, n),
            r.is_some() <==> supported_end(self.end) && addr + n <= self.end,
    {
        if usize::BITS != 64 || self.end > mapping::LIMIT
            || addr > self.end || n as u64 > self.end - addr {
            return None;
        }
        Some(self.hw.bytes(addr, n))
    }

    fn table(&self, addr: u64, signature: u32) -> (r: Option<&[u8]>)
        requires self.wf(),
        ensures r matches Some(s) ==> valid_table(s@, signature) && addr + s.len() <= self.end
            && s@ == crate::boot::region(self.hw.input(), addr, s.len())
            && dword(crate::boot::region(self.hw.input(), addr, 8), 0) == signature,
            forall|len: usize| supported_end(self.end)
                && #[trigger] table_at(self.hw.input(), self.end, addr, signature, len)
                ==> (r matches Some(b) && b.len() == len),
    {
        let ghost ram = self.hw.input();
        assert forall|n: usize| #[trigger] table_at(ram, self.end, addr, signature, n) implies
            SDT_HEADER <= n && addr + n <= self.end
                && dword(crate::boot::region(ram, addr, 8), 0) == signature
                && dword(crate::boot::region(ram, addr, 8), 4) == n by {
            let h = crate::boot::region(ram, addr, 8);
            let b = crate::boot::region(ram, addr, n);
            assert(h.subrange(0, 4) =~= b.subrange(0, 4));
            assert(h.subrange(4, 8) =~= b.subrange(4, 8));
        }
        let header = self.region(addr, 8)?;
        if read32(header, 0) != signature {
            return None;
        }
        let len = read32(header, 4) as usize;
        if len < SDT_HEADER {
            return None;
        }
        let bytes = self.region(addr, len)?;
        assert(header@.subrange(0, 4) =~= bytes@.subrange(0, 4));
        assert(header@.subrange(4, 8) =~= bytes@.subrange(4, 8));
        if checksum(bytes) { Some(bytes) } else { None }
    }

    fn root(&self, addr: u64) -> (r: Option<(u64, bool)>)
        requires self.wf(),
        ensures r matches Some((ptr, ext)) ==> selected(self.hw.input(), self.end, addr, ptr, ext),
            supported_end(self.end) && (exists|ptr: u64, ext: bool| selected(self.hw.input(), self.end, addr, ptr, ext))
                ==> r.is_some(),
    {
        let short = self.region(addr, 20)?;
        if vstd::bytes::u64_from_le_bytes(&short[0..8]) != RSDP || !checksum(short) {
            return None;
        }
        if short[15] != 0 {
            let extended = self.region(addr, 36)?;
            let len = read32(extended, 20) as usize;
            if len < 36 || !checksum(self.region(addr, len)?) {
                return None;
            }
            let xsdt = vstd::bytes::u64_from_le_bytes(&extended[24..32]);
            if xsdt != 0 {
                return Some((xsdt, true));
            }
        }
        let rsdt = read32(short, 16);
        if rsdt != 0 { Some((rsdt as u64, false)) } else { None }
    }

    fn scan(&self, start: u64, size: usize) -> (r: Option<(u64, bool)>)
        requires self.wf(), start % 16 == 0, size % 16 == 0,
            (0x80000 <= start && start + size <= 0xa0000) || (0xe0000 <= start && start + size <= 0x100000),
        ensures r matches Some((addr, ext)) ==> from_rsdp(self.hw.input(), self.end, 0, addr, ext),
            forall|p: u64| supported_end(self.end) && start + size <= self.end && start <= p < start + size
                && #[trigger] candidate(self.hw.input(), self.end, p) ==> r.is_some(),
    {
        let area = self.region(start, size)?;
        let mut i = 0;
        while i < size
            invariant self.wf(), i <= size, area.len() == size, start + size <= self.end,
                (start + i) % 16 == 0, i % 16 == 0, size % 16 == 0, supported_end(self.end),
                area@ == crate::boot::region(self.hw.input(), start, size),
                forall|p: u64| start <= p < start + i ==> !#[trigger] candidate(self.hw.input(), self.end, p),
                (0x80000 <= start && start + size <= 0xa0000) || (0xe0000 <= start && start + size <= 0x100000),
            decreases size - i,
        {
            if size - i < 16 {
                return None;
            }
            let ghost head = crate::boot::region(self.hw.input(), (start + i) as u64, 20);
            assert(area@.subrange(i as int, i + 8) =~= head.subrange(0, 8));
            if area[i] == 0x52 && vstd::bytes::u64_from_le_bytes(&area[i..i + 8]) == RSDP {
                if let Some(root) = self.root(start + i as u64) {
                    return Some(root);
                }
            }
            assert(!candidate(self.hw.input(), self.end, (start + i) as u64));
            i += 16;
        }
        None
    }

    fn bios_root(&self) -> (r: Option<(u64, bool)>)
        requires self.wf(),
        ensures r matches Some((addr, ext)) ==> from_rsdp(self.hw.input(), self.end, 0, addr, ext),
            supported_end(self.end) && searchable(self.hw.input(), self.end, 0) ==> r.is_some(),
    {
        if let Some(root) = self.scan(0xe0000, 0x20000) {
            return Some(root);
        }
        let ebda = vstd::bytes::u16_from_le_bytes(self.region(0x40e, 2)?) as u64 * 16;
        if (0x80000..=0x9fc00).contains(&ebda) {
            self.scan(ebda, 1024)
        } else {
            self.scan(0x80000, 0x20000)
        }
    }

    fn madt(&self, rsdp: u64) -> (r: Option<(u64, &[u8])>)
        requires self.wf(),
        ensures r matches Some((addr, m)) ==> valid_table(m@, APIC)
            && m.len() >= MADT_HEADER && addr + m.len() <= self.end
            && m@ == crate::boot::region(self.hw.input(), addr, m.len()) && reachable(self.hw.input(), self.end, rsdp, addr),
            forall|p: Route| supported_end(self.end) && #[trigger] route(self.hw.input(), self.end, rsdp, p)
                ==> (r matches Some((a, m)) && a == p.madt && m.len() == p.len),
    {
        let ghost ram = self.hw.input();
        let (addr, extended) = if rsdp == 0 { self.bios_root()? } else { self.root(rsdp)? };
        assert forall|p: Route| #[trigger] route(ram, self.end, rsdp, p) implies
            addr == p.root && extended == p.xsdt
            && table_at(ram, self.end, addr, if extended { XSDT } else { RSDT }, p.size) by {}
        let root = self.table(addr, if extended { XSDT } else { RSDT })?;
        let width = if extended { 8usize } else { 4usize };
        if !(root.len() - SDT_HEADER).is_multiple_of(width) {
            return None;
        }
        let mut i = SDT_HEADER;
        while i < root.len()
            invariant
                self.wf(),
                SDT_HEADER <= i <= root.len(), width == (if extended { 8usize } else { 4usize }),
                (root.len() - i) % (width as int) == 0, (i - SDT_HEADER) % (width as int) == 0,
                ram == self.hw.input(),
                forall|p: Route| supported_end(self.end) && #[trigger] route(ram, self.end, rsdp, p)
                    ==> addr == p.root && extended == p.xsdt && root.len() == p.size && i <= p.at,
                from_rsdp(self.hw.input(), self.end, rsdp, addr, extended),
                valid_table(root@, if extended { XSDT } else { RSDT }),
                root@ == crate::boot::region(self.hw.input(), addr, root.len()), addr + root.len() <= self.end,
            decreases root.len() - i,
        {
            let ptr = if extended {
                vstd::bytes::u64_from_le_bytes(&root[i..i + 8])
            } else {
                read32(root, i) as u64
            };
            assert forall|p: Route| supported_end(self.end) && #[trigger] route(ram, self.end, rsdp, p) implies
                if i == p.at { ptr == p.madt }
                else { dword(crate::boot::region(ram, ptr, 8), 0) != APIC } by {
                if i < p.at { assert(non_apic(ram, self.end, root@, extended, i)); }
            }
            if let Some(m) = self.table(ptr, APIC) {
                if m.len() >= MADT_HEADER {
                    assert(links_to(self.hw.input(), self.end, rsdp, addr, extended, root.len(), i, ptr));
                    return Some((ptr, m));
                }
            }
            i += width;
        }
        None
    }
}

spec fn counted_table(ram: Seq<u8>, end: u64, addr: u64, len: usize, count: u8) -> bool {
    let m = crate::boot::region(ram, addr, len);
    &&& addr + len <= end
    &&& len >= MADT_HEADER
    &&& valid_table(m, APIC)
    &&& enabled(m) matches Some(ids) && dense(ids, count)
}

pub closed spec fn counted(ram: Seq<u8>, end: u64, rsdp: u64, count: u8) -> bool {
    exists|addr: u64, len: usize| counted_table(ram, end, addr, len, count) && reachable(ram, end, rsdp, addr)
}

// Includes the BSP. The only accepted set of enabled IDs is 0..count.
pub fn application_processors<P: ReadRam>(hw: &P, rsdp: u64, mapped_end: u64) -> (r: Option<u8>)
    requires forall|pa: u64| pa < mapped_end ==> #[trigger] mapping::translates(hw.leaves(), pa),
    ensures
        r matches Some(n) ==> 1 <= n <= 64 && counted(hw.input(), mapped_end, rsdp, n),
        forall|n: u8| usize::BITS == 64 && mapped_end <= mapping::LIMIT
            && #[trigger] discoverable(hw.input(), mapped_end, rsdp, n) ==> r == Some(n),
{
    let firmware = Firmware { hw, end: mapped_end };
    let (_addr, m) = firmware.madt(rsdp)?;
    let ids = cpu_ids(m)?;
    let count = cpu_count(&ids)?;
    assert(dense(ids@, count));
    assert(counted_table(hw.input(), mapped_end, _addr, m.len(), count));
    Some(count)
}

} // verus!

#[cfg(test)]
#[path = "acpi_tests.rs"]
pub(crate) mod tests;
