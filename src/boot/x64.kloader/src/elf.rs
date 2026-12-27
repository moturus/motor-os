//! Accept just the ELF64 layout emitted by the Motor kernel linker script.
//! The only load segment begins at file offset and virtual address zero.
use crate::image::{self, Image};
use vstd::prelude::*;

verus! {

pub open spec fn half(s: Seq<u8>, at: int) -> u16 {
    vstd::bytes::spec_u16_from_le_bytes(s.subrange(at, at + 2))
}

pub open spec fn dword(s: Seq<u8>, at: int) -> u32 {
    vstd::bytes::spec_u32_from_le_bytes(s.subrange(at, at + 4))
}

#[inline]
fn read16(s: &[u8], at: usize) -> (value: u16)
    requires at + 2 <= s.len(),
    ensures value == half(s@, at as int),
{
    vstd::bytes::u16_from_le_bytes(&s[at..at + 2])
}

#[inline]
fn read32(s: &[u8], at: usize) -> (value: u32)
    requires at + 4 <= s.len(),
    ensures value == dword(s@, at as int),
{
    vstd::bytes::u32_from_le_bytes(&s[at..at + 4])
}

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;
pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1;

pub open spec fn header(s: Seq<u8>, image: &Image) -> bool {
    let ph = image::word(s, 32) as int;
    &&& s.len() >= 64
    &&& image::word(s, 0) == 0x0001_0102_464c_457f
    &&& (half(s, 16) == ET_EXEC || half(s, 16) == ET_DYN)
    &&& half(s, 18) == EM_X86_64 && dword(s, 20) == 1
    &&& half(s, 52) == 64 && half(s, 54) == 56 && half(s, 56) == 1
    &&& ph + 56 <= s.len()
    &&& dword(s, ph) == PT_LOAD && dword(s, ph + 4) & PF_X != 0
    &&& image::word(s, ph + 8) == 0 && image::word(s, ph + 16) == 0
    &&& image.file_len == image::word(s, ph + 32)
    &&& image.mem_len == image::word(s, ph + 40)
    &&& image.entry == image::word(s, 24)
    &&& half(s, 58) == 64
    &&& half(s, 60) != 0 || image::word(s, 40) == 0
    &&& image::word(s, 40) + 64 * half(s, 60) <= s.len()
}

pub const SHT_RELA: u32 = 4;
pub const SHT_REL: u32 = 9;
pub const SHT_RELR: u32 = 19;
pub const SHF_ALLOC: u64 = 2;

pub open spec fn section(s: Seq<u8>, index: int, chosen: int, start: int, count: int) -> bool {
    let at = image::word(s, 40) + 64 * index;
    let ty = dword(s, at + 4);
    let loaded = image::word(s, at + 8) & SHF_ALLOC != 0;
    &&& loaded ==> ty != SHT_REL && ty != SHT_RELR
    &&& (loaded && ty == SHT_RELA) <==> index == chosen
    &&& index == chosen ==> {
        &&& image::word(s, at + 16) == start
        &&& image::word(s, at + 24) == start
        &&& image::word(s, at + 32) == count * 24
        &&& image::word(s, at + 56) == 24
    }
}

// Every allocated relocation section is the selected ELF64 RELA table.
// The section index equal to n denotes absence.
pub open spec fn sections(s: Seq<u8>, n: int, chosen: int, start: int, count: int) -> bool {
    &&& 0 <= chosen <= n
    &&& chosen == n ==> start == 0 && count == 0
    &&& forall|j: int| 0 <= j < n ==> section(s, j, chosen, start, count)
}

pub open spec fn supported(s: Seq<u8>, image: Image, idx: int) -> bool {
    &&& usize::BITS == 64
    &&& header(s, &image)
    &&& 0 < image.file_len <= s.len()
    &&& image.file_len <= image.mem_len
    &&& image.entry < image.file_len
    &&& image.end() <= image.file_len
    &&& sections(s, half(s, 60) as int, idx, image.rela_start as int, image.rela_count as int)
}

pub proof fn unique(s: Seq<u8>, a: Image, i: int, b: Image, j: int)
    requires supported(s, a, i), supported(s, b, j),
    ensures a == b,
{
    // If either image selects a table, both must select that same header.
    // Otherwise both use the empty table at the end-of-scan sentinel.
    let k = if i < j { i } else { j };
    if k < half(s, 60) {
        assert(section(s, k, i, a.rela_start as int, a.rela_count as int));
        assert(section(s, k, j, b.rela_start as int, b.rela_count as int));
    }
    assert(i == j);
}

pub fn parse(bytes: &[u8]) -> (result: Option<Image>)
    ensures
        result.is_none() ==> !exists|img: Image, idx: int| supported(bytes@, img, idx),
        result matches Some(image) ==> {
            &&& usize::BITS == 64
            &&& 0 < image.file_len <= bytes.len()
            &&& image.file_len <= image.mem_len
            &&& image.entry < image.file_len
            &&& image.end() <= image.file_len
            &&& header(bytes@, &image)
            &&& exists|idx: int| supported(bytes@, image, idx)
        },
{
    // ELF magic, 64-bit, little-endian, current version, System V ABI.
    if usize::BITS != 64 || bytes.len() < 64 || image::read(bytes, 0) != 0x0001_0102_464c_457f {
        return None;
    }
    let kind = read16(bytes, 16);
    if (kind != ET_EXEC && kind != ET_DYN) || read16(bytes, 18) != EM_X86_64
        || read32(bytes, 20) != 1
        || read16(bytes, 52) != 64 || read16(bytes, 54) != 56 || read16(bytes, 56) != 1
        || read16(bytes, 58) != 64 {
        return None;
    }
    let ph = image::read(bytes, 32) as usize;
    if ph > bytes.len() - 56 || read32(bytes, ph) != PT_LOAD
        || read32(bytes, ph + 4) & PF_X == 0
        || image::read(bytes, ph + 8) != 0 || image::read(bytes, ph + 16) != 0 {
        return None;
    }
    let file_len = image::read(bytes, ph + 32) as usize;
    let mem_len = image::read(bytes, ph + 40) as usize;
    let entry = image::read(bytes, 24) as usize;
    if entry >= file_len || file_len > mem_len || file_len > bytes.len() {
        return None;
    }
    let sh = image::read(bytes, 40) as usize;
    let n = read16(bytes, 60) as usize;
    if sh > bytes.len() || n * 64 > bytes.len() - sh || (n == 0 && sh != 0) {
        return None;
    }

    let mut rela_start = 0;
    let mut rela_count = 0;
    // Until we find the table, chosen tracks the end of the scanned prefix.
    let mut chosen = 0;
    let mut i = 0;
    while i < n
        invariant
            i <= n,
            usize::BITS == 64,
            sh == image::word(bytes@, 40),
            n == half(bytes@, 60),
            file_len == image::word(bytes@, image::word(bytes@, 32) + 32),
            sh + 64 * n <= bytes.len(),
            rela_start + 24 * rela_count <= file_len,
            sections(bytes@, i as int, chosen as int, rela_start as int, rela_count as int),
        decreases n - i,
    {
        let at = sh + 64 * i;
        let ty = read32(bytes, at + 4);
        let ghost prior = (chosen as int, rela_start as int, rela_count as int);
        let loaded = image::read(bytes, at + 8) & SHF_ALLOC != 0;
        // An acceptable file must agree with both sections, even on error paths.
        assert forall|d: Image, idx: int| #[trigger] supported(bytes@, d, idx) implies {
            &&& section(bytes@, i as int, idx, d.rela_start as int, d.rela_count as int)
            &&& chosen < i ==>
                section(bytes@, chosen as int, idx, d.rela_start as int, d.rela_count as int)
        } by {}
        if loaded && (ty == SHT_REL || ty == SHT_RELR) {
            return None;
        }
        if loaded && ty == SHT_RELA {
            if chosen != i {
                assert(section(bytes@, chosen as int, prior.0, prior.1, prior.2));
                return None;
            }
            let off = image::read(bytes, at + 24) as usize;
            let size = image::read(bytes, at + 32) as usize;
            if off > file_len || size > file_len - off || !size.is_multiple_of(24)
                || image::read(bytes, at + 16) != off as u64 || image::read(bytes, at + 56) != 24 {
                return None;
            }
            rela_start = off;
            rela_count = size / 24;
        } else if chosen == i {
            chosen += 1;
        }
        assert(section(bytes@, i as int, chosen as int, rela_start as int, rela_count as int));
        assert forall|j: int| 0 <= j < i + 1 implies
            section(bytes@, j, chosen as int, rela_start as int, rela_count as int) by {
            if j < i {
                assert(section(bytes@, j, prior.0, prior.1, prior.2));
            }
        }
        i += 1;
    }
    let image = Image { file_len, mem_len, entry, rela_start, rela_count };
    assert(supported(bytes@, image, chosen as int));
    assert(exists|idx: int| supported(bytes@, image, idx));
    Some(image)
}

} // verus!

#[cfg(test)]
#[path = "elf_tests.rs"]
pub(crate) mod tests;
