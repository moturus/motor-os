//! ELF64 RELA processing for the kernel's fixed, single load segment.
//! Both boot paths supply the segment bytes in their final locations.
use vstd::prelude::*;

verus! {

// ELF64 r_info encodes a zero symbol index and R_X86_64_RELATIVE.
pub const RELATIVE: u64 = 8;

pub struct Image {
    pub file_len: usize,
    pub mem_len: usize,
    pub entry: usize,
    pub rela_start: usize,
    pub rela_count: usize,
}

pub open spec fn word(bytes: Seq<u8>, at: int) -> u64 {
    vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(at, at + 8))
}

#[inline]
pub(crate) fn read(bytes: &[u8], at: usize) -> (x: u64)
    requires at + 8 <= bytes.len(),
    ensures x == word(bytes@, at as int),
{
    vstd::bytes::u64_from_le_bytes(&bytes[at..at + 8])
}

#[inline]
pub(crate) fn write(bytes: &mut [u8], at: usize, value: u64)
    requires at + 8 <= old(bytes).len(),
    ensures
        final(bytes)@ == old(bytes)@.take(at as int)
            + vstd::bytes::spec_u64_to_le_bytes(value)
            + old(bytes)@.skip(at + 8),
        final(bytes).len() == old(bytes).len(),
        word(final(bytes)@, at as int) == value,
{
    // vstd exposes u64::from_le_bytes but lacks a spec for u64::to_le_bytes.
    let le = [
        (value & 0xff) as u8,
        ((value >> 8) & 0xff) as u8,
        ((value >> 16) & 0xff) as u8,
        ((value >> 24) & 0xff) as u8,
        ((value >> 32) & 0xff) as u8,
        ((value >> 40) & 0xff) as u8,
        ((value >> 48) & 0xff) as u8,
        ((value >> 56) & 0xff) as u8,
    ];
    proof {
        vstd::bytes::spec_u64_to_le_bytes_to_open(value);
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(le@ =~= vstd::bytes::spec_u64_to_le_bytes_open(value));
    }
    bytes[at..at + 8].copy_from_slice(&le);
}

impl Image {
    pub open spec fn end(&self) -> int {
        self.rela_start + 24 * self.rela_count
    }

    pub open spec fn valid_record(&self, input: Seq<u8>, base: u64, i: int) -> bool {
        let at = self.rela_start + 24 * i;
        let target = word(input, at);
        &&& word(input, at + 8) == RELATIVE
        &&& target % 8 == 0
        &&& target + 8 <= self.mem_len
        &&& (target + 8 <= self.rela_start || self.end() <= target)
        &&& word(input, at + 16) <= i64::MAX
        &&& base + word(input, at + 16) <= u64::MAX
    }

    pub open spec fn valid(&self, input: Seq<u8>, base: u64) -> bool {
        &&& self.end() <= self.file_len <= self.mem_len
        &&& forall|i: int| 0 <= i < self.rela_count ==> self.valid_record(input, base, i)
    }

    // Apply the first n records in ELF order. All reads use the *original*
    // table, even for an in-place boot. The last write wins for duplicates.
    pub open spec fn applied(&self, input: Seq<u8>, base: u64, n: nat) -> Seq<u8>
        decreases n,
    {
        if n == 0 {
            input
        } else {
            let at = self.rela_start + 24 * (n - 1);
            let target = word(input, at) as int;
            let value = base + word(input, at + 16);
            let prev = self.applied(input, base, (n - 1) as nat);
            prev.take(target) + vstd::bytes::spec_u64_to_le_bytes(value as u64) + prev.skip(target + 8)
        }
    }
}

// Errors are fatal for boot. Earlier valid records may already have been applied.
pub fn relocate(dst: &mut [u8], desc: &Image, base: u64) -> (ok: bool)
    requires old(dst).len() == desc.mem_len,
    ensures
        ok == desc.valid(old(dst)@, base),
        ok ==> final(dst)@ == desc.applied(old(dst)@, base, desc.rela_count as nat),
        final(dst).len() == desc.mem_len,
        desc.end() <= desc.mem_len ==> final(dst)@.subrange(desc.rela_start as int, desc.end())
            == old(dst)@.subrange(desc.rela_start as int, desc.end()),
{
    let Some(size) = desc.rela_count.checked_mul(24) else { return false };
    let Some(end) = desc.rela_start.checked_add(size) else { return false };
    if end > desc.file_len || desc.file_len > desc.mem_len {
        return false;
    }
    // The kernel linker emits only non-negative ELF64 signed addends.
    let max_addend = (u64::MAX - base).min(i64::MAX as u64);
    let ghost input = dst@;
    let mut i = 0;
    while i < desc.rela_count
        invariant
            i <= desc.rela_count,
            max_addend <= i64::MAX,
            base + max_addend <= u64::MAX,
            max_addend == i64::MAX || base + max_addend == u64::MAX,
            input == old(dst)@,
            input.len() == desc.mem_len,
            end == desc.end(),
            end <= desc.file_len <= desc.mem_len == dst.len(),
            dst@ == desc.applied(input, base, i as nat),
            forall|k: int| desc.rela_start <= k < end ==> #[trigger] dst@[k] == input[k],
            forall|j: int| 0 <= j < i ==> desc.valid_record(input, base, j),
        decreases desc.rela_count - i,
    {
        let at = desc.rela_start + 24 * i;
        assert forall|off: int| at <= off <= at + 16 implies
            #[trigger] word(dst@, off) == word(input, off) by {
            assert(dst@.subrange(off, off + 8) =~= input.subrange(off, off + 8));
        }
        let target = read(dst, at);
        let info = read(dst, at + 8);
        let addend = read(dst, at + 16);
        if info != RELATIVE || !target.is_multiple_of(8) || target > (dst.len() - 8) as u64
            || (target + 8 > desc.rela_start as u64 && target < end as u64)
            || addend > max_addend {
            assert(!desc.valid_record(input, base, i as int));
            return false;
        }
        write(dst, target as usize, base + addend);
        i += 1;
    }
    true
}

} // verus!

#[cfg(test)]
#[path = "image_tests.rs"]
mod tests;
