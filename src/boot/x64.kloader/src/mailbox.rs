//! Build the SIPI page consumed by bootup_ap.s. The AP jumps over three
//! little-endian words, then indexes the stack table by its initial APIC ID.
use crate::image;
use vstd::prelude::*;

verus! {

pub const PAGE: u8 = 0x0c;
pub const TABLE: usize = 0x800;

fn write_words(bytes: &mut [u8], words: &[u64])
    requires old(bytes).len() == words.len() * 8,
    ensures
        final(bytes).len() == words.len() * 8,
        forall|j: int| 0 <= j < words.len() ==> #[trigger] image::word(final(bytes)@, 8 * j) == words@[j],
{
    let mut i = 0;
    while i < words.len()
        invariant
            i <= words.len(), bytes.len() == words.len() * 8,
            forall|j: int| 0 <= j < i ==> #[trigger] image::word(bytes@, 8 * j) == words@[j],
        decreases words.len() - i,
    {
        let ghost before = bytes@;
        image::write(bytes, 8 * i, words[i]);
        assert forall|j: int| 0 <= j < i implies #[trigger] image::word(bytes@, 8 * j) == words@[j] by {
            assert(image::word(before, 8 * j) == words@[j]);
            assert(bytes@.subrange(8 * j, 8 * j + 8) =~= before.subrange(8 * j, 8 * j + 8));
        }
        i += 1;
    }
}

// CR3 is loaded into EDI in 16-bit mode. The short JMP skips the header.
pub open spec fn valid(code: Seq<u8>, root: u64) -> bool {
    &&& 32 < code.len() <= TABLE
    &&& code[0] == 0xeb && code[1] == 30
    &&& 0 < root <= u32::MAX && root % 4096 == 0
}

/// Fill the reserved page before any INIT/SIPI. Leave unused bytes untouched.
pub fn prepare(page: &mut [u8; 4096], code: &[u8], root: u64, ap_start: u64,
               entry: u64, tops: &[u64; 64]) -> (ok: bool)
    ensures
        ok == valid(code@, root),
        !ok ==> final(page)@ == old(page)@,
        ok ==> {
            let out = final(page)@;
            &&& out.take(8) == code@.take(8)
            &&& image::word(out, 8) == root
            &&& image::word(out, 16) == ap_start
            &&& image::word(out, 24) == entry
            &&& out.subrange(32, code.len() as int) == code@.skip(32)
            &&& out.subrange(code.len() as int, TABLE as int)
                == old(page)@.subrange(code.len() as int, TABLE as int)
            &&& forall|j: int| 0 <= j < 64
                ==> #[trigger] image::word(out, TABLE + 8 * j) == tops@[j]
            &&& out.skip(TABLE + 512) == old(page)@.skip(TABLE + 512)
        },
{
    if code.len() <= 32 || code.len() > TABLE || code[0] != 0xeb || code[1] != 30
        || root == 0 || root > u32::MAX as u64 || !root.is_multiple_of(4096) {
        return false;
    }
    page[..code.len()].copy_from_slice(code);
    let fields = [root, ap_start, entry];
    write_words(&mut page[8..32], &fields);
    let ghost header = page@.subrange(8, 32);
    write_words(&mut page[TABLE..TABLE + 512], tops);
    assert forall|i: int| 0 <= i < 3 implies #[trigger] fields@[i] == image::word(header, 8 * i) by {}
    assert(page@.take(8) =~= code@.take(8));
    assert(header.subrange(0, 8) =~= page@.subrange(8, 16));
    assert(header.subrange(8, 16) =~= page@.subrange(16, 24));
    assert(header.subrange(16, 24) =~= page@.subrange(24, 32));
    assert(page@.subrange(32, code.len() as int) =~= code@.skip(32));
    assert(page@.subrange(code.len() as int, TABLE as int)
                =~= old(page)@.subrange(code.len() as int, TABLE as int));
    assert(page@.skip(TABLE + 512) =~= old(page)@.skip(TABLE + 512));
    let ghost data = page@.subrange(TABLE as int, TABLE + 512);
    assert forall|j: int| 0 <= j < 64 implies #[trigger] image::word(page@, TABLE + 8 * j) == tops@[j] by {
        assert(image::word(data, 8 * j) == tops@[j]);
        assert(data.subrange(8 * j, 8 * j + 8) =~= page@.subrange(TABLE + 8 * j, TABLE + 8 * j + 8));
    }
    true
}

} // verus!

#[cfg(test)]
#[path = "mailbox_tests.rs"]
mod tests;
