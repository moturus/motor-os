use super::*;
use crate::image::relocate;

// Header, one PT_LOAD, 16 bytes of code, one RELA record, three section
// headers. The last eight bytes in memory lie beyond the segment's file data.
pub(crate) fn fixture() -> [u8; 352] {
    let mut b = [0u8; 352];
    b[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\0");
    b[16] = 3;
    b[18] = 62;
    b[20] = 1;
    b[24] = 120;
    b[32] = 64;
    b[40] = 160;
    b[52..62].copy_from_slice(&[64, 0, 56, 0, 1, 0, 64, 0, 3, 0]);
    b[64] = 1;
    b[68] = 7;
    b[96] = 160;
    b[104] = 168;
    b[136] = 160;
    b[144] = 8;
    b[152] = 120;
    let section = &mut b[224..288];
    section[4] = 4;
    section[8] = 2;
    section[16] = 136;
    section[24] = 136;
    section[32] = 24;
    section[56] = 24;
    b
}

#[test]
fn reads_the_load_segment_and_rela_from_the_file_before_zeroing_bss() {
    let mut bytes = fixture();
    let image = parse(&bytes).unwrap();
    assert_eq!(
        (image.entry, image.file_len, image.mem_len),
        (120, 160, 168)
    );
    assert_eq!((image.rela_start, image.rela_count), (136, 1));
    let memory = &mut bytes[..image.mem_len];
    memory[image.file_len..].fill(0);
    assert!(relocate(memory, &image, 0x1000));
    assert_eq!(&memory[160..], &0x1078u64.to_le_bytes());
}

#[test]
fn requires_complete_elf64_headers_and_a_single_executable_segment() {
    let b = fixture();
    for len in 0..b.len() {
        assert!(parse(&b[..len]).is_none());
    }
    for (offset, value) in [
        (4, 1),
        (5, 2),
        (18, 3),
        (24, 160),
        (56, 2),
        (64, 2),
        (68, 6),
        (72, 8),
        (80, 8),
        (104, 159),
    ] {
        let mut bytes = b;
        bytes[offset] = value;
        assert!(parse(&bytes).is_none(), "offset {offset}");
    }
    for offset in [32, 40, 224 + 24, 224 + 32] {
        let mut bytes = b;
        bytes[offset..offset + 8].fill(0xff);
        assert!(parse(&bytes).is_none());
    }
}

#[test]
fn uses_only_one_allocated_rela_table_of_complete_records() {
    let mut bytes = fixture();
    bytes[16] = 2;
    bytes.copy_within(224..288, 288);
    assert!(parse(&bytes).is_none());
    bytes[288 + 8] = 0;
    assert_eq!(parse(&bytes).unwrap().rela_count, 1);
    bytes[224 + 8] = 0;
    assert_eq!(parse(&bytes).unwrap().rela_count, 0);
    for (offset, value) in [(4, 9), (4, 19), (16, 0), (32, 23), (32, 48), (56, 16)] {
        let mut bytes = fixture();
        bytes[224 + offset] = value;
        assert!(parse(&bytes).is_none());
    }
}
