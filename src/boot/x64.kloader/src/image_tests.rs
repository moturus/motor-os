use super::*;

const DESC: Image = Image {
    file_len: 56,
    mem_len: 64,
    entry: 0,
    rela_start: 8,
    rela_count: 2,
};

fn record(buf: &mut [u8], target: u64, info: u64, addend: u64) {
    buf[..8].copy_from_slice(&target.to_le_bytes());
    buf[8..16].copy_from_slice(&info.to_le_bytes());
    buf[16..24].copy_from_slice(&addend.to_le_bytes());
}

#[test]
fn relocates_at_both_table_edges_and_preserves_every_other_byte() {
    let base = 0x9122_3344_5566_7788_u64;
    let mut dst = [0u8; 64];
    record(&mut dst[8..], 56, 8, u64::MAX - base);
    record(&mut dst[32..], 0, 8, 8);
    let mut expected = dst;
    expected[..8].copy_from_slice(&(base + 8).to_le_bytes());
    expected[56..].fill(0xff);
    assert!(relocate(&mut dst, &DESC, base));
    assert_eq!(dst, expected);
}

#[test]
fn applies_repeated_targets_in_table_order() {
    let mut dst = [0u8; 64];
    record(&mut dst[8..], 56, 8, 2);
    record(&mut dst[32..], 56, 8, 1);
    assert!(relocate(&mut dst, &DESC, 41));
    assert_eq!(&dst[56..], &42u64.to_le_bytes());
}

#[test]
fn rejects_invalid_records_before_writing_them() {
    for (target, info, addend) in [
        (0, 7, 0),
        (0, 8, u64::MAX),
        (0, 8, 1 << 63),
        (1, 8, 0),
        (8, 8, 0),
        (48, 8, 0),
        (64, 8, 0),
        (u64::MAX - 7, 8, 0),
    ] {
        let mut dst = [0u8; 64];
        record(&mut dst[8..], target, info, addend);
        let before = dst;
        assert!(!relocate(&mut dst, &DESC, 1));
        assert_eq!(before, dst);
    }
}

#[test]
fn stops_before_an_overflowing_relocation() {
    let mut dst = [0u8; 64];
    record(&mut dst[8..], 0, 8, 0);
    record(&mut dst[32..], 56, 8, 1);
    let mut expected = dst;
    expected[..8].fill(0xff);
    assert!(!relocate(&mut dst, &DESC, u64::MAX));
    assert_eq!(dst, expected);
}
