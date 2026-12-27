use super::*;

const STUB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/bootup_ap"));

#[test]
fn assembled_ap_uses_the_same_addresses() {
    // Check the actual NASM output for changes to this interface. The 16-bit
    // stub reads CR3, the 64-bit stub obtains RSP, RSI and the Rust call target.
    assert_eq!(PAGE, 0x0c);
    assert_eq!(TABLE, 0x800);
    assert_eq!(&STUB[..2], &[0xeb, 30]);
    assert_eq!(&STUB[8..32], &[0; 24]);
    let has = |op: &[u8]| STUB[32..].windows(op.len()).any(|w| w == op);
    assert!(has(&[0x66, 0x8b, 0x3e, 8, 0xc0, 0x0f, 0x22, 0xdf]));
    assert!(has(&[0x48, 0x8b, 0x24, 0xdd, 0, 0xc8, 0, 0]));
    assert!(has(&[0x48, 0x8b, 0x34, 0x25, 24, 0xc0, 0, 0]));
    assert!(has(&[0xff, 0x14, 0x25, 16, 0xc0, 0, 0]));
}

#[test]
fn only_header_code_and_stack_slots_change() {
    let mut page = [0xa5; 4096];
    let root = 0xffff_f000u64;
    let ap_start = 0x1234_5678;
    let entry = 0x4000_0100_abcd;
    let tops = core::array::from_fn(|i| (i as u64) * 0x0102_0304_0506_0708);
    let mut expected = page;
    expected[..STUB.len()].copy_from_slice(STUB);
    for (i, word) in [root, ap_start, entry].into_iter().enumerate() {
        expected[8 + i * 8..16 + i * 8].copy_from_slice(&word.to_le_bytes());
    }
    for (slot, top) in expected[TABLE..]
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(tops)
    {
        slot.copy_from_slice(&top.to_le_bytes());
    }
    assert!(prepare(&mut page, STUB, root, ap_start, entry, &tops));
    assert_eq!(page, expected);
}

#[test]
fn reject_bad_headers_and_cr3_before_writing() {
    let mut page = [0xcc; 4096];
    let mut code = [0x90; TABLE + 1];
    code[..2].copy_from_slice(&[0xeb, 30]);
    let mut rejected = |code: &[u8], root| {
        assert!(!prepare(&mut page, code, root, 1, 2, &[0; 64]));
        assert_eq!(page, [0xcc; 4096]);
    };
    rejected(&[], 4096);
    rejected(&code[..32], 4096);
    rejected(&code, 4096);
    rejected(&[0xeb; 64], 4096);
    rejected(STUB, 0);
    rejected(STUB, 4097);
    rejected(STUB, 1 << 32);
    assert!(prepare(&mut page, &code[..TABLE], 4096, 1, 2, &[0; 64]));
}
