extern crate std;
use super::*;

fn seal(bytes: &mut [u8], field: usize) {
    bytes[field] = 0;
    bytes[field] = 0u8.wrapping_sub(bytes.iter().copied().fold(0u8, u8::wrapping_add));
}

pub(crate) fn fixture(mem: &mut [u8], rsdp: usize, extended: bool) {
    let r = &mut mem[rsdp..rsdp + 36];
    r[..8].copy_from_slice(b"RSD PTR ");
    if extended {
        r[15] = 2;
        r[20..24].copy_from_slice(&36u32.to_le_bytes());
        r[24..32].copy_from_slice(&128u64.to_le_bytes());
    } else {
        r[16..20].copy_from_slice(&128u32.to_le_bytes());
    }
    seal(&mut r[..20], 8);
    if extended {
        seal(r, 32);
    }

    // The MADT is the second root entry. The first points to a different table.
    let len = if extended { 52usize } else { 44usize };
    let t = &mut mem[128..128 + len];
    t[..4].copy_from_slice(if extended { b"XSDT" } else { b"RSDT" });
    t[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    t[36] = 208;
    t[if extended { 44 } else { 40 }] = 240;
    seal(t, 9);
    mem[208..212].copy_from_slice(b"MCFG");

    let m = &mut mem[240..316];
    m[..4].copy_from_slice(b"APIC");
    m[4..8].copy_from_slice(&76u32.to_le_bytes());
    m[44..52].copy_from_slice(&[0, 8, 0, 1, 1, 0, 0, 0]);
    m[52..60].copy_from_slice(&[0, 8, 1, 2, 2, 0, 0, 0]); // Disabled, online-capable
    m[60..76].copy_from_slice(&[9, 16, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0]);
    seal(m, 9);
}

struct Memory<'a>(&'a [u8]);

impl ReadRam for Memory<'_> {
    fn bytes(&self, phys: u64, n: usize) -> &[u8] {
        &self.0[phys as usize..][..n]
    }
}

fn count(mem: &[u8], rsdp: u64) -> Option<u8> {
    application_processors(&Memory(mem), rsdp, mem.len() as u64)
}

#[test]
fn resolves_rsdt_and_xsdt_and_requires_complete_checksummed_tables() {
    for extended in [false, true] {
        let mut mem = [0u8; 316];
        fixture(&mut mem, 32, extended);
        assert_eq!(count(&mem, 32), Some(2));
        assert_eq!(count(&mem[..315], 32), None);
        assert_eq!(count(&mem, u64::MAX), None);
        for index in [32 + 8, 128 + 9, 240 + 9] {
            mem[index] ^= 1;
            assert_eq!(count(&mem, 32), None);
            mem[index] ^= 1;
        }
        if extended {
            // A 64-bit XSDT entry must not be truncated to its low dword.
            mem[128 + 48] = 1;
            seal(&mut mem[128..180], 9);
            assert_eq!(count(&mem, 32), None);
            mem[128 + 48] = 0;
            seal(&mut mem[128..180], 9);
            mem[32 + 32] ^= 1;
            assert_eq!(count(&mem, 32), None);
        }
    }
}

#[test]
fn bios_finds_the_rsdp_in_rom_or_the_ebda() {
    for addr in [0xf2000, 0x9fc40] {
        let mut mem = std::vec![0u8; 1 << 20];
        mem[0x40e..0x410].copy_from_slice(&0x9fc0u16.to_le_bytes());
        fixture(&mut mem, addr, false);
        assert_eq!(count(&mem, 0), Some(2));
    }
}

#[test]
fn rejects_disabled_bsp_duplicate_gap_and_oversized_x2apic_ids() {
    for id in [1u32, 3, 64, 256, u32::MAX] {
        let mut mem = [0u8; 316];
        fixture(&mut mem, 32, true);
        mem[240 + 60 + 4..240 + 60 + 8].copy_from_slice(&id.to_le_bytes());
        seal(&mut mem[240..], 9);
        assert_eq!(count(&mem, 32), None);
    }
    let mut mem = [0u8; 316];
    fixture(&mut mem, 32, true);
    mem[240 + 44 + 3] = 2; // IDs 0 and 2, missing 1
    seal(&mut mem[240..], 9);
    assert_eq!(count(&mem, 32), None);
    mem[240 + 44 + 3] = 1;
    mem[240 + 60 + 8] = 0;
    seal(&mut mem[240..], 9);
    assert_eq!(count(&mem, 32), None);
}

#[test]
fn accepts_64_cpus_and_skips_non_cpu_entries_but_rejects_bad_lengths() {
    let mut m = [0u8; 44 + 64 * 8 + 12];
    for i in 0..64 {
        let at = 44 + i * 8;
        m[at..at + 8].copy_from_slice(&[0, 8, i as u8, i as u8, 1, 0, 0, 0]);
    }
    let io = 44 + 64 * 8;
    m[io] = 1;
    m[io + 1] = 12;
    assert_eq!(cpu_count(&cpu_ids(&m).unwrap()), Some(64));
    for len in [0, 1, 13] {
        m[io + 1] = len;
        assert_eq!(cpu_ids(&m), None);
    }
}
