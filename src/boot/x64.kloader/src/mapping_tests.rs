use super::*;

fn entry(addr: u64, size: u64, entry_type: u32) -> PvhMemMapEntry {
    PvhMemMapEntry {
        addr,
        size,
        entry_type,
        reserved: 0,
    }
}

#[test]
fn highest_end_includes_reserved_entries_and_never_wraps() {
    assert_eq!(memory_end(&[]), Some(0));
    let map = [entry(200, 50, 2), entry(100, 50, 1)];
    assert_eq!(memory_end(&map), Some(250));
    assert_eq!(memory_end(&[entry(u64::MAX - 7, 7, 1)]), Some(u64::MAX));
    assert_eq!(memory_end(&[entry(u64::MAX - 7, 8, 1)]), None);
}

#[test]
fn require_one_usable_entry_for_the_whole_range() {
    let map = [entry(0, 100, 2), entry(100, 100, 1), entry(200, 100, 1)];
    assert!(usable(&map, 100, 200));
    assert!(!usable(&map, 0, 100));
    assert!(!usable(&map, 99, 101));
    assert!(!usable(&map, 199, 201));
    assert!(!usable(&map, 101, 101));
    assert!(!usable(&map, 102, 101));
    assert!(!usable(&[entry(1, u64::MAX, 1)], 1, 2));
}

#[test]
fn direct_map_encodes_huge_pages_only_up_to_the_rounded_limit() {
    assert_eq!(PAGING_DIRECT_MAP_OFFSET, 1 << 46);
    assert_eq!(DIRECT_SLOT, 128);
    assert_eq!(root_entry((1 << 30) - 4096), 0x3fff_f003);

    let mut table = [u64::MAX; 512];
    for end in [0, 1, 1 << 30, (1 << 30) + 1, 1 << 39, u64::MAX] {
        fill(&mut table, end);
        for (i, &pte) in table.iter().enumerate() {
            let addr = (i as u64) << 30;
            assert_eq!(pte, if addr < end { addr | 0x83 } else { 0 });
        }
    }
}
