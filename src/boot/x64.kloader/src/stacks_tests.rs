use super::*;

#[test]
fn every_supported_cpu_count_has_exactly_one_stack_per_ap() {
    assert_eq!(MAX_CPUS, 64);
    assert_eq!(BSP_TOP - STACK_BOTTOM, 256 * 1024);
    assert_eq!(KERNEL_PHYS_START, 16 * 1024 * 1024);
    for count in 1..=MAX_CPUS {
        let mut tops = [u64::MAX; 64];
        fill(&mut tops, count);
        assert_eq!(tops[0], 0);
        let mut base = BSP_TOP;
        for &end in &tops[1..count as usize] {
            assert_eq!(end - base, 16 * 1024);
            assert_eq!(end & 0x3fff, 0);
            assert!(end <= KERNEL_PHYS_START);
            base = end;
        }
        assert!(tops[count as usize..].iter().all(|&end| end == 0));
    }
}
