// Only the BSP checks features. All vCPUs have the same feature set.
pub fn validate() {
    use core::arch::x86_64::__cpuid;
    let basic = __cpuid(1);
    let ext = __cpuid(0x8000_0001);
    let kvm = __cpuid(0x4000_0001);
    assert!(kloader::cpu::supported(
        basic.ecx, basic.edx, ext.edx, kvm.eax
    ));
    assert_eq!(x86::segmentation::cs().bits() & 3, 0);
}

pub fn apic_id_32() -> u32 {
    use x86::apic::ApicControl;
    let mut x2apic = x86::apic::x2apic::X2APIC::new();
    x2apic.attach();
    x2apic.id()
}
