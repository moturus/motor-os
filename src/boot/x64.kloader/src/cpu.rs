use vstd::prelude::*;

verus! {

// CPUID.1, CPUID.80000001 and KVM's paravirtual clock features.
// OSXSAVE is not set until enable_sse() writes CR4.
pub fn supported(ecx: u32, edx: u32, ext: u32, kvm: u32) -> (ok: bool)
    ensures ok == (
        ((ecx >> 21) & 1) == 1 && ((ecx >> 24) & 1) == 1
        && ((ecx >> 26) & 1) == 1 && ((ecx >> 28) & 1) == 1
        && ((edx >> 4) & 1) == 1 && ((edx >> 5) & 1) == 1
        && ((ext >> 20) & 1) == 1 && ((ext >> 26) & 1) == 1 && ((ext >> 27) & 1) == 1
        && ((kvm >> 3) & 1) == 1 && ((kvm >> 24) & 1) == 1),
{
    let cpu = 0x1520_0000u32; // x2APIC, deadline, XSAVE, AVX
    let basic = 0x30u32; // TSC, MSR
    let extended = 0x0c10_0000u32; // NX, 1 GiB pages, RDTSCP
    let clock = 0x0100_0008u32; // CLOCKSOURCE2, stable bit
    let ok = ecx & cpu == cpu && edx & basic == basic
        && ext & extended == extended && kvm & clock == clock;
    assert(ok == (
        ((ecx >> 21) & 1) == 1 && ((ecx >> 24) & 1) == 1
        && ((ecx >> 26) & 1) == 1 && ((ecx >> 28) & 1) == 1
        && ((edx >> 4) & 1) == 1 && ((edx >> 5) & 1) == 1
        && ((ext >> 20) & 1) == 1 && ((ext >> 26) & 1) == 1 && ((ext >> 27) & 1) == 1
        && ((kvm >> 3) & 1) == 1 && ((kvm >> 24) & 1) == 1)) by (bit_vector)
        requires ok == (
            ecx & 0x15200000 == 0x15200000 && edx & 0x30 == 0x30
            && ext & 0xc100000 == 0xc100000 && kvm & 0x1000008 == 0x1000008);
    ok
}

} // verus!

#[test]
fn deadline_is_in_ecx_even_when_edx_has_fxsr() {
    let features = u32::MAX;
    let missing = features ^ (1 << 24);
    assert!(!supported(missing, features, features, features));
    assert!(supported(features, missing, features, features));
    assert!(!supported(
        features,
        features,
        features ^ (1 << 20),
        features
    ));
    assert!(!supported(features, features, features, missing));
}
