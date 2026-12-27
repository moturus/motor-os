//! Fixed early stacks. CPU 0 uses [STACK_BOTTOM, BSP_TOP), independent of
//! the AP table. APs index their own 16 KiB slots by logical CPU number.

use vstd::prelude::*;

verus! {

pub const MAX_CPUS: u8 = 64;
pub const STACK_BOTTOM: u64 = 0x00e8_0000;
pub const BSP_TOP: u64 = 0x00ec_0000;
pub const KERNEL_PHYS_START: u64 = 0x0100_0000;
pub const AP_STACK_SIZE: u64 = 16384;

pub open spec fn top(cpu: int, count: u8) -> int {
    if 1 <= cpu < count { BSP_TOP + cpu * AP_STACK_SIZE } else { 0 }
}

pub fn fill(tops: &mut [u64; MAX_CPUS as usize], count: u8)
    requires
        1 <= count <= MAX_CPUS,
    ensures
        STACK_BOTTOM < BSP_TOP < KERNEL_PHYS_START,
        STACK_BOTTOM % AP_STACK_SIZE == 0,
        BSP_TOP % AP_STACK_SIZE == 0,
        forall|i: int| 0 <= i < MAX_CPUS ==> #[trigger] final(tops)@[i] == top(i, count),
        forall|i: int| 1 <= i < count ==> {
            let end = #[trigger] final(tops)@[i];
            &&& end % AP_STACK_SIZE == 0
            &&& BSP_TOP <= end - AP_STACK_SIZE
            &&& end <= KERNEL_PHYS_START
        },
        forall|i: int, j: int| 1 <= i < j < count ==>
            #[trigger] final(tops)@[i] <= #[trigger] final(tops)@[j] - AP_STACK_SIZE,
{
    let mut i = 0;
    while i < MAX_CPUS as usize
        invariant
            i <= MAX_CPUS,
            forall|j: int| 0 <= j < i ==> #[trigger] tops@[j] == top(j, count),
        decreases MAX_CPUS - i,
    {
        tops[i] = if i > 0 && i < count as usize {
            BSP_TOP + (i as u64) * AP_STACK_SIZE
        } else {
            0
        };
        i += 1;
    }
}

} // verus!

#[cfg(test)]
#[path = "stacks_tests.rs"]
mod tests;
