//! Bare-metal implementation of the verified loader's memory and APIC interface.
use crate::util::full_fence;
use core::{ptr, slice};
use kloader::{
    layout::BASE, mailbox, mapping::PAGING_DIRECT_MAP_OFFSET, stacks::BSP_TOP, Platform, ReadRam,
    Trampoline,
};
use x86::apic::{x2apic::X2APIC, ApicControl, ApicId};

#[repr(C, align(4096))]
struct Table([u64; 512]);

#[no_mangle]
pub static BOOTUP_STACK_START: u32 = BSP_TOP as u32;
#[no_mangle]
static mut L4_TABLE: Table = Table([0; 512]);
#[no_mangle]
static mut L3_TABLE: Table = Table([0; 512]);
static mut DIRECT: Table = Table([0; 512]);

const AP_CODE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/bootup_ap"));
const _: () = assert!(AP_CODE.len() > 32 && AP_CODE.len() <= mailbox::TABLE);

// Called exactly once on the BSP. The direct L3 page is exclusively ours
// until activate() publishes its physical address in the L4.
pub unsafe fn setup(inputs: &kloader::Inputs) -> Option<kloader::loader::Handoff> {
    let mut apic = X2APIC::new();
    apic.attach();
    assert!(apic.bsp() && apic.id() == 0);
    let table = ptr::addr_of_mut!(DIRECT);
    let (root, _) = x86_64::registers::control::Cr3::read();
    let ap = Trampoline {
        code: AP_CODE,
        root: root.start_address().as_u64(),
        ap_start: crate::ap_start as *const () as u64,
    };
    unsafe { kloader::boot(&mut Machine(apic), inputs, table as u64, &ap) }
}

struct Machine(X2APIC);

impl ReadRam for Machine {
    fn bytes(&self, phys: u64, n: usize) -> &[u8] {
        // The trusted input regions are mapped, initialized and stable.
        unsafe { slice::from_raw_parts((PAGING_DIRECT_MAP_OFFSET + phys) as *const u8, n) }
    }
}

impl Platform for Machine {
    fn activate(&mut self, slot: usize, root: u64, table: &[u64; 512]) {
        unsafe { ptr::addr_of_mut!(DIRECT.0).write(*table) };
        // No other CPU is active. Avoid borrowing the entire live L4.
        unsafe { ptr::addr_of_mut!(L4_TABLE.0[slot]).write_volatile(root) };
        full_fence();
    }

    fn buffers(&mut self, src: u64, filesz: usize, memsz: usize) -> (&mut [u8], Option<&[u8]>) {
        // VM RAM starts initialized. The checked ranges are disjoint.
        let source = if src == 0 {
            None
        } else {
            Some(self.bytes(src, filesz))
        };
        (
            unsafe { slice::from_raw_parts_mut(BASE as *mut u8, memsz) },
            source,
        )
    }

    fn publish(&mut self, page: &[u8; 4096]) {
        // No AP can access its reserved SIPI page before the first startup IPI.
        let dest = ((mailbox::PAGE as usize) << 12) as *mut u8;
        unsafe {
            ptr::copy_nonoverlapping(page.as_ptr(), dest, page.len());
            // Order the stores before the x2APIC WRMSRs.
            core::arch::asm!("mfence", "lfence", options(nostack, preserves_flags));
        }
    }

    fn signal(&mut self, id: u8) {
        let cpu = ApicId::X2Apic(id as u32);
        unsafe { self.0.ipi_init(cpu) };
        for _ in 0..10_000 {
            core::hint::spin_loop();
        }
        unsafe { self.0.ipi_startup(cpu, mailbox::PAGE) };
    }
}
