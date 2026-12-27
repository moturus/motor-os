//! Exercise the actual driver with small disjoint windows of physical RAM.
use crate::layout::{self, Region, BASE};
use crate::mapping::{PvhMemMapEntry, LIMIT};
use crate::stacks::{KERNEL_PHYS_START, STACK_BOTTOM};
use crate::{acpi, boot, elf, Inputs, Platform, ReadRam, Trampoline};

const RD: u64 = 0x10_0000;
const RAM_END: u64 = 64 << 20;
const MAP: [PvhMemMapEntry; 1] = [PvhMemMapEntry {
    addr: RD,
    size: RAM_END - RD,
    entry_type: 1,
    reserved: 0,
}];
const AP: Trampoline = Trampoline {
    code: include_bytes!(concat!(env!("OUT_DIR"), "/bootup_ap")),
    root: 4096,
    ap_start: 0x1234,
};

struct Machine {
    acpi: [u8; 316],
    initrd: [u8; 864],
    target: [u8; 352],
    active: bool,
    published: bool,
    signaled: bool,
}

impl Machine {
    fn new(in_place: bool) -> Self {
        let mut hw = Self {
            acpi: [0; 316],
            initrd: [0; 864],
            target: [0; 352],
            active: false,
            published: false,
            signaled: false,
        };
        acpi::tests::fixture(&mut hw.acpi, 32, true);
        let mut file = elf::tests::fixture();
        // Enlarge the BSS to include nonzero section headers.
        file[104..112].copy_from_slice(&320u64.to_le_bytes());
        if in_place {
            hw.target = file;
        } else {
            hw.initrd[..4].copy_from_slice(&0xf402_100fu32.to_le_bytes());
            hw.initrd[8..12].copy_from_slice(&512u32.to_le_bytes());
            hw.initrd[12..16].copy_from_slice(&512u32.to_le_bytes());
            hw.initrd[16..20].copy_from_slice(&864u32.to_le_bytes());
            hw.initrd[512..].copy_from_slice(&file);
            hw.target[160..].fill(0xa5);
        }
        hw
    }
}

impl ReadRam for Machine {
    fn bytes(&self, phys: u64, n: usize) -> &[u8] {
        assert!(self.active);
        match phys {
            KERNEL_PHYS_START => &self.target[..n],
            RD => &self.initrd[..n],
            x if x == RD + 512 => &self.initrd[512..512 + n],
            x => &self.acpi[x as usize..x as usize + n],
        }
    }
}

impl Platform for Machine {
    fn activate(&mut self, slot: usize, root: u64, table: &[u64; 512]) {
        assert!(!self.active);
        assert_eq!((slot, root, table[0]), (128, 0x2003, 0x83));
        assert!(table[1..].iter().all(|&x| x == 0));
        self.active = true;
    }

    fn buffers(&mut self, src: u64, filesz: usize, memsz: usize) -> (&mut [u8], Option<&[u8]>) {
        assert!(self.active);
        let file = if src != 0 {
            assert_eq!(src, RD + 512);
            Some(&self.initrd[512..512 + filesz])
        } else {
            None
        };
        (&mut self.target[..memsz], file)
    }

    fn publish(&mut self, page: &[u8; 4096]) {
        assert!(!self.published);
        assert_eq!(&page[24..32], &(BASE + 120).to_le_bytes());
        assert_eq!(&self.target[160..168], &(BASE + 120).to_le_bytes());
        assert!(self.target[168..320].iter().all(|&b| b == 0));
        self.published = true;
    }

    fn signal(&mut self, id: u8) {
        assert!(self.published && !self.signaled);
        assert_eq!(id, 1);
        self.signaled = true;
    }
}

fn inputs() -> Inputs<'static> {
    Inputs {
        map: &MAP,
        initrd: Region {
            start: RD,
            len: 864,
        },
        pvh: 0x2000,
        rsdp: 32,
        start: 123,
        embedded_len: 352,
    }
}

#[test]
fn publishes_only_after_bss_and_relocation_on_both_paths() {
    for inplace in [false, true] {
        let mut hw = Machine::new(inplace);
        let h = unsafe { boot(&mut hw, &inputs(), 8192, &AP) }.unwrap();
        assert!(hw.signaled);
        assert_eq!(h.entry, BASE + 120);
        assert_eq!((h.info.pvh_addr, h.info.start_tsc), (0x2000, 123));
        assert_eq!((h.info.num_cpus, h.info.max_ram_offset), (2, 320));
    }
}

#[test]
fn failed_boot_never_signals_an_ap() {
    let mut hw = Machine::new(true);
    hw.target[144] = 0; // unsupported relocation
    assert!(unsafe { boot(&mut hw, &inputs(), 8192, &AP) }.is_none());
    assert!(!hw.published && !hw.signaled);
    let mut hw = Machine::new(false);
    hw.initrd[16..20].copy_from_slice(&865u32.to_le_bytes()); // one byte past initrd
    assert!(unsafe { boot(&mut hw, &inputs(), 8192, &AP) }.is_none());
    assert!(!hw.published && !hw.signaled);
}

#[test]
fn memory_extent_and_stack_boundaries_are_half_open() {
    let mut rd = Region {
        start: STACK_BOTTOM - 512,
        len: 512,
    };
    assert!(layout::fits_in_ram(&MAP, &rd, RAM_END, 256));
    rd.len += 1;
    assert!(!layout::fits_in_ram(&MAP, &rd, RAM_END, 256));
    rd.start = KERNEL_PHYS_START + 256;
    assert!(layout::fits_in_ram(&MAP, &rd, RAM_END, 256));
    assert!(!layout::fits_in_ram(&MAP, &rd, RAM_END, 257));
    rd.len = u64::MAX;
    assert!(!layout::fits_in_ram(&MAP, &rd, LIMIT, 256));
}
