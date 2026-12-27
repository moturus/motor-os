use core::mem::size_of;

// The PVH Boot Protocol starts at the 32-bit entrypoint to our firmware.
extern "C" {
    fn kloader_boot(); // defined in bootup_bsp.s
}

// The kind/name/desc of the PVH ELF Note are from xen/include/public/elfnote.h.
// This is the "Physical entry point into the kernel".
const XEN_ELFNOTE_PHYS32_ENTRY: u32 = 18;
type Name = [u8; 4];
type Desc = unsafe extern "C" fn();

// We make sure our ELF Note has an alignment of 4 for maximum compatibility.
// Some software (QEMU) calculates padding incorrectly if alignment != 4.
#[repr(C, packed(4))]
struct Note {
    name_size: u32,
    desc_size: u32,
    kind: u32,
    name: Name,
    desc: Desc,
}

// Xen physical entry note targeting the 32-bit BSP stub.
#[link_section = ".note"]
#[used]
static PVH_NOTE: Note = Note {
    name_size: size_of::<Name>() as u32,
    desc_size: size_of::<Desc>() as u32,
    kind: XEN_ELFNOTE_PHYS32_ENTRY,
    name: *b"Xen\0",
    desc: kloader_boot,
};

#[derive(Debug)]
#[repr(C)]
pub struct PvhModlistEntry {
    pub paddr: u64,
    pub size: u64,
    cmdline_paddr: u64,
    _reserved: u64,
}

// Structures from xen/include/public/arch-x86/hvm/start_info.h
#[derive(Debug)]
#[repr(C)]
pub struct PvhStartInfo {
    magic: [u8; 4],
    version: u32,
    flags: u32,
    pub nr_modules: u32,
    pub modlist_paddr: u64,
    pub cmdline_paddr: u64,
    pub rsdp_paddr: u64,
    pub memmap_paddr: u64,
    pub memmap_entries: u32,
    _pad: u32,
}

const _: () = assert!(size_of::<PvhStartInfo>() == 56);
const _: () = assert!(size_of::<PvhModlistEntry>() == 32);
const _: () = assert!(size_of::<kloader::mapping::PvhMemMapEntry>() == 24);

// x64.boot is 32-bit code. Both records on its stack can be only four-byte
// aligned. The kernel expects aligned references to both. Keep our own
// aligned copies on the BSP stack until the kernel switches stacks.
pub struct BootRecords {
    header: PvhStartInfo,
    module: PvhModlistEntry,
}

impl BootRecords {
    // SAFETY: the VMM (or x64.boot) supplies readable records and a
    // stable, aligned E820 array in the low identity map during boot.
    pub unsafe fn read(addr: u64) -> Self {
        let header = unsafe { (addr as *const PvhStartInfo).read_unaligned() };
        assert_eq!(header.magic, [b'x', b'E' + 0x80, b'n', b'3']);
        assert_eq!(header.nr_modules, 1);
        let module = unsafe { (header.modlist_paddr as *const PvhModlistEntry).read_unaligned() };
        Self { header, module }
    }

    pub fn inputs(&mut self, start: u64) -> kloader::Inputs<'_> {
        self.header.modlist_paddr = core::ptr::addr_of!(self.module) as u64;
        let pvh = &self.header;
        let map = unsafe {
            core::slice::from_raw_parts(pvh.memmap_paddr as *const _, pvh.memmap_entries as usize)
        };
        kloader::Inputs {
            map,
            initrd: kloader::layout::Region {
                start: self.module.paddr,
                len: self.module.size,
            },
            pvh: pvh as *const _ as u64,
            rsdp: pvh.rsdp_paddr,
            start,
            embedded_len: crate::KERNEL_IMAGE_LEN,
        }
    }
}
