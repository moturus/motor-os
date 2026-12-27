// Flat ring-0 descriptors. Accessed bits are preset so the CPU never
// writes this read-only table. Only the code descriptor has L set.
const CODE: u64 = 0x0020_9b00_0000_0000;
const DATA: u64 = 0x0000_9300_0000_0000;
static GDT64: [u64; 4] = [0, CODE, DATA, DATA];

#[repr(C, packed)]
pub struct Pointer {
    limit: u16,
    base: &'static u64,
}

// The BSP stub loads the low 32 bits of the base before the far jump.
#[no_mangle]
pub static GDT64_PTR: Pointer = Pointer {
    limit: core::mem::size_of_val(&GDT64) as u16 - 1,
    base: &GDT64[0],
};
