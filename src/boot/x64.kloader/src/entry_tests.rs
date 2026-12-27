//! Check the linked BSP stub and resolve all embedded addresses dynamically.
extern crate std;

use crate::stacks::{BSP_TOP, KERNEL_PHYS_START, STACK_BOTTOM};
use std::{env, fs, path::PathBuf, vec, vec::Vec};

const ENTRY: usize = 0x10_0200; // BIOS initrd base plus one sector
const EXEC: u8 = 1;
const WRITE: u8 = 2;
const READ: u8 = 4;

fn half(s: &[u8], i: usize) -> usize {
    u16::from_le_bytes(s[i..i + 2].try_into().unwrap()) as usize
}

fn dword(s: &[u8], i: usize) -> usize {
    u32::from_le_bytes(s[i..i + 4].try_into().unwrap()) as usize
}

fn word(s: &[u8], i: usize) -> usize {
    u64::from_le_bytes(s[i..i + 8].try_into().unwrap()) as usize
}

// Validate every low PT_LOAD against the BIOS image, including zero-fill.
// Return permissions so references into unbacked gaps also fail the test.
fn check_pvh(elf: &[u8], flat: &[u8], kernel: &[u8]) -> Vec<u8> {
    assert_eq!(&elf[..7], b"\x7fELF\x02\x01\x01");
    assert_eq!((half(elf, 16), half(elf, 18)), (2, 62)); // ET_EXEC, EM_X86_64
    assert_eq!(word(elf, 24), ENTRY);
    assert_eq!(half(elf, 54), 56);
    assert!(ENTRY + flat.len() <= STACK_BOTTOM as usize);
    let mut flags = vec![0; flat.len()];
    let mut pvh_entry = None;
    let mut embedded = false;
    let ph = word(elf, 32);
    for header in elf[ph..ph + 56 * half(elf, 56)].as_chunks::<56>().0 {
        let offset = word(header, 8);
        let paddr = word(header, 24);
        let data = &elf[offset..offset + word(header, 32)];
        let size = word(header, 40);
        match dword(header, 0) {
            4 if data.get(12..16) == Some(b"Xen\0") => {
                assert_eq!(offset % 4, 0);
                assert_eq!((dword(data, 0), dword(data, 4), dword(data, 8)), (4, 8, 18));
                assert!(pvh_entry.replace(word(data, 16)).is_none());
            }
            1 => {
                assert_eq!(word(header, 16), paddr);
                assert!(data.len() <= size);
                if paddr == KERNEL_PHYS_START as usize {
                    assert!(!embedded && data == kernel && size == kernel.len());
                    embedded = true;
                    continue;
                }
                let start = paddr.checked_sub(ENTRY).unwrap();
                let bytes = &flat[start..start + size];
                assert!(bytes.starts_with(data));
                assert!(bytes[data.len()..].iter().all(|&b| b == 0));
                let region = &mut flags[start..start + size];
                assert!(region.iter().all(|&f| f == 0));
                assert_ne!(header[4] & READ, 0);
                region.fill(header[4]);
            }
            _ => {}
        }
    }
    assert_eq!(pvh_entry, Some(ENTRY));
    assert!(embedded);
    flags
}

struct Stub<'a> {
    bytes: &'a [u8],
    pc: usize,
}

impl Stub<'_> {
    fn expect(&mut self, opcode: &[u8]) {
        let pc = self.pc;
        self.pc += opcode.len();
        assert_eq!(&self.bytes[pc..self.pc], opcode, "BSP at +{pc:#x}");
    }

    fn imm32(&mut self) -> usize {
        self.pc += 4;
        dword(self.bytes, self.pc - 4)
    }

    fn relative(&mut self) -> usize {
        let disp = self.imm32() as i32;
        self.pc.checked_add_signed(disp as isize).unwrap()
    }
}

#[test]
#[ignore = "requires staged kloader and kloader.bin beside MOTO_TEST_KERNEL_ELF"]
fn linked_bsp_enters_long_mode_with_the_expected_stack() {
    let path = PathBuf::from(env::var_os("MOTO_TEST_KERNEL_ELF").unwrap());
    let elf = fs::read(path.with_file_name("kloader")).unwrap();
    let flat = fs::read(path.with_file_name("kloader.bin")).unwrap();
    let flags = check_pvh(&elf, &flat, &fs::read(path).unwrap());
    let mut code = Stub {
        bytes: &flat,
        pc: 0,
    };

    code.expect(&[0xfa, 0xfc, 0x89, 0xdf]); // cli, cld, EDI = EBX
    code.expect(&[0xc7, 0x05]);
    let l3 = code.imm32();
    assert_eq!(code.imm32(), 0x83); // present, writable, supervisor 1 GiB
    code.expect(&[0xc7, 0x05]);
    let l4 = code.imm32();
    assert_eq!(code.imm32(), l3 | 3);
    assert_ne!(l3, l4);
    for page in [l3, l4] {
        assert_eq!(page % 4096, 0);
        let i = page.checked_sub(ENTRY).unwrap();
        assert!(flags[i..i + 4096].iter().all(|f| f & WRITE != 0));
        assert!(flat[i..i + 4096].iter().all(|&b| b == 0));
    }
    code.expect(&[0xb8]); // EAX = root
    assert_eq!(code.imm32(), l4);
    code.expect(&[0x0f, 0x22, 0xd8]); // CR3 = EAX
    code.expect(&[0x0f, 0x20, 0xe0, 0x83, 0xc8, 0x20, 0x0f, 0x22, 0xe0]); // CR4 |= PAE
    code.expect(&[0xb9]);
    assert_eq!(code.imm32(), 0xc000_0080); // IA32_EFER
    code.expect(&[0x0f, 0x32, 0x0d]); // rdmsr, or eax
    assert_eq!(code.imm32(), 1 << 8); // LME
    code.expect(&[0x0f, 0x30, 0x0f, 0x20, 0xc0, 0x0d]); // wrmsr, read CR0, or eax
    assert_eq!(code.imm32(), 1 << 31); // Set PG, preserve PE from protected-mode entry.
    code.expect(&[0x0f, 0x22, 0xc0]); // write CR0

    code.expect(&[0x0f, 0x01, 0x15]); // lgdt
    let gdtr = code.imm32() - ENTRY;
    assert!(flags[gdtr..gdtr + 10].iter().all(|f| f & READ != 0));
    assert_eq!(half(&flat, gdtr), 31);
    let gdt = word(&flat, gdtr + 2) - ENTRY;
    assert!(flags[gdt..gdt + 32].iter().all(|f| f & READ != 0));
    assert_eq!(word(&flat, gdt), 0);
    assert_eq!(word(&flat, gdt + 8), 0x0020_9b00_0000_0000); // ring-0 code, L=1 D=0
    assert_eq!(word(&flat, gdt + 16), 0x0000_9300_0000_0000); // writable data
    assert_eq!(word(&flat, gdt + 24), word(&flat, gdt + 16));
    code.expect(&[0x66, 0xb8, 0x10, 0x00]); // AX = data selector
    code.expect(&[0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xe0, 0x8e, 0xd0]); // DS, ES, FS, SS
    code.expect(&[0x66, 0x31, 0xc0, 0x8e, 0xe8]); // GS = 0
    code.expect(&[0xea]);
    let long_mode = code.imm32();
    code.expect(&[8, 0]); // far jump through the 64-bit code selector
    assert_eq!(long_mode, ENTRY + code.pc);

    code.expect(&[0x89, 0xff, 0x31, 0xed]); // zero-extend PVH address, clear EBP
    code.expect(&[0x8b, 0x25]); // ESP = [RIP + displacement]
    let stack_word = code.relative();
    assert!(flags[stack_word..stack_word + 4]
        .iter()
        .all(|f| f & READ != 0));
    let top = dword(&flat, stack_word);
    assert_eq!(top, BSP_TOP as usize);
    code.expect(&[0xe8]); // call bsp_start pushes an eight-byte return address
    let target = code.relative();
    code.expect(&[0x0f, 0x0b]); // ud2 if Rust returns
    assert!(flags[..code.pc].iter().all(|f| f & EXEC != 0));
    assert!(target >= code.pc && flags[target] & EXEC != 0);
    assert_eq!((top - 8) % 16, 8);
}
