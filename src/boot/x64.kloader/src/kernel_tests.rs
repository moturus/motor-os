//! Exercise both loader paths with the actual kernel produced by this build.
extern crate std;

use crate::{elf, layout, loader};
use std::{env, fs, vec};

fn u16_at(bytes: &[u8], at: usize) -> usize {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

#[test]
#[ignore = "requires MOTO_TEST_KERNEL_ELF pointing to a built Motor kernel"]
fn installed_kernel_matches_the_linker_image() {
    let path = env::var_os("MOTO_TEST_KERNEL_ELF").expect("set MOTO_TEST_KERNEL_ELF");
    let file = fs::read(path).expect("read kernel ELF");
    let image = elf::parse(&file).expect("unsupported Motor kernel ELF");
    let ph = u64_at(&file, 32) as usize;
    assert_eq!(image.entry as u64, u64_at(&file, 24));
    assert_eq!(image.file_len as u64, u64_at(&file, ph + 32));
    assert_eq!(image.mem_len as u64, u64_at(&file, ph + 40));

    // Independent of the loader's SHF_ALLOC / SHT_RELA selection, find
    // .rela.dyn by name in the ELF section string table.
    let sh = u64_at(&file, 40) as usize;
    let headers = &file[sh..sh + 64 * u16_at(&file, 60)];
    let names = u64_at(headers, 64 * u16_at(&file, 62) + 24) as usize;
    let rela = headers
        .as_chunks::<64>()
        .0
        .iter()
        .find(|header| {
            let name = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
            file[names + name..].starts_with(b".rela.dyn\0")
        })
        .expect("missing .rela.dyn");
    let start = u64_at(rela, 24) as usize;
    let len = u64_at(rela, 32) as usize;
    assert_eq!(image.rela_start, start);
    assert_eq!(image.rela_count * 24, len);

    let segment = &file[..image.file_len];
    let mut expected = segment.to_vec();
    expected.resize(image.mem_len, 0);
    for record in file[start..start + len].as_chunks::<24>().0 {
        let target = u64_at(record, 0) as usize;
        assert_eq!(u64_at(record, 8), 8);
        let value = layout::BASE.checked_add(u64_at(record, 16)).unwrap();
        expected[target..target + 8].copy_from_slice(&value.to_le_bytes());
    }

    for in_place in [false, true] {
        let mut actual = vec![0xa5; image.mem_len];
        if in_place {
            actual[..image.file_len].copy_from_slice(segment);
        }
        let source = (!in_place).then_some(segment);
        assert!(loader::install(&mut actual, source, &image));
        if let Some(i) = actual.iter().zip(&expected).position(|(a, b)| a != b) {
            panic!(
                "in_place={in_place}, offset {i:#x}: expected {}, got {}",
                expected[i], actual[i]
            );
        }
    }
}
