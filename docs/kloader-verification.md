# `x64.kloader` verification

`src/boot/x64.kloader` is the Motor OS 64-bit kernel loader. Entered from direct PVH boot (Cloud
Hypervisor, Firecracker, `qemu -kernel`) or the 32-bit BIOS loader (`src/boot/x64.boot`), it maps
physical memory at `PAGING_DIRECT_MAP_OFFSET` (`2^46`), counts enabled vCPUs from ACPI MADT,
relocates the kernel ELF at 16 MiB physical (`0x4000_0100_0000` virtual), starts application
processors (APs), and calls the kernel's `_start` entry with `KernelBootupInfo`.

`src/boot/x64.kloader/src/lib.rs` is both the `#![no_std]` production loader library and the Verus
verification root. Cargo compiles the same source files that Verus checks (`vstd` erases
specifications and proofs during ordinary builds), avoiding a separate model. Early boot uses fixed
storage and `core` only, with no allocator; hardware operations live in `src/main.rs`, its adapter
modules, and two assembly stubs.

## Module map

### Verified library (`src/lib.rs`)

| Module                              | Verified properties                                        |
|-------------------------------------|------------------------------------------------------------|
| `mapping.rs`, `layout.rs`           | E820 bounds, RAM coverage, 512-entry 1 GiB direct map.     |
| `acpi.rs`                           | Bounded RSDP/RSDT/XSDT/MADT walk, dense CPU IDs `0..N`.    |
| `elf.rs`                            | Kernel ELF64 subset, unique `Image`, single `SHT_RELA`.    |
| `image.rs`, `loader.rs`             | In-place/copy load, BSS zeroing, `R_X86_64_RELATIVE` data. |
| `cpu.rs`, `stacks.rs`, `mailbox.rs` | CPUID masks, disjoint 16 KiB AP stacks, `0xc000` SIPI.     |
| `boot.rs`                           | `ReadRam`/`Platform` contracts and `boot::boot` sequence.  |

### Unverified shell (`src/main.rs`)

| File                             | Role                                                          |
|----------------------------------|---------------------------------------------------------------|
| `bootup_bsp.s`                   | 32-bit entry, low 1 GiB map, 64-bit jump, `bsp_start` call.   |
| `bootup_ap.s`                    | 16-bit SIPI stub at `0xc000`, `CPUID.1` stack, `ap_start`.    |
| `main.rs`, `mm.rs`               | `.kernel_image`, layout asserts, direct map and x2APIC I/O.   |
| `pvh.rs`, `cpuid.rs`             | Xen PVH note, `read_unaligned` copy, CPUID and ring-0 checks. |
| `gdt.rs`, `util.rs`, `serial.rs` | Flat ring-0 GDT, FPU/SSE/AVX setup, `COM1` log, VMM exit.     |

## Verified specification

`boot::boot` specifies the loader over `ReadRam` and `Platform`. Both `ReadRam::bytes` and
`Platform::buffers` require `mapped(self.leaves(), ...)`, so no physical memory slice can be formed
before `Platform::activate` installs the direct map or past the mapped limit.

Starting with `signals().len() == 0` on the BSP, Verus proves three properties:

1. **Sufficiency (`supported`)**: Any input satisfying `supported` with ghost witness `Plan`
   (defined solely over initial input bytes) yields `Some(Handoff)`.
2. **Handoff soundness (`installed`, `ready`, `sent`)**: Every `Some(h)` guarantees:
   - `h.entry` lies in `[BASE, BASE + max_ram_offset)`, disjoint from `initrd` and covered by a
     single usable E820 RAM entry spanning `[0xe8_0000, 16 MiB + max_ram_offset)`;
   - the active direct-map L3 table translates every physical address below `limit`
     (`16 MiB + max_ram_offset <= limit <= 512 GiB`), and `num_cpus` (`1..=64`) comes from a
     checksummed MADT reachable below `limit`;
   - `[16 MiB, 16 MiB + p_memsz)` equals the selected ELF's `0..p_filesz` prefix, zero-extended to
     `p_memsz`, with all original `R_X86_64_RELATIVE` records applied in file order;
   - when `num_cpus > 1`, the published SIPI page holds the trampoline code, `CR3`, `ap_start`,
     `h.entry`, and per-CPU stack tops, and AP signals target IDs `1..num_cpus` in order.
3. **Failure silence**: Returning `None` issues zero AP startup signals; `bsp_start` logs an error
   and exits the VM. Failure is fail-stop, not transactional (the direct map may already be active
   and rejected relocations may leave earlier writes in `[16 MiB, ...)`).

## Boot environment and invariants

- **Entry and PVH records**: `kloader_boot` starts in 32-bit protected mode with `EBX` pointing to
  `PvhStartInfo`. The header, single module record, optional command line, and 8-byte-aligned E820
  array lie in stable low memory inside the 0..1 GiB identity map. `PvhStartInfo` and
  `PvhModlistEntry` need only 4-byte alignment on entry; `pvh.rs` copies them via `read_unaligned`
  onto the BSP stack until stage-1 kernel stack switch.
- **Physical layout**: Low RAM reserves the SIPI page (`0xc000`), loader and page tables
  (`1 MiB + 512 .. 0xe8_0000`), 256 KiB BSP stack (`[0xe8_0000, 0xec_0000)`), and 63 16 KiB-aligned
  AP stacks (`[0xec_0000, 0xfb_c000)`). One usable E820 RAM entry covers `0xe8_0000` through
  `16 MiB + max(embedded_len, p_memsz)`. The E820 high-water mark (including reserved entries) must
  not exceed `2^46`, and the bootstrap direct map caps at one 512 GiB L4 slot.
- **Kernel selection and ELF64 subset**: Direct PVH boot places `.kernel_image` at 16 MiB (`\x7fELF`
  selects in-place loading); BIOS boot strips `.kernel_image` from `kloader.bin` and reads the
  kernel slice from `initrd` via `InitrdHeader` without aliasing `kloader`'s writable sections. The
  kernel is little-endian x86-64 ELF64 (`ET_DYN` or `ET_EXEC`) with one executable `PT_LOAD` at
  offset and vaddr 0, and at most one allocated `SHT_RELA` table in `0..p_filesz` (rejecting
  `SHT_REL`/`SHT_RELR`) containing symbol-free `R_X86_64_RELATIVE` records with non-negative signed
  addends and 8-byte-aligned targets outside the RELA table.
- **Processors and ACPI**: Guests have 1..=64 homogeneous vCPUs with BSP ID 0, contiguous enabled
  APIC IDs `0..num_cpus`, matching `CPUID.1` initial and x2APIC IDs, and TSC, MSR, TSC-deadline,
  x2APIC, XSAVE, AVX, NX, 1 GiB pages, RDTSCP, and KVM `CLOCKSOURCE2` + stable bit. RSDP comes from
  `rsdp_paddr` when nonzero or BIOS scans of `0xe0000..0x100000` and EBDA (`0x80000..0xa0000`).

## Trust boundary

`src/boot/x64.kloader/verify.sh` passes `--no-cheating`, disallowing `admit`, `assume`, and
`#[verifier::external_body]`. Trusted components outside Verus are:

- `ReadRam` and `Platform` in `src/mm.rs` (direct-map slice provenance, volatile `L4_TABLE` write,
  SIPI page copy, fences, and x2APIC `INIT`/`SIPI` MSR writes);
- `bootup_bsp.s`, `bootup_ap.s`, `layout.ld`, `pvh.rs`, `cpuid.rs`, `gdt.rs`, `util.rs`, stack
  bounds, and the final `extern "C" fn(u64) -> !` kernel call;
- hardware/VMM, the Motor OS Rust toolchain, LLD, GNU `as`, NASM, Verus, `vstd`, and Z3.

## Running Verus and tests

Standard builds (`make`, `core-test.sh`, `full-test.sh`) use the Motor OS Rust toolchain, GNU
binutils, NASM, and locked Cargo dependencies without invoking Verus.

### One-step Verus setup and verification

Run from the Motor OS repository root on x86-64 Linux to install upstream Rust `1.100.1` (leaving
your default `rustup` toolchain unchanged), unpack the [Verus `0.2026.12.20.7c69201` release][verus]
into `/tmp`, and verify `x64.kloader`:

```sh
ver=0.2026.12.20.7c69201 &&
rustup toolchain install --no-self-update 1.100.1-x86_64-unknown-linux-gnu &&
verus_dir="${VERUS_DIR:-${TMPDIR:-/tmp}/verus-$ver}" &&
if [ ! -x "$verus_dir/verus-x86-linux/verus" ]; then
    mkdir -p "$verus_dir" &&
    url="https://github.com/verus-lang/verus/releases/download/release/$ver" &&
    curl -fsSL -o "$verus_dir/verus.zip" "$url/verus-$ver-x86-linux.zip" &&
    unzip -qo "$verus_dir/verus.zip" -d "$verus_dir"
fi &&
VERUS="$verus_dir/verus-x86-linux/verus" src/boot/x64.kloader/verify.sh
```

When `VERUS` is set in the environment, `host_kloader_image` in `src/tests/full-test.sh` also runs
`verify.sh` automatically.

### Host unit and staged-image tests

Host unit tests run without a VM or built kernel image:

```sh
cargo test --locked --lib --manifest-path src/boot/x64.kloader/Cargo.toml
```

Staged-binary tests (`entry_tests.rs` and `kernel_tests.rs`) decode the linked BSP stub and compare
every relocated kernel byte on both PVH and BIOS paths (`full-test.sh` runs them via
`host_kloader_image`):

```sh
make kloader BUILD=release
MOTO_TEST_KERNEL_ELF="$PWD/build/bin/release/kernel" \
    cargo test --locked --offline --lib --release \
    --manifest-path src/boot/x64.kloader/Cargo.toml -- --include-ignored
```

[verus]: https://github.com/verus-lang/verus/releases/tag/release/0.2026.12.20.7c69201
