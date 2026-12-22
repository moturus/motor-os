# Motor OS system crate

System calls, capabilities, statistics and shared kernel pages for
[Motor OS](https://github.com/moturus/motor-os). This crate supports `no_std`.

Version 0.5 requires `moto-rt 0.17.10` and rejects non-Motor targets at compile
time (`compile_error!`). It adds `stats::ProcessInfoV2`,
`SysRay::list_processes_v2()`, and `SysRay::query_cmdline()`, and removes
`UserThreadControlBlock::get`, `get_mut`, and `get_thread_name`.

Version 0.4 requires the current kernel's free-page shared-memory layout.
`free_pages()` reports free physical memory in 4 KiB pages; `low_memory()`
checks the 4 MiB service admission threshold. These replace the old
`memory_pressure()` flag. The old admission reservation counters,
`stats::AdmissionStats` and `SysMem::query_admission_stats()` are removed.

