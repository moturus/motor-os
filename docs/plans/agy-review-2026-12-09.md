# Motor OS Core Crates Review (2026-12-09)

## Scope & Methodology

This review covers Motor OS's core subsystems under `src/sys/`:
- **Kernel**: `src/sys/kernel` (`arch/x64`, `sched`, `mm`, `uspace`, `xray`, `util`, `init`) and `src/sys/lib/moto-sys`.
- **I/O Subsystem & Storage**: `src/sys/sys-io` (filesystem runtime, ELF spawn/demand pager, TCP/UDP/ICMP runtime, vsock, `moto-netstack`), `src/sys/lib/motor-fs`, `src/sys/lib/memfs`, and `src/sys/lib/virtio-async`.
- **Userspace Runtime, SDK & Core Services**: `src/sys/lib/rt.vdso`, `src/sys/lib/moto-sdk`, `src/sys/lib/moto-rt`, `src/sys/lib/frusa`, `src/sys/lib/moto-dns`, `src/sys/lib/timeq`, `src/sys/sys-init`, `src/sys/sys-tty`, `src/sys/strobe`, and `src/sys/dns-resolver`.

**Filtering criteria**:
- **Included**: Material security vulnerabilities, memory-safety/UB bugs, privilege escalations, unprivileged VM-halt/panic/hang vectors, protocol/data-corruption bugs, significant performance/boot-latency bottlenecks, and high-leverage architectural/code simplifications aligned with Motor OS's priorities (*security first, correctness second, simple/clean code third*).
- **Excluded**: Minor style issues, test-coverage gaps, and items already tracked in `docs/plans/future-work.md`, `docs/plans/sched-followup.md`, `docs/plans/networking-remaining-steps.md`, and `docs/plans/boot-time.md` — **except** where this review uncovered the concrete root cause of an open investigation in `future-work.md` (specifically **IO-7**, **IO-8**, and **IO-9** below).
- **Governance note (`AGENTS.md`)**: Fixes that touch `src/sys/lib/moto-rt` or introduce static variables under `src/sys/` require explicit vetting before implementation. Every not-yet-fixed item below is **one logical issue** scoped for a focused 100–300 LOC patch with tests wired into `src/tests/core-test.sh` / `src/tests/full-test.sh`.

---

## Executive Summary — Top Priorities

1. **Unprivileged (`MOTOR_OS_CAPS=0`) Ring-0 Memory Corruption, Hardware Protection Bypass, Crypto Leakage, and VM-Halt Vectors**:
   - Userspace can unmap its own live `UserStack` via `SysMem::unmap`, causing Ring 0 to write `current_cpu` into a freed/reallocated physical page (**K-1**, fixed).
   - `syscall_handler_asm` overwrites popped user `r11` (`RFLAGS`) with stale `tcb.rflags`, latching `RFLAGS.DF = 1` across future syscalls and silently corrupting userspace `memcpy`/`memset` (**K-2**, fixed).
   - Ring-3 `wrgsbase` tricks `slow_swapgs()` into swapping Ring-0 `GS_BASE` to a user-controlled address on nested kernel exceptions/NMIs, and Ring-3 `RFLAGS.AC = 1` survives preemption into Ring 0, disabling `CR4.SMAP` (**K-3**, fixed).
   - Cross-process `SysCpu::wait` (`pause`/`resume`) and `switch_to` leave live `XMM`/`YMM`/`x87` registers unscrubbed, leaking `russhd` crypto state to unprivileged processes (**K-4**, fixed).
   - Unchecked `SysCpu::spawn` arguments (`thread_fn`, `stack_size`) and Ring-3 `#SS`, `#NP`, `#DE`, `#DB`, `#OF`, `#BR` exceptions halt or infinite-loop the entire guest VM (**K-5**, fixed).
   - `SysRay::OP_DBG` allows `Interactive` users to attach to `CAP_SYS`/`CAP_IO_MANAGER` services, trigger unbounded kernel-heap panics, and create OOM-immune `Arc`-leaked paused processes (**K-6**, fixed).
2. **`sys-io` & `motor-fs` Crash, UB, and Disk-Bricking Bugs**:
   - Server-side IPC decoders across `api_fs`, TCP, UDP, and vsock call `sender.get_page` instead of `sender.get_remote_page`, letting any `MOTOR_OS_CAPS=0` client alias/free `sys-io`'s own in-use server pages (**IO-1**, fixed).
   - `motor-fs` B+-tree underflow on previously truncated trees aborts `sys-io` and permanently bricks the root disk image once such a file sits on `freelist_head` (**IO-2**, fixed).
   - Unchecked `u64` `offset + len` wraparound in `motor-fs` (**IO-3**, fixed), 16-slot `Txn::txn_cache` overflow on clean reads (**IO-4**, fixed), non-idempotent journal replay (**IO-5**, fixed), and silent post-I/O-error transaction commits (**IO-6**, fixed) abort `sys-io` or scramble/lose blocks.
   - TCP SYN cookies fail to bind the client's SYN sequence number, silently deleting the prefix of a TCP stream under initial packet reordering/loss (**IO-18**).
3. **Root Cause of Open `future-work.md` VirtIO/WireGuard Stalls**:
   - `LocalRuntime` starves `SysCpu::wait` (and therefore `Virtqueue::reclaim_task`) under sustained UDP/WireGuard load because UDP paths omit `yield_to_io()` (**IO-7**, fixed), compounded by TX-gated `receive()` (**IO-8**, fixed) and a `u16` wraparound lost-kick bug in `virtio-async` (**IO-9**).
4. **High-Leverage Simplifications (~5,400+ LOC removable across single-issue patches)**:
   - Replacing pre-spawned TCP listener socket pools with table-driven passive open (**S-1**), collapsing per-socket multi-task webs (**S-2**) and sharing listener supervision (**S-3**), deduplicating `io_channel` (**S-6**) + `Send + Sync` `FsClient` (**S-7**) + `rt.vdso` I/O runtimes/relays/wakers (**S-8**, **S-9**, **S-10**), removing kernel `StaticPerCpu` and `Process`/`Thread` `get_mut` UB (**S-11**, **S-12**) and streamlining `timers` (**S-13**), `SegmentCache` (**S-14**), `paging` (**S-15**), and `virt_intrusive` (**S-16**), and consolidating `sys-io`'s three ELF loaders (**S-18**) + dead `BlockCache::pinned_blocks` (**S-19**).

---

## 1. Major Bugs & Security Vulnerabilities

### 1.1 Kernel (`src/sys/kernel` & `src/sys/lib/moto-sys`)

#### K-1. [FIXED] [CRITICAL] Unprivileged Userspace Can Unmap Live `UserStack`s -> Ring-0 Use-After-Free & Physical Frame Corruption
- **Locations**: `src/sys/kernel/src/mm/user.rs:346-373, 399-401, 590-604`; `src/sys/kernel/src/uspace/process.rs:1281-1296, 1523-1534, 1596-1601, 2226-2231`; `src/sys/kernel/src/arch/x64/syscall.rs:614-625, 701`.
- **Mechanism**:
  1. `alloc_user_stack` creates user stacks in `normal_memory` with `READABLE | WRITABLE | USER_ACCESSIBLE | LAZY | GUARD` — indistinguishable from ordinary user mappings — and `UserAddressSpace::unmap` has no guard against unmapping a live stack.
  2. `Thread::init_user_tcb` caches a raw direct-map pointer `self.user_tcb_kernel_addr = virt_to_phys(self.user_tcb_user_addr) + PAGING_DIRECT_MAP_OFFSET` without retaining an owning `SlabArc<Frame>` pin (violating `docs/kernel-mm.md:269-272`).
  3. Any `MOTOR_OS_CAPS=0` thread can pivot `%rsp` to heap memory, derive its stack segment base from `rdfsbase`, and call `SysMem::unmap(SysHandle::SELF, 0, u64::MAX, stack_start)`, freeing the UTCB physical frame back to `phys_blocks`.
  4. On exit from that syscall and every subsequent context switch (`ThreadControlBlock::set_fs`), Ring 0 writes `current_cpu` (`4` bytes at offset `0x30`) through `self.user_tcb_kernel_addr` into whatever page table, kernel slab, kernel heap page, or process frame reallocated that physical page, then panics on thread exit in `do_drop_user_stack` (`self.unmap(user_stack.start).unwrap()`).
- **Fix**: Add an internal segment policy bit `MappingOptions::USER_STACK` (stripped before hardware PTE translation), reject `USER_STACK` segments in user-facing `UserAddressSpace::unmap`, use an internal unmap helper in `do_drop_user_stack`, and hold an owning `SlabArc<Frame>` pin for the UTCB page in `Thread` until `Thread::cleanup`.

#### K-2. [FIXED] [CRITICAL] `syscall_handler_asm` Clobbers Restored User `RFLAGS` (`r11`) With Stale `tcb.rflags` (`DF = 1` Corruption)
- **Locations**: `src/sys/kernel/src/arch/x64/syscall.rs:468, 495, 703-716, 781-790, 808, 834`.
- **Mechanism**:
  1. `preempt_current_thread_irq` (line 468) and `preempt_current_thread_pf` (line 495) save `irq_stack.flags` into `tcb.rflags` (`[tcb + 40]`). If preemption or a lazy page fault occurs mid-`std; rep movsb; cld` (e.g., backward `memmove`), `tcb.rflags` latches `RFLAGS.DF = 1`.
  2. After resuming via `iretq` and clearing `DF = 0` (`cld`), the thread later executes `syscall`. `syscall_handler_asm` pushes live `r11` (`DF = 0`) at line 788 without updating `[rax + 40]`, pops live `r11` at line 808, and **immediately overwrites `r11` with `mov r11, [rbx + 40]` at line 834** before `sysretq`.
  3. Every subsequent `syscall` on that thread returns to userspace with `DF = 1`, violating the SysV AMD64 ABI and causing userspace `memcpy`/`memset` (`rep movsb`/`stosb`) to run backwards and corrupt memory.
  4. Adjacent ABI hazard in `syscall_handler_rust` (`syscall.rs:703-716`): `result.data[0..6]` are loaded into caller-saved `rdi, rsi, rdx, r10, r8, r9` via `asm!("nop", ...)` *before* `extern "C" fn` epilogue `ret`, leaving LLVM free to clobber them in the epilogue.
- **Fix**: Delete `mov r11, [rbx + 40]` at `syscall.rs:834` so `sysretq` uses the `r11` pushed/popped on the syscall stack; pass `&mut SyscallResult` from `syscall_handler_asm` and load return registers in assembly after `call syscall_handler_rust`.

#### K-3. [FIXED] [CRITICAL] Ring-0 `GS_BASE` Takeover via `CR4.FSGSBASE` + `slow_swapgs()`, Hardware SMAP Bypass via `RFLAGS.AC = 1`, and `IA32_FMASK` Missing `DF | NT`
- **Locations**: `src/sys/kernel/src/arch/x64/mod.rs:336, 394-395, 408-422`; `src/sys/kernel/src/arch/x64/irq.rs:138-162, 787-799`; `src/sys/kernel/src/arch/x64/syscall.rs:98-108, 928-977`.
- **Mechanism**:
  1. **`slow_swapgs()` hijack**: `GS::init` enables `CR4.FSGSBASE`, permitting unprivileged Ring-3 `wrgsbase(fake_addr)`. When that thread enters a syscall or IRQ (`swapgs`), `IA32_GS_BASE` holds the kernel GS pointer while `IA32_KERNEL_GSBASE` holds `fake_addr`. Because `slow_swapgs()` tests `rdmsr(GS_BASE) != rdmsr(KERNEL_GSBASE)`, any synchronous exception or NMI while in Ring 0 executes `swapgs` a second time — **installing `fake_addr` as Ring 0's live `GS_BASE`** (`gs:[24]` KPT, `gs:[32]` TCB, `gs:[40]` kernel RSP). User `GS_BASE` values also leak across context switches via `rdgsbase`.
  2. **SMAP bypass**: Unlike `syscall` (`IA32_FMASK`), x86-64 interrupt/exception gates do **not** clear `RFLAGS.AC` (bit 18). A Ring-3 thread that sets `RFLAGS.AC = 1` (`pushfq; or qword ptr [rsp], 0x40000; popfq`) and triggers a page fault, `int3`, fatal fault, or timer IRQ enters `preempt_current_thread_asm` / `kill_current_thread`, which `ret` into the scheduler loop without `clac`. The scheduler — and any thread subsequently resumed in kernel mode on that CPU — runs with `RFLAGS.AC = 1`, disabling `CR4.SMAP`.
  3. **`IA32_FMASK` missing `DF` and `NT`**: `syscall::init` sets `IA32_FMASK = 0x40300` (`TF | IF | AC`), omitting `DF` (bit 10) and `NT` (bit 14), and `syscall_handler_asm` executes no `cld`. `std; syscall` runs kernel Rust/`compiler_builtins` `rep movs`/`rep stos` backwards in Ring 0, and `NT = 1` across a blocking/exiting syscall leaves `RFLAGS.NT = 1` in the scheduler, causing the next Ring-0 `iretq` in `resume_preempted_thread_asm` to fault `#GP(0)` -> `kernel_exit()`.
- **Fix**: Pass `uspace` (`cs & 3 == 3`) into `slow_swapgs()` (plain `swapgs` on user entries; compare `rdmsr(MSR_IA32_GS_BASE)` against `GS_BLOCKS[apic_cpu_id_32()]` on kernel entries), start every thread with a zero user GS base and save/restore it per thread (it sits in `KERNEL_GSBASE` while in Ring 0), clear `RFLAGS.AC` on interrupt/exception entry, and mask `TF | IF | DF | IOPL | NT | AC` (`0x47700`) in `IA32_FMASK`.

#### K-4. [FIXED] [CRITICAL] Cross-Process `XMM`/`YMM`/`x87` Register Disclosure Across `SysCpu::wait` and Direct IPC Switches
- **Locations**: `src/sys/kernel/src/arch/x64/syscall.rs:193-226, 393-448, 579-612`.
- **Mechanism**: `TCB::pause()`, `resume()`, and `switch_to()` save/restore only `MXCSR` and `FCW` (`save_fp_env`/`restore_fp_env`). While skipping `xsave`/`xrstor` within the same process is valid under the SysV ABI (vector registers are caller-saved across `syscall`), switching from a privileged process (e.g., `russhd` holding AES-NI / ChaCha20 / Curve25519 key material in `XMM0..15`/`YMM0..15`, or `sys-io`) to a `SysCpu::wait`-parked thread of an unprivileged `None`-role process leaves all live vector/x87 registers readable in Ring 3 immediately after `sysretq`.
- **Fix**: When `resume()` or `switch_to()` installs a different user page table, `XRSTOR` initializes x87, SSE and AVX from a constant image with `XSTATE_BV = 0`. The kernel then restores the incoming thread's `MXCSR` and x87 control word. Same-address-space switches skip the register reset.

#### K-5. [FIXED] [CRITICAL] Unprivileged Userspace Single-Syscall / Two-Instruction Guest VM Halt & Infinite-Loop Vectors
- **Locations**: `src/sys/kernel/src/uspace/process.rs:665-722, 1553-1555`; `src/sys/kernel/src/arch/x64/syscall.rs:727-763, 941-946`; `src/sys/kernel/src/arch/x64/irq.rs:206-230, 459-509, 561-662`; `src/sys/kernel/src/mm/mod.rs:92-94`; `src/sys/kernel/src/mm/user.rs:50-52, 115-130, 251-264, 346-360`; `src/sys/kernel/src/mm/virt.rs:98`.
- **Mechanism**:
  1. **Non-canonical `thread_fn` -> Ring-0 `sysretq` `#GP` VM halt**: `Process::spawn_thread` omits `mm::virt::is_user(thread_entry_point)`. Passing `thread_fn = 0x8000_0000_0000_0000` to `SysCpu::spawn` reaches `spawn_usermode_thread_asm` -> `sysretq`, faulting `#GP(0)` at `CPL=0`; `gpf_handler` sees `uspace == false` and calls `kernel_exit()`. (`mm::virt::is_user` at `virt.rs:98` also checks `<= VMEM_USER_END` instead of `< VMEM_USER_END`, and `Thread::kill` at `process.rs:1553` is `todo!()`.)
  2. **`stack_size` integer overflows & `(1_u64 << 52) << 12 == 0` shift-wrap**: In `spawn_thread`, `stack_size > u64::MAX - 4095` overflows `mm::align_up`; `stack_size = (1 << 63) + 4096` produces `stack_segment_pages = 1 << 52`, wrapping `num_pages << 12` to `0` bytes in both debug and release builds (bypassing `check_stack_allocation` and panicking `assert!(self.segment.size > 0)` in `virt_intrusive.rs:456`); and `stats_user_add` (`mm/user.rs:252`) performs unchecked `bytes + self.total_usage.fetch_add(bytes)` *after* mutating `total_usage`.
  3. **Ring-3 `#SS` and `#NP` halt VM**: `stack_segment_fault` (vector 12) and `segment_not_present` (vector 11) never check `stack_frame.code_segment & 3 == 3` and unconditionally call `kernel_exit()`. Two Ring-3 instructions (`mov rbp, 0x8000_0000_0000_0000; mov rax, [rbp]`) raise `#SS(0)` and shut down the VM.
  4. **Ring-3 `#DE`, `#DB`, `#OF`, `#BR` infinite fault loop & spurious APIC `EOI`**: Vectors `0` (`div 0`), `1`, `4`, and `5` route to `irq_handler_inner`, which lacks match arms for them, prints `UNKNOWN IRQ`, writes a spurious x2APIC `EOI`, and `iretq`s back to the faulting instruction forever. `kill_current_thread` (`syscall.rs:941-946`) also writes a bogus `EOI` on synchronous exceptions/syscalls, and NMI/MCE lack dedicated IST entries to cover the `IF=0, CPL=0` user-`RSP` windows in `syscall_handler_asm`.
- **Fix**: Validate `is_user(thread_entry_point)` (`< VMEM_USER_END`) and `1 <= stack_size <= (1 << 30)` in `Process::spawn_thread`; use `try_update` + `checked_add` in `stats_user_add`; implement `Thread::kill`; kill user threads on Ring-3 `#SS`, `#NP`, `#DE`, `#DB`, `#OF`, `#BR`; remove `EOI` from `kill_current_thread`; and assign an IST stack to NMI/MCE.

#### K-6. [FIXED] [CRITICAL] Five Vulnerabilities in `SysRay::OP_DBG` (Privilege Escalation, Kernel Heap Panic, `Arc` Leak + OOM-Immunity Exploit, Detach/Pause Panics)
- **Locations**: `src/sys/kernel/src/uspace/sys_ray_dbg.rs:15-66, 79-114, 312-371`; `src/sys/kernel/src/uspace/process.rs:173, 810-831, 958-965, 1695-1759`; `src/sys/kernel/src/mm/user.rs:773-781`; `src/sys/kernel/src/uspace/oom.rs:49-51, 351`.
- **Mechanism**:
  1. **`Interactive` -> `System` privilege escalation**: `sys_dbg_attach` blocks `ProcessRole::None`, `pid < 2`, and direct ancestors, but never checks the target's capabilities. Any `Interactive` user (`0x40`, e.g. SSH session) can attach to non-ancestor `CAP_SYS` (`strobe`) or `CAP_IO_MANAGER` (`sys-tty`) services, pause them, and dump their private memory via `dbg_get_mem`.
  2. **Unbounded kernel-heap panic**: `sys_dbg_get_mem` passes user `buf_len` (`u64`) directly to `UserAddressSpace::read_from_user`, which executes `alloc::vec![0; count as usize]` on the infallible kernel heap before checking mappings.
  3. **Strong `Arc` cycle leak & victimless-OOM guest crash**: `debuggee.debug_session` holds `Arc<DebugSession>`, which holds strong `Arc<Process>` to both `debuggee` and `debugger`. If the debugger closes `dbg_handle` (`SysObj::put`) or exits without calling `F_DBG_DETACH`, both `Process` structs leak forever — and if `debuggee` was paused (`PausedDebuggee`), `oom::classify` (`oom.rs:51`) treats it as permanently `Ineligible`, letting two `Interactive` processes lock guest RAM and trigger the victimless OOM kernel panic (`oom.rs:351`).
  4. **Detach panic & `dup` clobbering**: Concurrent `dbg_detach` / `SysObj::put` panics on `debugger.put_object(&dbg_handle).unwrap()`; `SysObj::dup(dbg_handle)` followed by `dbg_detach` leaves the duplicate handle live to control/clobber a later debugger's session.
  5. **Pause vs. `SysCpu::spawn` kernel panic**: If `dbg_pause_process` lands while a newly spawned debuggee thread's `do_start` job is in flight, `on_thread_starting` (`process.rs:830`) panics with `unexpected process status: PausedDebuggee` (or `do_start` errors out and kills/panics the debuggee at `process.rs:964`).
- **Fix**: Require `(debugger_caps & CAP_SYS != 0) || ((target_caps & (CAP_SYS | CAP_IO_MANAGER) == 0) && ((target_caps & !CAP_LOG) & !debugger_caps == 0))`; cap `sys_dbg_get_mem` at `SysRay::MAX_DBG_MEM_LEN` (1024 bytes) in a stack buffer; store `Weak<Process>` in `DebugSession`, auto-detach/resume via `Process::release_object` when `process_handles` reaches 0 (**S-12**), and place paused debuggees in a last-resort OOM tier; and defer first userspace entry for threads starting under `ProcessStatus::PausedDebuggee`.

#### K-7. [FIXED] [CRITICAL] `MOTOR_OS_CAPS=0` Kernel-Heap OOM Floor Bypass (`SysObj::dup` / `shared::create`) & Recursive Kernel Stack Overflow on `KProcessStats` Drop
- **Locations**: `src/sys/kernel/src/uspace/sys_obj.rs:168-171, 498-515`; `src/sys/kernel/src/uspace/process.rs:465-483`; `src/sys/kernel/src/mm/kheap.rs:63-74, 309-311`; `src/sys/kernel/src/uspace/oom.rs:340-355`; `src/sys/kernel/src/xray/stats.rs:498, 512-521`.
- **Mechanism**:
  1. **`KHEAP` OOM bypass & missing `kheap::reclaim()`**: `SysObj::OP_DUP` and `shared::create` have no per-process handle limit, charge no user memory quota, and (`OP_DUP`) skip `Retry::check`. Each call grows `wait_objects` / `LISTENERS` on `KHEAP` (`Frusa4K` -> `AllocationClass::Kernel`, 0-page floor), draining physical RAM past the 512-page User OOM floor into a kernel heap panic — and even if OOM kills the victim, `FRUSA` retains freed pages in internal batch caches because `oom::run` (`oom.rs:340-355`) never calls `mm::kheap::reclaim()` before panicking below 512 free pages.
  2. **Recursive `Drop for KProcessStats` stack overflow**: `KProcessStats` holds a strong `parent: Option<Arc<KProcessStats>>` (plus ~`704 * num_cpus` bytes of `PerCpuStats` and reserved PIDs). Because `untrusted` (`0x324`) includes `CAP_SPAWN | CAP_SPAWN_DETACHED`, a chain where `P_i` spawns detached `P_{i+1}` and exits keeps only 1 live user process while pinning `N` dead `KProcessStats` nodes in `KHEAP`; when `P_N` (`N ~ 500+`) exits, recursive `Arc` drop overflows the 16–32 KiB kernel stack.
- **Fix**. An RAII `HandlePermit` enforces the per-process limit of 65,536 handles. `Retry::check_kheap` checks the gate and the 64-page User margin, then fills the CPU's magazines under the recipient's physical allocation class. Process creation retains its 4 MiB admission check. The OOM worker calls `mm::kheap::reclaim()` before failing below 512 free pages with no victims. Large handle tables and deep ancestor chains also trigger reclaim during teardown. `KProcessStats::drop` uses `Arc::into_inner` to consume each parent reference iteratively, even when other owners drop their references concurrently.

#### K-8. [FIXED] [HIGH] Missing Syscall Capability Checks, `SysCpu::F_KILL_PID` Escalation/Panic, and Public-PID Wrap Aliasing
- **Locations**: `src/sys/kernel/src/uspace/sys_cpu.rs:526-606`; `src/sys/kernel/src/uspace/sys_ray_dbg.rs:93`; `src/sys/kernel/src/uspace/sys_ray.rs:306-309`; `src/sys/kernel/src/uspace/sys_mem.rs:414-446, 493-498`; `src/sys/kernel/src/arch/x64/paging.rs:260-304`.
- **Mechanism**:
  1. **`SysCpu::OP_KILL` flaws**: `F_KILL_PID` checks ancestry *only* for `ProcessRole::None` callers (`sys_cpu.rs:530`) and only protects `CAP_SYS` targets (`line 544`), allowing any `CAP_INTERACTIVE` (`0x40`) process to kill its own ancestor (`russhd`, `0x3fc`) as well as `sys-tty` (`0x3ee`, `CAP_IO_MANAGER`) and `dns-resolver` (`0x148`). `F_KILL_CTRL_C` (`line 572`) lacks a `CAP_SYS` target check. `SysCpu::kill(handle)` (`line 596`) panics on `killer.owner().get_object(&target).unwrap()` if a sibling thread concurrently calls `SysObj::put(target)`. Both `F_KILL_PID` and `sys_dbg_attach` compare wrapping public `parent.pid()` instead of monotonic `kernel_pid()`, enabling recycled-PID kill aliasing after PID wrap.
  2. **Unauthenticated `OP_SYS_PANIC_NOTIFY`, `SysMem::OP_RECLAIM`, and `SysMem::OP_QUERY`**:
     - `SysRay::OP_SYS_PANIC_NOTIFY` has zero capability check, letting any `MOTOR_OS_CAPS=0` process zero `CONSOLE.kernel_log_control_addr` and permanently disable kernel log forwarding.
     - `SysMem::OP_RECLAIM` has zero capability check, letting `MOTOR_OS_CAPS=0` processes spam global `FRUSA.reclaim()` locks and kernel log warnings.
     - `SysMem::OP_QUERY` (`virt_to_phys`) checks neither `CAP_IO_MANAGER` nor `is_user(virt_addr)` nor `PTE::USER`, letting any `MOTOR_OS_CAPS=0` process translate arbitrary kernel virtual addresses to physical addresses via the shared kernel L4 entries. (`PageTableImpl::virt_to_phys` and `is_readable` at `paging.rs:272, 286, 545, 555` also check `!pte_l4.is_present()` instead of `!pte_l3`/`!pte_l2`.)
- **Fix**: Enforce self/ancestor bans for all callers (and strict-descendant restriction for `ProcessRole::None`) using monotonic `kernel_pid()` in `F_KILL_PID`, prohibit killing targets with a higher `ProcessRole`, `AllocationClass::System`, or `CAP_IO_MANAGER`, protect `CAP_SYS` targets in `F_KILL_PEER`/`F_KILL_CTRL_C`/handle `Process::kill`, and return `WaitObject` directly from `Process::kill` while looping until `sys_object.done()` and preserving pending thread wakes; gate `OP_SYS_PANIC_NOTIFY` on `CAP_SYS | CAP_IO_MANAGER`, `OP_RECLAIM` on `CAP_SYS | CAP_INTERACTIVE` (handling `E_NOT_ALLOWED` in `sysbox free reclaim`), and `OP_QUERY` (`virt_to_phys`) on `CAP_SYS | CAP_IO_MANAGER` + `is_user(virt_addr)` + the caller's own address space, while fixing the `!pte_l3`/`!pte_l2` presence checks in `paging.rs`.

#### K-9. [FIXED] [HIGH] SMP Lost-Wakeup / Permanent Idle Halt in `Scheduler::sched_loop`
- **Locations**: `src/sys/kernel/src/sched/scheduler.rs:358-373, 652-690, 836-873`.
- **Mechanism**: After `halt_poll()` misses, CPU `B` stores `self.idle.store(false, Release)` (line 373) while `running_a_job` is also `false`. An unpinned `post_runnable` on CPU `A` during lines 373–666 (or 643–651) sees `idle == false`, pushes to `GLOBAL_READY_QUEUE_NORMAL`, increments `GLOBAL_QUEUE_LENGTH`, and skips `scheduler.wake()` (even for `woken == true`, because `running_a_job` is `false` at line 868). CPU `B` then stores `self.idle.store(true, Release)` (plain `mov`, susceptible to x86 `StoreLoad` reordering), re-checks **only `self.wake`** (ignoring `GLOBAL_QUEUE_LENGTH` and `self.queue_length`), disarms the APIC timer completely on APs (`program_idle_timer` writes `0`), and executes `enable_and_hlt()` with runnable work stranded in the global queue.
- **Fix**: Keep each CPU's bit in a shared 64-bit idle bitmap set from the start of polling through halt. Before halting, clear `polling` and check `wake`, `queue_length` and `GLOBAL_QUEUE_LENGTH`. Use `SeqCst` for the idle publication and for that final check, paired in `post_runnable` with a `SeqCst` `GLOBAL_QUEUE_LENGTH` increment and a bitmap read after the enqueue that wakes a CPU which went idle in between. The bounded poll watches only `wake` and the global length with relaxed loads; the `nosleep` loop uses the full check. Waking a newly idle CPU still leaves the busy target on a short slice.

#### K-10. [FIXED] [HIGH] Torn `KernelStaticPage` Clock Publication and `time.rs` / `rt_time.rs` Overflows & Truncation
- **Locations**: `src/sys/kernel/src/arch/x64/time.rs`; `src/sys/kernel/src/mm/virt.rs`; `src/sys/kernel/src/sched/scheduler.rs`; `src/sys/lib/moto-sys/src/{shared_mem.rs, tsc.rs}`; `src/sys/lib/rt.vdso/src/rt_time.rs`.
- **Mechanism**: Once per second CPU 0 created `&'static mut KernelStaticPage` (aliasing concurrent atomic `free_pages` updates and userspace readers) and wrote `tsc_ts`, `system_time`, `base_nsec`, `tsc_mul`, `tsc_shift` non-atomically with `version == 0`, risking multi-second wall-clock jumps on concurrent reads. Meanwhile `tsc_to_nanos`, `nanos_to_tsc`, `rt_time::nanos_to_ticks`, and `Instant::add` overflowed `u64`, and integer-dividing `(1 << 36) / tsc_mul` before multiplying introduced **3.1%–6.25% timer error** for durations `>= 4.3 s`.
- **Fix**: Extracted shared `#[repr(C)] TscScale` into `moto-sys` with exact saturating `u128` tick$\leftrightarrow$ns conversions (keeping subsecond deadlines on 64-bit hardware division); initialized immutable boot fields on `KernelStaticPage` inside `KernelAddressSpace::new()` before publishing `free_pages`; published wall-clock anchor refreshes via atomics under an odd/even `version` seqlock (`KernelStaticPage::read_clock`); and added unit and `systest::clock` tests.

#### K-11. [FIXED] [HIGH] Kernel Log Routing, Logger/Panic Self-Deadlocks, and Unbounded `get_backtrace` Walks
- **Locations**: `src/sys/kernel/src/uspace/{serial_console.rs, sys_ray.rs}`; `src/sys/kernel/src/xray/logger.rs`; `src/sys/kernel/src/util/spin_lock.rs`; `src/sys/kernel/src/main.rs`; `src/sys/kernel/src/arch/x64/{mod.rs, irq.rs, syscall.rs}`; `src/sys/kernel/src/mm/{virt.rs, user.rs}`; `src/boot/x64.kloader/src/main.rs`.
- **Mechanism**: `PERCPU_LOG_GUARD` left per-CPU slots null until a userspace `SysRay::OP_LOG` ran on that CPU, dumping kernel `log::*!` calls directly to COM1; `log_to_uspace` queued `SysObject::wake_irq` from thread context without poking any CPU to drain `WAKE_QUEUE`; `Logger::log` acquired `LOGGER.lock` before checking reentrancy while `panic()`/`log_backtrace()` called `raw_log!` (deadlocking if a panic occurred while logging); and kernel/user `get_backtrace` lacked stack-range and `rbp + 16` overflow bounds.
- **Fix**: Added `SpinLock::try_lock()` and unified per-CPU reentrancy on `LOGGER.in_log` (`[SpinLock<()>; MAX_CPUS]`) across `Logger::log`, `log_user` (routing `sys_log` through it), `raw_log!`, and `log_to_uspace`; poked an idle or local scheduler after `wake_irq` via `irq_wake_fast_path_ok() / local_wake()`; used lock-free `write_serial!` in `panic()` and `log_backtrace()`; terminated kernel frame chains with `xor ebp, ebp` at IRQ/syscall entry and bounded `log_backtrace` monotonically within `[rsp, kernel_stack_top(rsp))` (with 16 KiB-aligned early boot stacks in `kloader`); and read 16-byte user frames in a single checked `read_from_user_into` call.

#### K-12. [FIXED] [HIGH] `F_CUSTOM_USER` Missing `total_usage` Accounting (`u64` Underflow on Unmap) and Region End-Boundary Off-by-One
- **Locations**: `src/sys/kernel/src/mm/user.rs:308-317, 609-623`; `src/sys/kernel/src/uspace/sys_mem.rs:155-170`; `src/sys/kernel/src/mm/virt.rs:1340-1366`.
- **Mechanism**: `UserAddressSpace::allocate_user_fixed` skips `stats_user_add` (and `sys_mem.rs:162` passes `0` to `retry.check_space`) while `UserAddressSpace::unmap` calls `stats_user_sub(sz)` when freeing `custom_memory`, underflowing `total_usage` to `~u64::MAX` and causing subsequent allocations in that address space to fail with `E_OUT_OF_MEMORY`. In addition, `sys_mem.rs:156` computes `virt_addr + (num_pages << 12) >= CUSTOM_USERSPACE_REGION_END` with unchecked `+` and `>=` (rejecting the final valid page of the custom region), and `mm/virt.rs:1345-1363` uses inclusive `..=` on exclusive `VMEM_USER_END` and `CUSTOM_USERSPACE_REGION_END` bounds.
- **Fix**: Unified `vmem_allocate_user_fixed`, `free_user`, and `pin_user_page` on `UserAddressSpaceBase::region_for`; validated `num_pages.checked_mul(PAGE_SIZE_SMALL)` before slab growth and charged `stats_user_add` with rollback in `UserAddressSpace::allocate_user_fixed` (deduplicating `reserve_file`); enforced alignment, checked end bounds, and `retry.check_space(..., new_bytes)` on `F_CUSTOM_USER`; and added kernel and `systest` boundary/accounting tests.

#### K-13. [FIXED] [MEDIUM-HIGH] APs Retain Stale Bootloader Low-Memory TLB Entries After `init_paging_bsp`
- **Locations**: `src/sys/kernel/src/mm/mod.rs:399-429`; `src/sys/kernel/src/init.rs:347-398`; `src/sys/kernel/src/arch/x64/{paging.rs:715-738, irq.rs:797-849}`.
- **Mechanism**: During stage-2 boot, APs return immediately from `init_mm_ap_stage2()` before BSP runs `init_paging_bsp()` (which clears `table_l4[0]` and calls `flush_kpt()` on BSP only) and `phys::release_low_memory()`, leaving stale non-global low-memory TLB translations active on APs until their first user page-table switch.
- **Fix**: Added `INIT_STATUS_PAGING` so APs reload `CR3` via `flush_kpt()` after `init_paging_bsp()` clears `table_l4[0]` and before `phys::release_low_memory()` frees low RAM; unified the BSP/AP stack pivot into `enter_cpu_main` (`xor ebp, ebp` + `extern "C" fn cpu_main`); and added a per-CPU `#[cfg(debug_assertions)]` `#PF` self-test (`assert_unmapped_faults`) probing each CPU's stage-1 low-memory boot stack address.

#### K-14. [FIXED] [HIGH] `HandlePermit::add_at` Skips `Process::HANDLES_CLOSED`, Stranding Live IPC Listener Endpoints in Exiting Processes
- **Locations**: `src/sys/kernel/src/uspace/process.rs:208-248, 1089-1098`; `src/sys/kernel/src/uspace/{shared.rs, sys_obj.rs}`.
- **Mechanism**: While `HandlePermit::add` checks `Process::HANDLES_CLOSED` under `wait_objects.lock()` and immediately releases the object if the recipient exited after granting the permit, `HandlePermit::add_at` bypasses the `HANDLES_CLOSED` check — tripping `debug_assert!` in `HandlePermit::insert` in debug builds and stranding live IPC handles inside sealed tables in release builds (preventing peer pipe/channel EOF). In addition, `create_ipc_pair` and `shared::get` published endpoints to peers before calling `permit.add` (`WaitObject::new`), which re-read `wake_count` after publication and could swallow an early peer wake.
- **Fix**: `process::handles::HandleTable` owns per-process handle state, conditional removal and exit sealing. `HandlePermit::add` and `HandlePermit::add_endpoint` both check `HANDLES_CLOSED` under the table lock and close late arrivals outside the lock. `shared::create`, `shared::get` and `create_ipc_pair` use `add_endpoint` to count wakes from endpoint creation. The kernel exercises these invariants in `uspace::process::self_test`.

#### K-15. [FIXED] [HIGH] `Thread::oom_wait` Overloads `LiveThreadStatus::InWait`, Colliding With User `SysCpu::wake` and Object Wakes
- **Locations** include `ThreadStatus`, `Thread::oom_resume`, `Thread::on_thread_paused` and `Thread::claim_thread_wake` in `src/sys/kernel/src/uspace/process.rs`, and `park` in `src/sys/kernel/src/uspace/oom/wait.rs`.
- **Mechanism**. Sharing `InWait` let thread, object and direct-switch wakes resume an allocating syscall. A thread could also resume on seeing its OOM queue entry gone, then park again before the scheduler delivered the old resume. Separately, publishing a thread wake before locking let a waiter consume it and enter another wait before the same wake claimed that wait.
- **Fix**. Only `oom_resume` and kill can wake `OomWait`. The status lock serializes early resume delivery with saving the pause state, so the thread cannot start a second OOM wait before delivery. Thread and direct-switch wakes publish the counter and claim `InWait` under that lock. Thread and object wakes remain pending across an OOM park. A timeout applies only to its own `InWait`. The kernel checks these transitions in `uspace::process::self_test`, and `systest::oom` checks wake delivery after recovery.

#### K-16. [FIXED] [MEDIUM-HIGH] Killed Threads Leak Armed Wait Timers and `SysObject` Wait Registrations Until Deadline
- **Locations**: `src/sys/kernel/src/uspace/process.rs`; `src/sys/kernel/src/uspace/sysobject.rs`; `src/sys/kernel/src/sched/scheduler.rs`.
- **Mechanism**: Threads killed after arming `new_timeout` and registering on `SysObject`s in `sys_cpu::wait` — before `resume_in_kernel` or `wait_and_switch` runs — exited via `on_thread_paused` -> `on_thread_exited` without calling `cancel_timeout()` or `clear_wait_objects_on_wake()`, leaving stale `Timer` entries (and `Weak<Thread>` allocations) in the per-CPU `Timers` queue until their deadline and leaving dead registrations in `SysObject::waiting_threads`. Retained thread handles (`SysObj::dup`) also kept dead threads' spilled wait buffers allocated after exit.
- **Fix**. `Thread::on_thread_exited` cancels the timer, unregisters the thread and drops the entire wait list before waking joiners or releasing handles. Only the wake path shrinks the list for reuse. `new_timeout` publishes `timer_cpu` and inserts the timer before releasing `timer_id`. Both object wake paths ignore terminal threads. `Thread::cleanup` frees the waker and handle buffers. Exercised in `uspace::process::exit_wait_cleanup_self_test` and `systest::swap_cancel`.

#### K-17. [FIXED] [HIGH] Kernel Aliasing and Data-Race UB Reading Userspace-Mutable `UserThreadControlBlock` Memory
- **Locations**: `src/sys/kernel/src/uspace/process/utcb.rs`; `src/sys/kernel/src/uspace/process.rs`.
- **Mechanism**: `Thread::get_thread_data` formed `&UserThreadControlBlock` over userspace-writable UTCB memory and called `utcb.get_thread_name()`, returning a `&str` directly aliasing `utcb.name_bytes` (while `init_user_tcb` formed `&mut UserThreadControlBlock` on an already user-mapped stack page, and `set_user_cpu` / `check_user_tcb_guard` dereferenced `*self.user_tcb()`). A sibling Ring-3 thread mutating `utcb.name_bytes` after `core::str::from_utf8` caused Rust `&str` UTF-8 and reference data-race UB in Ring 0 and could panic `ThreadDataV1::thread_name().unwrap()` inside `Thread::debug_name()`.
- **Fix**. `UtcbPtr` treats the pinned user page as external memory. It computes field addresses with `offset_of!` and wrapping byte offsets, uses volatile accesses without borrowing user memory, and preserves relaxed atomic stores to `current_cpu`. The thread status lock protects the page pin during debugger reads. `copy_thread_name` copies bounded bytes directly into the kernel's `ThreadDataV1` and validates UTF-8 there. Invalid lengths, a changed length on recheck, or malformed bytes yield a zero-filled empty name. Equal lengths can span multiple writes, so the guarantee is valid UTF-8 with a zeroed tail. The kernel UTCB and exit cleanup self-tests cover initialization, guard checks and lifetime. `systest::debugger::test_thread_name_snapshot` checks stable valid and malformed inputs before racing a sibling through `SysHandle::SELF`.

#### K-18. [FIXED] [CRITICAL] Unprivileged `SysObj::OP_GET` Post-Publication Peer-Wake Rollback Panics Ring 0
- **Locations** include `sys_obj.rs`, `sys_cpu.rs`, `shared.rs` and `process/handles.rs` under `src/sys/kernel/src/uspace/`.
- **Mechanism**. `OP_GET` treated the capability mask as a handle when `F_WAKE_PEER` was set. A failed wake led to a rollback that could panic or exit the caller if the mask equalled `SysHandle::SELF`. For real handles, a sibling could close the newly published handle before the wake or rollback.
- **Fix**. `OP_GET` rejects `F_WAKE_PEER` for capabilities, IRQs and the serial console. `HandlePermit::add_connected_endpoint` always wakes the listener before publishing a client handle. A failed wake drops the endpoint and permit without consuming an ID. For `main_thread`, the kernel reserves a handle, wakes the resolved thread if requested, then publishes the handle. The handle-table and `sys_obj` self-tests check these paths, and `systest` exercises concurrent closes and child startup in `ipc_service` and `raw_spawn`.

#### K-19. [FIXED] [MEDIUM] IPC pair construction lacks a complete safety argument for `Arc::get_mut_unchecked`
- **Locations**: `src/sys/kernel/src/uspace/shared.rs`; `src/sys/kernel/src/uspace/sysobject.rs`; `src/sys/kernel/src/main.rs`.
- **Mechanism**: `new_ipc_pair_objects` gave the first endpoint an `Arc<dyn Any + Send + Sync>` pointing to the same allocation as the local `Arc<Shared>`, then used `Arc::get_mut_unchecked` to set `Shared::sharer` (violating `Arc::get_mut_unchecked`'s requirement that all pointers to the allocation share the same inner type `T`), while `shared::create` mutated `Shared::sharer` through a raw pointer cast from `Arc::as_ptr`.
- **Fix**: Added `SysObject::new_cyclic` (wrapping `Arc::new_cyclic`) and `Shared::new_sharer` so `Shared::sharer` is initialized directly from the cyclic `Weak<SysObject>` before the `Arc<Shared>` owner is shared, removing both unsafe writes and the kernel's `#![feature(get_mut_unchecked)]` gate. Exercised in `uspace::shared::self_test`.

#### K-20. [HIGH] Safe `UserAddressSpace::process_static_page_mut(&self) -> &'static mut ProcessStaticPage` Aliasing UB Across Concurrent Thread Spawns/Exits and Userspace Readers
- **Locations**: `src/sys/kernel/src/mm/virt.rs:1177-1187, 1278-1287`; `src/sys/kernel/src/mm/user.rs:239-241`; `src/sys/kernel/src/uspace/process.rs:284-286, 864-867, 1352-1356`.
- **Mechanism**: `process_static_page_mut` is a safe `&self` method returning `&'static mut ProcessStaticPage` over a per-process physical frame freed in `release_user_memory` (with only a `debug_assert_ne!(0, phys_addr)` guarding `phys_addr == 0`, which in release builds maps to physical address `0` at `PAGING_DIRECT_MAP_OFFSET`). While `Process::new` (`process.rs:284-286`) writes `pid` and `capabilities` before threads start, `Thread::new` (`process.rs:1352-1356`) and `Process::on_thread_exited` (`process.rs:864-867`) call `process_static_page_mut().active_threads.fetch_add/sub(1, Ordering::Relaxed)` unsynchronized across CPUs while user threads concurrently hold `ProcessStaticPage::get() -> &'static ProcessStaticPage`, creating aliasing `&mut ProcessStaticPage` references in Ring 0.
- **Fix**: Initialize immutable `ProcessStaticPage` fields (`version`, `pid`, `capabilities`) once before publishing the shared page (or via an exclusive `&mut` init path during `Process` construction), replace `process_static_page_mut` with a lifetime-bound `&ProcessStaticPage` accessor (asserting `phys_addr != 0` unconditionally) for `active_threads` atomic updates, and add a kernel self-test.

#### K-21. [FIXED] [CRITICAL] Unprivileged Userspace (`MOTOR_OS_CAPS = 0`) Can Map Shared Read-Only / Executable Physical Frames (`RT_VDSO_START`, `RT_VDSO_BYTES_ADDR`, `RT_VDSO_VTABLE_VADDR`) as Hardware-`WRITABLE` via `SysObj` `shared:` IPC
- **Locations**: `src/sys/kernel/src/uspace/shared.rs`; `src/sys/kernel/src/mm/{virt.rs, virt_intrusive.rs, user.rs}`; `src/sys/kernel/src/arch/x64/paging.rs`; `src/sys/tests/systest/src/executable_memory.rs`.
- **Mechanism**: `SysObj::create` / `SysObj::get` for `"shared:url=...;address=...;page_type=small;page_num=..."` required no capabilities (for any URL other than `"sys-io"`) and accepted segments in both `normal_memory` and `custom_memory`. `shared::get` called `UserAddressSpace::map_shared(..., USER_ACCESSIBLE | READABLE | WRITABLE | DONT_ZERO)` -> `VmemSegment::share_range_with`, which never checked whether source pages had `MappingOptions::WRITABLE` when `mapping_options` requested `MappingOptions::WRITABLE` (nor whether already-backed destination pages were `WRITABLE`). Any `MOTOR_OS_CAPS = 0` process could reserve an unmapped `normal_memory` segment, `SysObj::create` on it, and `SysObj::get` naming its read-only `RT_VDSO_START` (executable `rt.vdso` text shared with `sys-io` and all processes), `RT_VDSO_BYTES_ADDR`, `RT_VDSO_VTABLE_VADDR`, or sealed `normal_memory` segment — obtaining a hardware `READABLE | WRITABLE` PTE backed directly by `sys-io`'s live vDSO physical frames (or reversing `create`/`get` to overwrite a read-only segment's PTEs in-place with `READABLE | WRITABLE` via `remap_page`).
- **Fix**: Flipped `UserAddressSpaceBase::alloc_shared` to reserve the target first, allocate the `READABLE | WRITABLE` alias in `other.normal_memory` (charging shared data frames under `User` whenever either space is `User` while keeping each space's own class for its private metadata and page tables), and share `alias -> target` with `mapping_options`; recorded installed `MappingOptions` on `VmemSegment::set_frame`; rejected `WRITABLE | EXECUTABLE` user PTEs in `PageTable::pte_flags`; enforced in `VmemSegment::share_range_with` that `WRITABLE` shares require `WRITABLE` source pages and never overwrite or upgrade already-backed non-`WRITABLE` destination pages; and restricted user `shared:` IPC (`shared::create`, `shared::get`, `UserAddressSpaceBase::share_with`) to `normal_memory` ranges. Exercised in `mm::user::{share_validation_self_test, exhaustion_self_test}`, `uspace::shared::self_test`, and `systest::executable_memory`.

---

### 1.2 `sys-io`, Netstack, Storage & VirtIO (`src/sys/sys-io`, `motor-fs`, `virtio-async`, `moto-sdk::sys_io`)

#### IO-1. [FIXED] [CRITICAL] Shared-Page Pool Confusion (`sender.get_page` vs. `sender.get_remote_page`) Across FS, TCP, UDP, and Vsock -> Concurrent `&mut [u8]` Aliasing UB in `sys-io`
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/io_channel.rs`; `src/sys/lib/moto-sdk/src/sys_io/{api_fs.rs, api_net.rs}`; `src/sys/lib/moto-sdk/src/io/net/{channel.rs, udp.rs}`; `src/sys/sys-io/src/runtime/net/socket/{tcp.rs, udp.rs}`; `src/sys/sys-io/src/runtime/net/vsock.rs`.
- **Mechanism**: `io_channel::{Sender, Receiver, ClientConnection, ServerConnection}::get_page(idx)` accepted `IoPage::SERVER_FLAG` (`0x8000 | i`) regardless of endpoint direction, wrapping `sys-io`'s own `EndpointType::Server` allocation `i` rather than a client-donated page. Any `MOTOR_OS_CAPS=0` (or `CAP_NET`) client sending `page_idx = 0x8000 | i` in `CMD_STAT`, `CMD_STAT_PATH`, `CMD_CREATE_*`, `CMD_MOVE_*`, `CMD_SPAWN`, `CMD_WRITE`, `TcpStreamTx`, `UdpSocketTxRx`, or `VsockStreamTx` caused `sys-io` to read and then drop/free bit `i` in `server_pages_in_use` while an in-flight read/RX task still owned it — allowing `alloc_page` to hand out a second `&mut [u8]` to the same 4 KiB page inside `sys-io`. In addition, `create_with_permissions_msg_decode` validated `EntryKind` before recovering the donated page (leaking one channel page per malformed request), and `on_vsock_msg` rejected `CAP_VSOCK`-denied `VsockStreamTx` requests without releasing client-donated pages.
- **Fix**. FS, TCP, UDP, and vsock recover peer pages through `get_remote_page`. Raw server access requires a connected channel. Each bounded list releases every distinct donated page once, even after a decode error or refusal. Both synchronous endpoints and the async sender support `send_with_owned_page` for unpublished pages. See [SDK migration](../crates.md#unpublished-sdk-channel-changes).
- **Tests**. Native SDK tests cover disconnected servers and multi-page cleanup. The `sys-io` FS and network self-tests exercise requests and refusals. `systest` covers both send directions, UDP admission and close, and vsock codecs without a device.

#### IO-2. [FIXED] [CRITICAL] `motor-fs` B+-Tree Underflow on Previously Truncated Trees Aborts `sys-io` and Permanently Bricks Root Disk Images
- **Locations**: `src/sys/lib/motor-fs/src/bplus_tree.rs`; `src/sys/lib/motor-fs/src/layout.rs`; `src/sys/lib/motor-fs/src/txn.rs`.
- **Mechanism**: `do_large_truncate` (`Node::truncate_right`) trims right-hand branches without rebalancing or collapsing tree height, leaving internal/leaf spine nodes with as few as `1` key (`< BTREE_NODE_MIN_KEYS = 108`). Subsequent deletions/shrinks hit panics or accounting corruption (`panic = "abort"` in `sys-io`):
  1. **Multi-level truncated spine (`assert_eq!(level, 1)`)**: Shrinking or draining (`reallocate_first_block` on `freelist_head`) an under-full 3+-level tree hit `fix_node_underflow(level > 1)` with no siblings, panicking `assert_eq!(level, 1)` and permanently bricking the disk image once committed on `freelist_head`.
  2. **Empty non-root leaf/node under `>= 2`-child parent (`assert_eq!(root.num_keys as usize, 1)`)**: Emptying a 1-key leaf while its parent still held another child called `RootNode::assimilate_single_child` unconditionally and panicked.
  3. **Adjacent truncation/split invariants**: Single-block `Txn::resize_tree` Case (b) decremented `blocks_in_use` by `1` without counting B+-tree nodes freed during `unlink_child_block`; `Node::truncate_right` panicked (`assert_eq!(this_block_no, file_block_no)`) when truncating a multi-level sparse file into a leading hole (`cut == 0` at a non-root leaf); and `Node::split_node` / `RootNode::split_root` omitted `BlockType::TreeNode` on `right_block`.
- **Fix**. Empty non-root nodes are unlinked through the parent. The root alone may assimilate a sole child. Internal routing bounds follow slot 0 when it shifts. Every new tree node has a type header. Empty writes preserve the file, and single-block shrink accounts for all freed nodes. Larger cuts walk the surviving edge to completion before recording the exact EOF. File sizes are capped at 8 PiB (at most six B+-tree levels, with a 32-block per-transaction budget), and cycles, invalid paths and transactions beyond capacity fail explicitly. Motor FS version 2 requires consistent block counts and typed nodes: a count that cannot cover a removal, or a child filed under the wrong key, fails as invalid data. Version 1 superblocks are rejected on open and replay, and the error names the version.
- **Tests**. `motor_fs::bplus_tree::tests` exercises depths two through six, sparse cuts, freelist drain after reopen, leftmost keys, root collapse, split headers, invalid paths, an undercounted file and a misrouted child. The resize tests check persisted data, block counts, interrupted commits through the final leaf, zeroes on regrowth, empty writes and the 8 PiB file-size cap. `systest::fs::resize_test` exercises the live Motor FS disk paths.

#### IO-3. [FIXED] [CRITICAL] Unchecked `u64` `offset + len` Wraparound and Missing `MAX_FILE_SIZE` Cap in `motor-fs`
- **Locations**: `src/sys/lib/motor-fs/src/txn.rs`; `src/sys/lib/motor-fs/src/fs.rs`; `src/sys/lib/motor-fs/src/layout.rs`.
- **Mechanism**: Unlike `MemFs::block_end`, `Txn::do_write_txn` used unchecked `+`. A single-page `CMD_WRITE` on an empty file in `/none` with `offset = 0xffff_ffff_ffff_fff0, len = 16` panicked on overflow in debug, and in release wrapped both `offset + 16` and `block_start + 4096` to `0`, bypassing the cross-block check (`0 > 0` is `false`), entering the inline path (`final_size = 0 <= INLINE_CAPACITY`), and panicking out-of-bounds on `bytes[INLINE_DATA_OFFSET .. INLINE_DATA_OFFSET + offset as usize].fill(0)`. `CMD_RESIZE(file, u64::MAX)` followed by `read` or `resize` likewise overflowed.
- **Fix**. `MotorFs` checks `offset + len` in `read`, `write` and `copy_file_range`, and `prefetch` saturates. Files are capped at `MAX_FILE_SIZE` (8 PiB, `1 << 53`): a write or resize past it fails with `FileTooLarge`, and an entry whose recorded size exceeds it is refused as invalid data. `MemFs` already checked its ranges and has no cap.
- **Tests**. `motor_fs::tests::max_file_size_cap` covers overflowing offsets, the exact 8 PiB boundary, `copy_file_range` and an oversized recorded size. `empty_write_preserves_size_and_blocks` covers writes at `u64::MAX`. `systest::fs::resize_test` checks `FileTooLarge` on the live disk.

#### IO-4. [FIXED] [HIGH] `motor-fs` 16-Slot `Txn::txn_cache` Overflow Panic on Clean B+-Tree Reads
- **Locations**: `src/sys/lib/motor-fs/src/txn.rs`; `src/sys/lib/motor-fs/src/layout.rs`.
- **Mechanism**: Core B+-tree lookups and underflow sibling probes call tracked `txn.get_block(...)`, inserting unmodified clean blocks into `txn_cache`, then a `micromap::Map<..., 16>`. Multi-tree operations in one `Txn` (`do_move_entry_txn` replacing a target across 3-level directories, or `allocate_block` triggering `reallocate_first_block` on a deep deleted tree) exceeded 16 blocks and panicked `sys-io`.
- **Fix**. A transaction holds up to 32 blocks (`MAX_BLOCKS_IN_TXN`). `Txn::get_block` and `get_empty_block_mut` check the limit before they fetch or clear a block, so a transaction that needs more fails with an error and rolls back. Clean reads still count against the limit.
- **Tests**. `motor_fs::tests::transaction_block_limit` fills a transaction and checks that one more block is refused and left untouched.

#### IO-5. [FIXED] [CRITICAL] Non-Idempotent Journal Replay and Unvalidated Replay Metadata in `motor-fs` `TxnLogger`
- **Locations**: `src/sys/lib/motor-fs/src/{txn_log,txn,fs,layout}.rs`; `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs`.
- **Mechanism**: `replay_txn_log_if_needed` inserted journal blocks into a fresh random-seeded `HashMap` and re-ran `commit_txn_batch`, overwriting `txn_log_start + 1..` in randomized order *before* writing `txn_log_start` (so a crash mid-recovery permanently scrambled disk blocks). Malformed headers (`num_blocks == 0`, `num_blocks >= 64`, `txn_blocks[0] != 0`, duplicate targets, `txn_blocks[i] >= txn_log_start`, or inconsistent superblock fields) could panic `sys-io` or write outside the main area, failed device writes in `BlockCache` either panicked or went unreported, and rolling back a cold `get_empty_block` overwrite left fabricated zeroed bytes cached for unwritten blocks.
- **Fix**. `TxnBatch` uses `BTreeMap` for deterministic sorted journal and main-area block ordering, streaming journal runs directly and counting only new dirty targets on batch rotation. `Superblock::validate` and `Superblock::validate_replay` check superblock accounting/freelist bounds, non-decreasing entry generation, transaction-ID bounds, `1 <= num_blocks < MAX_BLOCKS_IN_TXN_LOG`, `txn_blocks[0] == 0`, and unique main-area block targets (`1..txn_log_start`) before spawning `committer_task` or writing to disk. Replay pairs each pinned journal slot with its target before sorting, writes and flushes main-area runs before writing and flushing block `0`, and leaves the journal intact. `BlockCache` drains accepted completions, latches and reports the first write failure without panicking or losing error details across readahead/flushes, and forgets cold `get_empty_block` misses on `BlockCache::discard_dirty`.
- **Tests**. `layout::tests::{superblock_accounting, journal_bounds, invalid_replay_headers, generation_exhaustion}` and `tests::{journal_replay_idempotency, replay_io_errors, failed_journal_write_stops_checkpoint, transaction_id_exhaustion, rollback_after_cache_eviction, cancelled_batch_rotation_preserves_batch}` cover metadata validation, submission/completion/flush failures, interrupted recovery, unsorted legacy journals, clean `RequireClean` reopen, counter exhaustion, cold/evicted rollback, and cancelled batch rotation.

- **Checkpoint ordering**. A queued flush could outlive its requester and checkpoint a newer batch before an older one. A blocked rotation could also hide a batch from its timer. Flushes, timers and rotations now identify the batch they request, and only the committer takes its contents. `cancelled_flush_preserves_checkpoint_order` and `timeout_during_cancelled_rotation` cover both interleavings.
- **Flush failures**. The cache remembers a device flush failure before replying, even if the requester cancelled. `flush_error`, `cancelled_flush_error` and `unsupported_flush` check the error and the separate behavior for a device without flush support.

#### IO-6. [FIXED] [HIGH] `motor-fs` accepted transactions after the committer failed
- **Locations**. `src/sys/lib/motor-fs/src/{txn_log,fs}.rs` and `src/sys/lib/moto-sdk/src/{async_fs/block_cache,async_runtime/channel,mpmc/channel}.rs`.
- **Mechanism**. A transaction could consume dirty blocks after the committer stopped because only batch rotation needed the queue. A batch fits 63 distinct blocks including the superblock. Repeated overwrites can reuse a slot indefinitely. On Motor, dropping a channel receiver also left queued messages undropped while a sender existed and woke blocked senders before disconnecting.
- **Fix**. The cache records the first checkpoint, device or shutdown error. Transactions check it before admission and after waiting for queue space. The committer discards failed batches and continues answering flushes after the cache drains accepted writes. Dropping a Motor MPSC receiver disconnects the channel and wakes blocked senders before running queued message destructors. Runtime shutdown preserves any earlier error.
- **Tests**. The host unit tests cover timeout failures, blocked truncate rollback, queued flushes, submission and completion errors, and first-error ordering. `async_runtime::channel::tests` checks receiver shutdown ordering and verifies that unit tickets skip draining. The `committer` integration tests use an in-memory device on Motor and Linux to check cancellation, the original error payload and runtime shutdown with and without a queued flush.

#### IO-7. [FIXED] [CRITICAL] VirtIO IRQ and timer starvation in `LocalRuntime` under sustained UDP / WireGuard traffic
- **Locations**. `src/sys/lib/moto-sdk/src/{async_runtime/local_runtime,ipc/io_channel}.rs`, `src/sys/lib/virtio-async/src/virtio_queue.rs`, `src/sys/tests/systest/src/{moto_async,moto_async/allocations}.rs`, and `src/sys/sys-io/src/runtime/{net,net/self_test,net/socket/udp,net/udp_policy_tests,net/vsock}.rs`.
- **Mechanism**. `VqCompletion::do_poll` relies on `Virtqueue::reclaim_task` waking through `SysCpu::wait`, while `LocalRuntime` polled `runqueue` until empty and only checked timers and kernel-latched handle wakes when a task explicitly called `yield_to_io()`. In `sys-io`, `net_listener` also omitted `NetCmd::UdpSocketTxRx` from its inline `INLINE_DATA_YIELD_BUDGET` fast path, spawning a task per UDP TX datagram without `yield_to_io()` while device and UDP RX tasks re-queued via `yield_now()`, and `poll_io_nonblocking()` used `Instant::now()` instead of `Instant::nan()` (`F_DONTBLOCK`) even when no handles were armed. In addition, `io_channel::Sender::enqueue` unconditionally cleared `WaitingToSend` on entry without refcounting concurrent or cancelled send waiters, while `SysHandleFuture::drop` left cancelled handle waits armed (**RT-10**).
- **Scheduling**. `LocalRuntime` counts root and spawned task polls across `block_on` calls. When a root completes on the 64th poll, the next `block_on` services I/O before polling its root. A kernel wait or a nonblocking I/O turn resets the budget. Nonblocking turns use `Instant::nan()` (`F_DONTBLOCK`) and skip the syscall when no handles are armed.
- **Waits**. The IPC receiver and VirtIO reclaim task rearm their handle waits. A receiver moved to another runtime registers there on its next wait. `Sender::try_send` never waits for ring space. Async sends share the `WaitingToSend` flag through counted registrations and reuse their wait across retries. Dropping a wait removes it immediately from its owning runtime (RT-10).
- **UDP**. `serve_net_client` processes TX fragments and socket drops in channel order and yields to I/O every 32 inline messages. If the reply ring fills, a single flusher drains a FIFO of socket IDs without retaining sockets or control tickets. The oldest ID stays at the front until publication. With 65 blocked acknowledgments, the next acknowledgment waits for space or disconnect.
- **Tests**. SDK and system tests check the poll boundary, timer and handle service under load, spin returns, waiter cancellation, runtime changes, allocation counts, concurrent sends and peer wake failures. The `sys-io` tests cover the 32-message boundary with all control tickets occupied, close followed by stale TX and rebind, FIFO order across sockets, rebind with 65 blocked acknowledgments, backpressure on the 66th, single-slot recovery and disconnect.

#### IO-8. [FIXED] [HIGH] TX-Gated `receive()` in `VirtioDevice` and `PacketDevice` Stalls RX Delivery and Buffers Unboundedly
- **Locations**: `src/sys/sys-io/src/runtime/net/{device,packet_device,socket/tcp,self_test}.rs`; `src/sys/sys-io/netstack/src/{phy/mod.rs,iface/interface/mod.rs,iface/interface/tcp.rs,socket/tcp.rs}`; `src/sys/tools/wg/host-peer/src/link.rs`; `src/sys/tests/systest/src/ip_device_queues.rs`.
- **Mechanism**. Both devices used to stop delivering RX when TX filled. Incoming TCP acknowledgments and window updates could stall behind outgoing packets while the VirtIO software RX queue grew without a bound.
- **Fix**. `Device::receive` delivers RX with an optional reply token. VirtIO bounds queued frames to one RX ring with lazy storage, wakes the producer when space opens, reserves large TX buffers only when TSO is enabled, and guarantees 16 KiB of dedicated reply headroom while spilling extra replies into surplus egress bytes above one maximum-size egress reservation. Shared-pool devices drain RX first, protect one slot for a refused egress sender, offer surplus slots to immediate replies, and release the holdback as soon as pending egress clears. TCP commits socket replies only after dispatch succeeds, shares standalone ACK/SACK emission ahead of synthetic keepalive and zero-window probes while keeping Nagle-withheld bytes queued, alternates deferred SACK/DSACK reports with outbound data, and retains the peer tuple until a pending reset goes out.
- **Tests**. The netstack's `iface::interface::tests::tx_backpressure` and `loss_harness` cases cover ACK progress, single-slot and surplus-slot reply admission, cancelled-egress holdback release, post-RX egress ordering, duplicate-flood data fairness, TLP preservation, keepalive/zero-window-probe vs. deferred FIN-ACK ordering, Nagle enforcement on ACK-only sends, fragmentation, neighbor discovery, SACK ordering, MTU changes, rate limits, resets and single-shot ingress SACK/DSACK commit. Native `sys-io` tests cover VirtIO bounds, 9th+ reply spillover, saturated reply headroom, wakeups, PacketDevice capacity and lingering sockets. The WireGuard host peer and `systest` exercise full queues and recovery.

#### IO-9. [HIGH] VirtIO `EVENT_IDX` `u16` Wraparound Suppresses Queue Kick After 65,536 Un-Kicked Descriptors
- **Locations**: `src/sys/lib/virtio-async/src/virtio_queue.rs:435-465, 490-518`.
- **Mechanism**: `last_kick_idx: u16` only updates when a kick fires. If a polling VMM drains 65,536 descriptors without needing a kick, `new_idx` wraps `u16` to equal `last_kick_idx`, making `new_idx.wrapping_sub(self.last_kick_idx) == 0` and suppressing the doorbell even after the host re-arms `avail_event = new_idx - 1`.
- **Fix**: Cap un-kicked distance in `Virtqueue` (e.g., tracking kicked state or clamping un-kicked delta at `<= 32768`) so `u16` index wrap cannot alias `new_idx == last_kick_idx`.

#### IO-10. [CRITICAL] Unthrottled Recursive `fs.rs::spawn_new_listener` OOM Spin-Bomb
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:515-529`.
- **Mechanism**: When `io_channel::listen(FS_URL)` fails synchronously with `E_OUT_OF_MEMORY`, `fs_listener` fires `started_tx` and `spawn_new_listener` immediately recurses with zero backoff, pegging `sys-io`'s single runtime thread at 100% CPU and starving the pager and disk I/O needed to relieve memory pressure.
- **Fix**: Replace recursive `spawn_new_listener` with an iterative listener supervisor with OOM backoff (shared with `net.rs`, **S-3**).

#### IO-11. [HIGH] Unbounded `TcpState::tx_queue` Client-Page Accumulation Against Zero-Window Peers
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/tcp.rs:300, 2234-2302`.
- **Mechanism**: Unlike vsock (`MAX_PENDING_TX_PAGES = 16`), `TcpState::tx_queue` has no depth cap, allowing a client writing against a zero-window peer to push unlimited `PendingTxPage` entries into `sys-io`'s heap.
- **Fix**: Bound `TcpState::tx_queue` depth per stream (applying backpressure before draining more client TX messages, unified in **S-2**).

#### IO-12. [HIGH] Unbounded Granted File Locks and Missing Capability/Existence Check in `on_cmd_file_lock`
- **Locations**: `src/sys/sys-io/src/runtime/fs/lock_manager.rs:73-121`; `src/sys/sys-io/src/runtime/fs.rs:781-863`.
- **Mechanism**: `LockManager::acquire` caps queued waiters (`64`) but puts no cap on `Granted` locks per connection (an `open_id = 0..N` loop on `ROOT_ID` grows `sys-io` heap without bound), and `on_cmd_file_lock` validates neither target entry existence nor caller read/access permissions.
- **Fix**: Enforce a per-connection granted-lock limit and verify entry existence + caller access permissions in `on_cmd_file_lock`.

#### IO-13. [CRITICAL] `CMD_SPAWN` Allocates Eager `PT_LOAD` Memory Under `System` Class Before Capability Checks
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn.rs:210-246, 324-370`.
- **Mechanism**: `CMD_SPAWN` maps eager `PT_LOAD` `memsz` segments via `SysMem::map2` under `sys-io`'s `System` allocation class *before* checking `req.capabilities` or charging the target child process's memory class, allowing an unprivileged caller to exhaust `System` RAM with a crafted ELF header.
- **Fix**: Validate spawn capabilities and admission upfront and avoid charging large eager child BSS tails to `sys-io`'s `System` memory class.

#### IO-14. [HIGH] Unbounded Synchronous `DT_RELASZ` Relocation Scan in `CMD_SPAWN` Freezes `sys-io`
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn/elf.rs:175-260`.
- **Mechanism**: `scan_relocations` loops synchronously without `yield_to_io()` or an entry cap over untrusted `DT_RELASZ`, allowing a malformed sparse ELF in `/none/tmp` to stall `sys-io`'s runtime thread indefinitely.
- **Fix**: Bound `DT_RELASZ` against valid ELF segment bounds/limits and yield periodically during large relocation scans.

#### IO-15. [HIGH] Infallible Heap Allocation in `VirtioTxToken::consume` OOM Fallback Aborts `sys-io`
- **Locations**: `src/sys/sys-io/src/runtime/net/device.rs:505-522`.
- **Mechanism**: Because `panic = "abort"` in `sys-io`, `VirtioTxToken::consume`'s fallback when `VirtioIoBuf` allocation fails allocates `vec![0u8; len]` (up to 65,549 bytes) on the infallible global heap — aborting `sys-io` on the exact OOM condition it is trying to handle.
- **Fix**: Drop the outgoing packet cleanly without heap allocation when `VirtioIoBuf` allocation fails.

#### IO-16. [MEDIUM-HIGH] Unconditional 256 KiB Infallible Heap Allocation per Loopback Ping in `icmp::echo`
- **Locations**: `src/sys/sys-io/src/runtime/net/icmp.rs:157-184`.
- **Mechanism**: Loopback `icmp::echo` allocates `vec![0u8; 262060]` on the infallible `sys-io` heap for every loopback ping regardless of actual payload size.
- **Fix**: Size loopback ICMP packet buffers to validated `ICMP_HEADER_LEN + payload_len` (within MTU/IPv4 bounds) using fallible allocation.

#### IO-17. [HIGH] Infallible `BlockHolder::new` Allocation and Unbounded / Unreclaimed `BlockCache::free_blocks`
- **Locations**: `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:52, 304`.
- **Mechanism**: `BlockHolder::new()` calls `IoBuf::new_from_size_align(4096).unwrap()` (aborting `sys-io` on OOM), while `SupportingCaches::free_blocks` grows without cap and is not wired to `FreeCaches::reclaim()`.
- **Fix**: Make `BlockHolder` allocation fallible, bound `SupportingCaches::free_blocks`, and release cached free buffers on `reclaim()`.

#### IO-18. [HIGH] TCP SYN Cookies Omit Client SYN Sequence Number (`sseq`), Deleting Stream Prefix on Initial Packet Reordering
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/syn_cookies.rs:82-120, 198-237`; `src/sys/sys-io/netstack/src/iface/interface/tcp.rs:148-168`.
- **Mechanism**: `syn_cookies::mint` does not bind the client's SYN `seq_number`, and `check_cookie_ack` sets `rcv_nxt = repr.seq_number` from whichever post-handshake packet carrying `ack == cookie + 1` arrives first (also discarding any payload on that packet and dropping pipelined `PSH|ACK` segments in the same `poll()` batch). If initial data segment #1 is lost or reordered behind segment #2, segment #2 restores the socket at `rcv_nxt = ISN_C + 1461`, and retransmitted segment #1 is ACKed and discarded as pre-window duplicate data — **silently deleting the first MSS of the TCP stream**.
- **Fix**: Bind `sseq` in the SYN cookie (`cookie = H1 + sseq + (t << 24) + (H2_mss & 0xffffff)`, verifying `repr.seq_number == sseq + 1` on completion) and deliver any payload on the completing ACK into the restored socket's RX buffer.

#### IO-19. [HIGH] Vsock `SHUTDOWN_RECEIVE` Keeps Buffering RX Data (Pinning Vsock Slots for 8 s) and `RST` Fails to Upgrade Queued Control Frames
- **Locations**: `src/sys/sys-io/src/runtime/vsock/connection.rs:150-195, 257-269`; `src/sys/sys-io/src/runtime/vsock.rs:1609`.
- **Mechanism**: `request_shutdown(SHUTDOWN_RECEIVE)` fails to clear `self.receive` and `Connection::receive` keeps buffering incoming bytes after `vsock_client_rx_task` exits (violating `docs/vsock.md:78`), causing `take_orderly_reset_if_ready()` to stay `false` forever and pinning one of 64 global vsock slots for the 8 s forced-reset timeout on drop; when that `RST` is queued, `queue_vsock_reset` sets `pending_reset` without upgrading queued `PendingControl::Stream` entries to `RST`.
- **Fix**: Clear `self.receive` and discard incoming stream data after `SHUTDOWN_RECEIVE`, and upgrade queued control entries to `RST` in `queue_vsock_reset`.

#### IO-20. [MEDIUM-HIGH] Missing `subchannel_mask` Validation in `TcpListener::accept`
- **Locations**: `src/sys/sys-io/src/runtime/net/tcp_listener.rs:564, 729`.
- **Mechanism**: Unlike vsock, `TcpListener::accept` does not validate client-supplied `subchannel_mask` (`0` deadlocks RX; `u64::MAX` claims all 64 channel pages).
- **Fix**: Validate `subchannel_mask == io_channel::subchannel_mask(idx)` in `TcpListener::accept` (unified in **S-2**).

#### IO-21. [MEDIUM] Net Stats Responder Not Spawned on Vsock-Only VMs
- **Locations**: `src/sys/sys-io/src/runtime/net.rs:1184`.
- **Mechanism**: `net::init` skips `spawn_stats_responder` whenever `device_idx == 0`, breaking `ss` and socket stats queries on vsock-only VMs without VirtIO-net NICs.
- **Fix**: Spawn the net stats responder unconditionally in `net::init`.

#### IO-22. [MEDIUM-HIGH] `async_fs::checks::validate_filename` Accepts `""`, `"."`, and Embedded NUL Bytes While Rejecting Valid `"..foo"`
- **Locations**: `src/sys/lib/moto-sdk/src/async_fs/checks.rs:31-38`.
- **Mechanism**: `validate_filename` rejects any component starting with `".."` (falsely rejecting valid names like `"..foo"`) while accepting empty `""`, single-dot `"."`, and embedded `\0` bytes (which truncate paths in C/`mlibc` NUL-terminated `readdir` callers).
- **Fix**: Reject `""`, `"."`, `".."`, `'/'`, and `'\0'` while allowing ordinary filenames beginning with `".."` followed by other characters.

---

### 1.3 Userspace Runtime, SDK & Core Services (`rt.vdso`, `moto-sdk`, `moto-rt`, `strobe`, `sys-tty`, `sys-init`, `dns-resolver`)

#### RT-1. [FIXED] [CRITICAL] Process allocator ignored alignment above 4 KiB

`rt.vdso` requested ordinary pages even when a caller needed stronger alignment.
The 64 KiB TSO buffers in `sys-io` were one such caller. The unused `Frusa2M`
variant requested 2 MiB alignment for batches serving classes above 4 KiB
and depended on its backend honoring that request.

The process backend now reserves an aligned subrange and records the original
mapping base for free. FRUSA uses page-aligned batches and forwards requests
with larger alignment. Both SDK size-aligned constructors preserve their
contract. The network pool uses `VirtioIoBuf::new_for_dma` to cap alignment
at one page. The FRUSA and SDK tests and `systest::memory::test_overaligned_alloc`
exercise these paths.

#### RT-2. [FIXED] [HIGH] Zero-sized requests at the vDSO allocator boundary

The original DNS example cannot reach this boundary. In `moto-dns`,
`Client::lookup` already rejects an empty success with `ProtocolError::Count`.
Other callers can supply zero-sized layouts. The vDSO now rejects those
allocations and resizes before calling `GlobalAlloc`. The direct ABI tests
also check that a refused resize preserves the old allocation.

#### RT-3. [FIXED] [CRITICAL] Reentrant `&'static mut ThreadBlock` Aliasing UB Across Heap-Allocating TLS Map Operations

`rt_tls.rs` held `&'static mut ThreadBlock` across `BTreeMap` edits (`insert`,
`remove`, and `clear`) that allocated and freed through `CachedAlloc`,
re-entering `ThreadBlock.cache` on the same instance, and exposed `'static`
references to per-thread blocks freed on thread exit.

`ThreadBlock` now holds a `RefCell<BTreeMap<Key, *mut u8>>` alongside
`Cache4K`. The runtime accesses the fields separately through raw pointers.
`with_thread_cache` scopes each cache borrow. Allocations and resizes can
create a block and fall back to the shared allocator on OOM. Frees never
create one. Thread exit looks up the block once, releases each map borrow
before calling a destructor, and clears `utcb.tls` before releasing the
cache and dropping the block. `systest::tls::test_tls_reentrant_alloc_and_dtors`
exercises map growth, removal and destructor re-entry.

#### RT-3.1. [FIXED] [HIGH] Safe `UserThreadControlBlock::get` / `get_mut` `'static` Reference Accessors Alias Runtime and Kernel UTCB Mutations

Motor OS userspace now uses `UserThreadControlBlock::raw_ptr()` and by-value
accessors in place of `get`, `get_mut`, and `get_thread_name`. Host builds
retain the layout and exclude live UTCB access. `set_current_thread_name`
checks the byte length before reading FS.base and uses volatile field writes
ordered by release fences. Kernel snapshots remain best effort (K-17).
Host tests check the API boundary and oversized rejection before lookup.
The live Motor OS test verifies that the same TLS value survives each
accepted and rejected name update.

#### RT-4. [HIGH] Unchecked Offset/Size Arithmetic Wraparound in `moto_sdk::ipc::sync::RawChannel`
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/sync.rs:81-146`.
- **Mechanism**: `RawChannel::{get_at, get_at_mut, get_bytes, get_bytes_mut, put_bytes}` compute `start_addr + size_of::<T>() * size` with unchecked arithmetic, wrapping around `usize::MAX` in release builds to bypass shared-memory channel bounds checks.
- **Fix**: Validate all offset and byte-length calculations in `RawChannel` with `checked_mul` / `checked_add` against channel buffer size before forming raw pointers or slices.

#### RT-5. [HIGH] Untrusted Peer-Writable `StdioPipe` Counters Can Panic Parent Services (`sys-tty`, `russhd`, `rmux`)
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/stdio_pipe.rs:167-236, 723-752`.
- **Mechanism**: `PipeBuffer::{assert_invariants, write, peek}` trust peer-writable `reader_counter` and `writer_counter` on the shared page; a malicious child setting `writer_counter < reader_counter` or `writer_counter - reader_counter > work_buf_len` panics `sys-tty` (shutting down the VM via `sys-init`), `russhd`, or `rmux`.
- **Fix**: Validate `writer_counter.wrapping_sub(reader_counter) <= work_buf_len` fallibly in `PipeBuffer`, returning a broken-pipe/corrupt-channel error instead of panicking.

#### RT-6. [MEDIUM-HIGH] Blocking `StdioPipe` Write in `rt.vdso` `DiagnosticGuard` Deadlocks Panicking Threads
- **Locations**: `src/sys/lib/rt.vdso/src/util/logging.rs:83-90, 263-301`.
- **Mechanism**: `_panic` (`DiagnosticGuard::write`) writes panic output through blocking `StdioPipe::write`, deadlocking the panicking thread before process exit whenever `stderr` is full or its lock is already held on the panicking stack.
- **Fix**: Use non-blocking best-effort `stderr` writes in `DiagnosticGuard` during panic reporting.

#### RT-7. [MEDIUM-HIGH] Blocking `child_stdin` Writes in `sys-tty` Freeze Kernel-Log Draining
- **Locations**: `src/sys/sys-tty/src/main.rs:188-232`.
- **Mechanism**: `sys-tty`'s `stdin_thread` performs blocking `child_stdin.write_all` on the sole thread draining `kernel_log_buf`, freezing kernel serial-log output whenever the console child stops reading `stdin`.
- **Fix**: Decouple `kernel_log_buf` draining from blocking `child_stdin` backpressure in `sys-tty`.

#### RT-8. [HIGH] `u32` Buffer-Length Truncation Overflow in Process `encode_args` / `encode_env` / `create_remote_args`
- **Locations**: `src/sys/lib/moto-rt/src/process.rs:376-472`; `src/sys/lib/rt.vdso/src/rt_process.rs:273-334`.
- **Mechanism**: `encode_args`, `encode_env`, and `create_remote_args` accumulate `needed_len` in an unchecked `u32` before allocating `needed_len as usize` and copying full `usize` slices, overflowing heap/shared-page buffers if total args/env reach `4 GiB`.
- **Fix**: Compute arg/env buffer lengths with checked `usize` arithmetic and reject payloads exceeding an explicit `ARG_MAX` bound (*vet any `moto-rt` change per `AGENTS.md` Note 4*).

#### RT-9. [HIGH] 100% CPU Spin in `rt::io_runtime` After Polled `ChildFd` Process Exits
- **Locations**: `src/sys/lib/rt.vdso/src/runtime.rs:397-417`.
- **Mechanism**: Once a polled `ChildFd` process exits, kernel `SysObject::done()` is permanently `true`, so `wait_handle.as_future().await` returns `Ok(())` immediately forever; `unmanaged_readiness_task` only terminates on `Err` or `Weak` drop, pegging `rt::io_runtime` at 100% CPU until the `ChildFd` is closed.
- **Fix**: Exit `unmanaged_readiness_task` (after latching readable/exit readiness) once the underlying child process has exited.

#### RT-10. [FIXED] [HIGH] `LocalRuntime` `SysHandleFuture` Drop Leaks Armed Wait Entries and Steals Process Wakeups

`SysHandleFuture::drop` previously left `inner.armed = true` and deferred
registration cleanup until the handle signaled, leaking cancelled
`Sender::send` and `PageWaitFuture` waits in `sys_handle_futures`, consuming
process-wide kernel wakeups for dropped waiters, and passing closed handles to
`SysCpu::wait`.

Each wait holds a weak reference to its owning runtime. The runtime indexes
waits by handle and registration sequence in a single ordered map. This
preserves registration order, needs no per-handle queue and makes cancellation
logarithmic in the number of waits. Only armed waits contribute to the kernel
list, with one entry per handle. Dropping a future removes its entry before
releasing its waker outside runtime borrows. The SDK and system tests cover
cross-context drops, reverse-order cancellation with live siblings, preserved
kernel-latched wakes, closed handles and repeated send and page-wait cancellation.

#### RT-11. [MEDIUM-HIGH] `LocalRuntime` `YieldToIo` Combinator Wakes Outer Task Header Instead of `cx.waker()`
- **Locations**: `src/sys/lib/moto-sdk/src/async_runtime/local_runtime.rs:1149-1169, 1325-1336`.
- **Mechanism**: `YieldToIo::poll` wakes the outer task header instead of `cx.waker()` (hanging inside `select!` / `FuturesUnordered` sub-wakers) and trips `debug_assert!` when two `join!` branches call `yield_to_io()` in the same outer poll.
- **Fix**: Clone/queue `cx.waker()` in `YieldToIo::poll` without assuming at most one `yield_to_io()` call per outer task poll.

#### RT-12. [HIGH] Missing `descriptor_count` / `on_last_close` on `RtTcpListener` and `RtTcpStream`
- **Locations**: `src/sys/lib/rt.vdso/src/net/rt_tcp.rs:307-368, 606-647`.
- **Mechanism**: Unlike `RtUdpSocket`, `RtTcpListener` and `RtTcpStream` omit `descriptor_count()`/`on_last_close()`, so closing the last FD fails to synchronously release ports (`EADDRINUSE` on immediate re-bind), stop `AcceptPump`, or wake concurrent blocked FD threads while background `Arc` upgrades remain alive.
- **Fix**: Implement `descriptor_count()` and `on_last_close()` on `RtTcpListener` and `RtTcpStream` to close the underlying socket/listener and wake blocked waiters immediately when the last user FD closes.

#### RT-13. [HIGH] Cancelled `FsClient` `ResponseFuture` Leaks Channel `IoPage`s Until Deadlock
- **Locations**: `src/sys/lib/moto-sdk/src/io/fs.rs:53-133`.
- **Mechanism**: `ResponseFuture` has no `Drop` impl, so dropping/cancelling an in-flight FS RPC leaks its `responses` map entry and any server-attached `IoPage` permanently until all 64 channel pages are exhausted (and hits `todo!()` at `io/fs.rs:120` on unexpected wire completions).
- **Fix**: Track cancelled request IDs on `ResponseFuture::drop` so `FsDriver` drains and frees late response `IoPage`s, and return errors instead of panicking on unexpected wire responses.

#### RT-14. [MEDIUM-HIGH] `AsyncFsClient::get()` `Relaxed` Pointer-Publication UB and Permanent Init-Error Latching
- **Locations**: `src/sys/lib/rt.vdso/src/rt_fs.rs:179-201`.
- **Mechanism**: `AsyncFsClient::get()` loads `ASYNC_CLIENT` with `Ordering::Relaxed` (missing `Acquire` ordering for the published allocation) and permanently latches `CLIENT_ERROR` after a single transient startup/OOM failure.
- **Fix**: Load `ASYNC_CLIENT` with `Ordering::Acquire` and allow retry on transient initialization failure (superseded if `AsyncFsClient` is deleted in **S-7**).

#### RT-15. [MEDIUM] `create_child_stdio` Leaks Allocated Parent Descriptors on Partial Failure
- **Locations**: `src/sys/lib/rt.vdso/src/stdio.rs:1485-1635`.
- **Mechanism**: If creating stdout or stderr fails after stdin's `ChildStdio` descriptor has already been installed in the parent FD table, `create_child_stdio` returns `Err` without closing the earlier descriptors.
- **Fix**: Wrap newly allocated parent stdio FDs in an RAII rollback guard until all three streams succeed.

#### RT-16. [MEDIUM-HIGH] Unauthenticated `strobe` Stats `CMD_REGISTER` and Unpruned Dead-PID Entries
- **Locations**: `src/sys/strobe/src/stats.rs:46-77`.
- **Mechanism**: `strobe`'s stats `CMD_REGISTER` handler performs no capability/role check, trusts client-supplied `provider_id` if `get_pid` fails, and never prunes dead provider PIDs.
- **Fix**: Gate `CMD_REGISTER` on peer role/capability using kernel-verified peer PIDs and prune dead provider registrations automatically.

#### RT-17. [MEDIUM-HIGH] Timeout-Free `Collector::paged_client` Unclamped Entry Counts and `stats::encode_fixed` Panic
- **Locations**: `src/sys/lib/moto-sdk/src/stats/userspace.rs:275-312`; `src/sys/lib/moto-sdk/src/stats/mod.rs:79-88`.
- **Mechanism**: `Collector::paged_client` calls `do_rpc(None)` with no timeout and trusts unclamped `num_entries` / `total_entries` from stats providers (risking infinite loops or OOM), while `stats::encode_fixed` panics (`assert!`) instead of truncating oversized strings.
- **Fix**: Enforce per-RPC timeouts and entry/progress bounds in `Collector::paged_client`, and truncate on UTF-8 char boundaries in `stats::encode_fixed`.

#### RT-18. [MEDIUM] Non-Char-Boundary UTF-8 Truncation in `moto_sdk::log::LogRequest::prepare` Disconnects Logging Services
- **Locations**: `src/sys/lib/moto-sdk/src/log.rs:271-276`.
- **Mechanism**: `LogRequest::prepare` slices `> 4064`-byte log messages at a fixed byte index without `floor_char_boundary`, sending invalid UTF-8 when splitting a multi-byte character and causing `strobe` to disconnect the logging service permanently.
- **Fix**: Truncate oversized log payloads at `payload.floor_char_boundary(MAX_PAYLOAD)`.

#### RT-19. [MEDIUM] Empty/Comment Command String Panics `sys-init`
- **Locations**: `src/sys/sys-init/src/main.rs:164-170`.
- **Mechanism**: `shell_words::split` returns `Ok(vec![])` on whitespace or comment-only command strings, panicking on `&words[0]`.
- **Fix**: Reject empty `words` slices with a configuration error instead of indexing `words[0]`.

#### RT-20. [MEDIUM] `dns-resolver` Single-Pass `parse_response` Drops Out-of-Order `CNAME` Target Records
- **Locations**: `src/sys/dns-resolver/src/dns.rs:242-298`.
- **Mechanism**: Single-pass `parse_response` drops `A`/`AAAA` Answer RRs that appear before the `CNAME` RR introducing their owner name in the same DNS packet.
- **Fix**: Resolve the `CNAME` chain (`<= 16` hops) to a fixed point of accepted owner names before collecting `A`/`AAAA` records.

#### RT-21. [FIXED] [MEDIUM-HIGH] Safe `RtVdsoVtable::get()` Exposes Mutable VDSO Function Table and Unmapped Fixed Addresses Off-Motor (GitHub #51)
- **Locations**: `src/sys/lib/moto-rt/src/{lib.rs, error.rs, fs.rs, poll.rs, time.rs}`; `src/sys/sys-io/src/rt_vdso.rs`; `src/sys/sys-io/src/runtime/fs/spawn/vdso.rs`; `src/sys/lib/rt.vdso/src/main.rs`; `src/sys/lib/moto-sys/src/lib.rs`.
- **Mechanism**:
  1. **Intra-process safe-Rust UB on Motor OS**: `RtVdsoVtable` (`#[doc(hidden)] pub struct`) exposed ~85 `pub AtomicU64` function-pointer slots through safe `pub fn RtVdsoVtable::get() -> &'static Self` (alongside safe `pub fn init()`, `internal_helper()`, and unchecked `unsafe { ... unwrap_unchecked() }` inside exported `to_result!`), and `RT_VDSO_VTABLE_VADDR` (`0x21fe_ffff_f000`) stayed mapped `F_READABLE | F_WRITABLE` for the lifetime of every process.
  2. **Host-target / Miri fixed-address dereference**: Neither `moto-rt` nor `moto-sys` rejected non-Motor targets at compile time, allowing safe Rust on Linux or Miri to call VDSO wrappers, shared-page accessors, and raw `syscall` wrappers referencing fixed Motor OS virtual addresses (`0x21fe_ffff_f000` / `0x3f7f_ffe0_0000`).
- **Fix**: Marked `RtVdsoVtable::get`, `moto_rt::init`, and `moto_rt::internal_helper` `unsafe` and made `to_result!` safe/checked in `moto-rt 0.17.10`; enforced once-only `rt.vdso::motor_start` execution via `logging::init()`, populated `RT_VDSO_VTABLE_VADDR` via an exhaustive `RtVdsoVtable` struct initializer and sealed it read-only during bootstrap, and shared `sys-io`'s sealed read-only vtable page directly into spawned child processes; and added `#[cfg(not(target_os = "motor"))] compile_error!(...)` to both `moto-rt 0.17.10` and `moto-sys 0.5.0`. Exercised by cross-target `compile_fail`/`no_run` doctests, `--features rustc-dep-of-std` compile check, and isolated host rejection checks, `sys-io`'s `vdso_vtable_readonly` boot self-test, and `systest` copy-out, `to_result!`, `reinit_vdso`, and Ring-3 write-fault checks (cross-process kernel `shared:` writable-amplification tracked separately as **K-21**).

---

## 2. Material Performance & Boot-Latency Issues

### 2.1 Boot-Time, Process-Spawn & Core Services

#### P-1. 64 Serialized 4 KiB VirtIO Reads at Boot for Unused `BlockCache::pinned_blocks`
- **Locations**: `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:579-594`.
- **Bottleneck**: Before `sys-io` starts `sys-init`, every `MotorFs` mount issues 64 sequential single-block VirtIO reads (64 queue kicks/VM exits/IRQs) and pins 256 KiB of RAM in `pinned_blocks`, even though clean boots inspect only 1 block (`txn_log_start`) and `pinned_blocks` is never read again after `open()`.
- **Fix**: Delete `pinned_blocks` (**S-19**), reading `txn_log_start` once and batch-reading replay blocks only when the journal is dirty.

#### P-2. 8× Full 64-Page `FsClient` Setups at Boot in `strobe::io_thread`
- **Locations**: `src/sys/strobe/src/io_thread.rs:46-105`.
- **Bottleneck**: `strobe` constructs and tears down two `LocalRuntime` + 64-page `io_channel` instances per initial log file (8× at boot).
- **Fix**: Keep one persistent `(LocalRuntime, FsClient)` across `strobe::io_thread`'s lifetime.

#### P-3. Unused `Stdio::piped()` Shared-Memory Allocations per Daemon in `sys-init`
- **Locations**: `src/sys/sys-init/src/main.rs:174-183`.
- **Bottleneck**: `sys-init::spawn_service` allocates 3 shared-memory `Stdio::piped()` pairs per service and immediately drops `_child`, wasting boot allocations and leaving daemons with broken `E_BAD_HANDLE` pipes.
- **Fix**: Spawn headless background services with `Stdio::null()`.

#### P-4. 6–7 Sequential FS RPCs per `Command::spawn` in `rt.vdso`
- **Locations**: `src/sys/lib/rt.vdso/src/rt_process.rs:433, 586-610`; `src/sys/sys-io/src/runtime/fs/spawn.rs`.
- **Bottleneck**: Every `Command::spawn` executes `stat` -> (`$PATH` `stat`) -> `open` -> `metadata` -> 4-byte `read` (magic check) -> duplicate `metadata` -> `CMD_SPAWN` across IPC.
- **Fix**: Pass the resolved path (or `entry_id` from a single `stat`) directly to `CMD_SPAWN`, returning a distinct shebang response for `#!` scripts so native ELF spawns take 1–2 RPCs (paired with **S-18** for `rt.vdso` template caching).

#### P-5. Per-Lookup `moto_dns::Client` IPC Connection Setup/Teardown in `rt.vdso`
- **Locations**: `src/sys/lib/rt.vdso/src/net/rt_net.rs:139`.
- **Bottleneck**: `rt_net::dns_lookup` connects and tears down a fresh `moto_dns::Client` IPC channel on every `ToSocketAddrs` / `getaddrinfo` lookup.
- **Fix**: Reuse a persistent process-wide `moto_dns::Client` connection (reconnecting on channel disconnect).

#### P-6. `dns-resolver` Per-Query Disk Re-Read and TOML Re-Parse of Config and `hosts` Files
- **Locations**: `src/sys/dns-resolver/src/{bridge.rs:34, config.rs:108}`.
- **Bottleneck**: Every incoming DNS query re-reads and re-parses `hosts`, `sys-net.toml`, and `dhcp.toml` from disk.
- **Fix**: Cache parsed resolver configuration and `hosts` entries in memory, refreshing `dhcp.toml` only on mtime or TTL expiry.

#### P-7. Sequential `A` Then `AAAA` Upstream UDP Queries in `dns-resolver`
- **Locations**: `src/sys/dns-resolver/src/dns.rs:69`.
- **Bottleneck**: `dns-resolver` awaits upstream `A` and `AAAA` UDP queries sequentially, doubling WAN DNS lookup latency.
- **Fix**: Send and await `A` and `AAAA` queries concurrently on a single UDP socket.

### 2.2 Userspace Allocator, vDSO, Async Runtime & Stdio

#### P-8. Userspace Double-Zeroing of Every `> 4 KiB` `GlobalAlloc::alloc_zeroed`
- **Locations**: `src/sys/lib/rt.vdso/src/rt_alloc.rs:19-27, 117-122`; `src/sys/lib/frusa/src/lib.rs`.
- **Bottleneck**: Neither `BackEndAllocator`, `Frusa4K`, nor `CachedAlloc` overrides `GlobalAlloc::alloc_zeroed`, causing Rust's default implementation to `memset` pages just zeroed by the kernel in `PageTable::map_page`.
- **Fix**: Implement `alloc_zeroed` on `BackEndAllocator` (fresh `SysMem::alloc` pages are kernel-zeroed) and forward `> 4 KiB` `alloc_zeroed` requests directly in `Frusa4K` and `CachedAlloc`.

#### P-9. 4 Heap Allocations and `BTreeMap` Churn per `LocalRuntime::spawn`
- **Locations**: `src/sys/lib/moto-sdk/src/async_runtime/local_runtime.rs:884-908`.
- **Bottleneck**: Every `LocalRuntime::spawn` performs 4 heap allocations (`oneshot`, `Box::pin(f)`, `Box::pin(wrapper)`, `Arc<MotoWaker>`) plus `BTreeMap` insert, per-poll lookup, and remove.
- **Fix**: Unify `Task` and `MotoWaker` into a single intrusive `Arc<Task>` node (and add `spawn_detached` skipping `oneshot`).

#### P-10. [FIXED] Per-Interrupt `SysHandleFuture` Allocation in `Virtqueue::reclaim_task`

`Virtqueue::reclaim_task` previously constructed and dropped a fresh
`SysHandleFuture` via `wait_handle.as_future()` on every VirtIO interrupt. It
now creates one `SysHandleFuture` before entering its reclaim loop and calls
`rearm()` after each completed wait (with **IO-7** / **RT-10**).

#### P-11. `NetPool` Eager `1 -> 0` 65-Page `io_channel` & OS-Thread Teardown
- **Locations**: `src/sys/lib/rt.vdso/src/net/pool.rs:133-288`; `src/sys/lib/moto-sdk/src/io/net/channel.rs:1624-1648`.
- **Bottleneck**: Closing the last active socket immediately destroys the 65-page (`260 KiB`) `io_channel` and kills its worker OS thread, forcing processes like `dns-resolver` (which opens and closes one `UdpSocket` per query) to pay full thread + 65-page shared-memory setup/teardown on every query.
- **Fix**: Retain one warm `NetChannel` per process (and multiplex `NetDriver`s onto `rt::io_runtime`, **S-8**).

#### P-12. Double `Vec` Heap Allocation on Every `readv` / `writev` Across `moto-rt` and `rt.vdso`
- **Locations**: `src/sys/lib/moto-rt/src/fs.rs:254-307`; `src/sys/lib/rt.vdso/src/posix.rs:146-196`.
- **Bottleneck**: Vectored I/O allocates temporary `Vec`s on both sides of the vDSO vtable boundary instead of passing ABI-compatible `(ptr, len)` `IoSlice` descriptors directly.
- **Fix**: Pass `(iov_ptr, iov_cnt)` directly across the vDSO entry point without intermediate `Vec` conversions (*vet `moto-rt` ABI touch per `AGENTS.md` Note 4*).

#### P-13. Unconditional `SysCpu::sched_yield()` on Every `StdioImpl::write` and `flush`
- **Locations**: `src/sys/lib/rt.vdso/src/stdio.rs:215, 226, 674, 866`.
- **Bottleneck**: Every write/flush to `stdout` or `stderr` — including `Stdio::null()` and non-blocking descriptors — issues a `SysCpu::sched_yield()` syscall after `StdioPipe` already woke the peer via `SysCpu::wake`, throttling pipe, TUI, and SSH output throughput.
- **Fix**: Remove redundant `SysCpu::sched_yield()` calls from `StdioImpl::write`, `flush`, and stdio relay loops.

### 2.3 Kernel SMP, Memory Management & Syscall Hot Paths

#### P-14. Burst-Wake Idle-CPU Convoy and Duplicate IPI Storm
- **Locations**: `src/sys/kernel/src/sched/scheduler.rs`; `src/sys/kernel/src/sched/idle.rs`.
- **Bottleneck**: Because an idle CPU's bit in the idle bitmap stays set until the target vCPU exits `hlt` (~25 µs), burst wakes (e.g., `futex_wake_all`) repeatedly pick the *same* lowest-numbered idle CPU and send `N` duplicate wakeup IPIs while other idle CPUs stay asleep.
- **Fix**: Atomically claim or rotate target bits in the idle bitmap on wakeup dispatch so concurrent burst wakes fan out across distinct idle CPUs without duplicate IPIs.

#### P-15. Global `KERNEL_STATS` `Arc` Refcount Bouncing on Every IRQ, Tick, and Wait
- **Locations**: `src/sys/kernel/src/xray/stats.rs:1098` (24 hot kernel call sites).
- **Bottleneck**: Calling `kernel_stats()` clones the global `Arc<KProcessStats>` (2 atomic RMWs per call, 4–6 global cacheline bounces per timer IRQ) when `kernel_stats_ref() -> &'static KProcessStats` already exists.
- **Fix**: Replace `kernel_stats()` calls with `kernel_stats_ref()`.

#### P-16. Per-Process `PerCpuStats` 84-Metric Allocation Bloat for Kernel-Only Counters
- **Locations**: `src/sys/kernel/src/xray/stats.rs:390-460`.
- **Bottleneck**: Every process allocates all 84 kernel metrics per CPU (`11.2 KiB`/process on 16 CPUs), even though ~89% of counters are kernel-only and permanently zero on user processes.
- **Fix**: Split the ~12 per-process counters from global kernel-only counters and make the metric catalog `static`.

#### P-17. Silent Single-Page Truncation of Process CPU Stats in `fill_percpu_stats_page`
- **Locations**: `src/sys/kernel/src/xray/stats.rs:1147-1175`.
- **Bottleneck**: `fill_percpu_stats_page` stops without indication once a single 4 KiB page fills (truncating after ~14 processes on 16 CPUs or ~6 processes on 32 CPUs).
- **Fix**: Add cursor-based pagination to `get_percpu_stats_v1` so userspace collectors read all active processes cleanly.

#### P-18. Spinlock-Held Eager Page Zeroing and Missing `total_small_pages()` Preflight
- **Locations**: `src/sys/kernel/src/mm/virt.rs:421-506`; `src/sys/kernel/src/mm/virt_intrusive.rs:477-545`.
- **Bottleneck**: Eager allocations zero backing frames while holding `used_segments.lock()` and lack a preflight check against `phys::total_small_pages()` (allowing impossible requests to trigger OOM kills before failing).
- **Fix**: Preflight eager page counts against `total_small_pages()` and allocate/zero frames outside `used_segments.lock()`.

#### P-19. Unbatched Per-Page TLB Shootdowns in `share_range_with`
- **Locations**: `src/sys/kernel/src/mm/virt_intrusive.rs:885-924`.
- **Bottleneck**: `share_range_with` calls `remap_page` in a per-page loop, issuing one cross-CPU TLB shootdown IPI per 4 KiB page across 64-page `io_channel` setups.
- **Fix**: Batch PTE updates in `share_range_with` and issue a single range TLB invalidation after updating the range.

#### P-20. Full-CR3 TLB Flushes on Small 2 MiB Huge-Page Unmaps
- **Locations**: `src/sys/kernel/src/arch/x64/paging.rs:692-712, 1006`.
- **Bottleneck**: Unmapping even a single 2 MiB huge page passes `num_pages` in 4 KiB units (`512 > 33`), triggering a full CR3 flush instead of one `invlpg`.
- **Fix**: Count invalidated TLB leaf entries rather than 4 KiB sub-pages when choosing between `invlpg` and full CR3 reload.

#### P-21. `Slab4096` Linear Bitmap Scan From Index 0 on Every Allocation
- **Locations**: `src/sys/kernel/src/mm/slab.rs:180`.
- **Bottleneck**: `Slab4096::alloc` linearly scans full bitmap words from index 0 on every slab allocation.
- **Fix**: Track a `next_word: AtomicU8` hint in `Slab4096` updated on allocation and free.

#### P-22. Per-Handle `wait_objects` Spinlock Thrashing in `SysCpu::wait`
- **Locations**: `src/sys/kernel/src/uspace/sys_cpu.rs:80-110, 159`.
- **Bottleneck**: `SysCpu::wait` acquires and releases `wait_objects.lock()` `H + W` times per syscall (`H` waited handles + `W` woken handles).
- **Fix**: Batch handle resolution and wake acknowledgments under two lock holds per `SysCpu::wait`.

#### P-23. Heap Allocation Churn in `SysObj` URL Parsing
- **Locations**: `src/sys/kernel/src/uspace/sys_obj.rs`.
- **Bottleneck**: `SysObj` URL parsing performs 5–6 small kernel-heap allocations (`String`/`Vec`) on every IPC `get`/`create`/`listen` call.
- **Fix**: Parse and validate `SysObj` URL slices in-place using a bounded stack buffer.

### 2.4 `sys-io` Demand Pager, Storage & Networking Hot Paths

#### P-24. Per-Fault `SysMem::map` / `unmap` TLB Shootdowns for `PageBuf` in `sys-io`'s Demand Pager
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn/pager.rs:163-191, 299`; `src/sys/sys-io/src/runtime/fs/spawn.rs:147`.
- **Bottleneck**: Every multi-page demand fault (`8..128 KiB`) allocates and frees a temporary `PageBuf` via `SysMem::map` + double-zero + `SysMem::unmap` (cross-CPU TLB shootdown across `sys-io` threads), while 1-page faults issue a redundant 1-block `fs.prefetch` before `read_exact_at`.
- **Fix**: Reuse a small bounded pool of `128 KiB` `PageBuf`s in `Pager` and skip `prefetch` when `first_key == last_key`.

#### P-25. `#[async_trait]` Heap Boxing on Concrete `FS` Enum in `sys-io`
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:137-371`; `src/sys/lib/motor-fs/src/fs.rs:569, 959`.
- **Bottleneck**: `dyn FileSystem` is unused in `sys-io`, yet `#[async_trait]` heap-boxes every `MemFs` operation and double-boxes every `MotorFs` 4 KiB chunk (with `MotorFs::copy_file_range`'s `[u8; 4096]` future exceeding 4 KiB and triggering `SysMem::map`/`unmap` TLB shootdowns per chunk).
- **Fix**: Use native `async fn` / concrete `FS` dispatch without `Box<dyn Future>` boxing (paired with **S-20**).

#### P-26. Redundant `Entry` Block Fetches and `get_empty_block` Double-Buffer CoW in `MotorFs`
- **Locations**: `src/sys/lib/motor-fs/src/fs.rs:571-595`; `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:902-907`.
- **Bottleneck**: `MotorFs` metadata/write paths fetch and validate the same `Entry` block up to 4 times per RPC, while `BlockCache::get_empty_block` zeroes a clean block only for the caller to immediately CoW-allocate and zero a second dirty block.
- **Fix**: Pass already-fetched `CachedBlock`s into `check_access`/`lookup_child`. (**Partially fixed** by **IO-5**: `BlockCache::get_empty_block` now clears the dirty buffer directly, skipping clean-buffer allocation/zeroing on a miss and skipping the before-image copy on a hit.)

#### P-27. Per-Batch Detached 500 ms Flush-Timer Task Spawns in `MotorFs` `TxnLogger`
- **Locations**: `src/sys/lib/motor-fs/src/txn_log.rs:172`.
- **Bottleneck**: `TxnLogger` spawns a fresh detached 500 ms timer task on every transaction batch even when the batch flushes immediately before the timer expires.
- **Fix**: Drive batch flush deadlines from a single reusable timer inside `committer_task`.

#### P-28. Vsock 3× RX Wakeup Amplification and Per-Page `CreditUpdate` Traffic
- **Locations**: `src/sys/sys-io/src/runtime/vsock.rs:1237, 1451, 2138`.
- **Bottleneck**: Vsock triggers 3 `state_notify.notify_one()` wakeups per incoming RX frame and emits a `CreditUpdate` VirtIO frame on every single 4 KiB page consumed.
- **Fix**: Coalesce vsock RX notifications into one wakeup per frame and watermark `CreditUpdate` emissions (e.g., at 25% of `buf_alloc`).

#### P-29. O(N) TCP Socket Scans on Unmatched SYNs and Ephemeral Port Probes
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/tcp.rs:131, 194`; `src/sys/sys-io/src/runtime/net.rs:942`.
- **Bottleneck**: Because `DemuxIndex` does not index listening/bound local TCP ports by port, `netstack` linearly scans all sockets before unmatched-SYN `RST` rate limiting and `net.rs` linearly scans all sockets on every ephemeral TCP port probe.
- **Fix**: Index bound/listening local TCP ports in `DemuxIndex` (paired with **S-1** and **S-24**) so listener lookup and ephemeral port conflict checks are O(1) while unmatched-SYN rate limiting runs without scanning sockets.

---

## 3. High-Leverage Architectural & Code Simplifications

Each item below is a single cohesive simplification scoped for an incremental 100–300 LOC patch.

#### S-1. Table-Driven TCP Passive Open in `moto-netstack` (~1,500 LOC & ~1 MiB/Listener Removed)
- **Current complexity**: `moto-netstack` requires a full pre-allocated `tcp::Socket` (16 KiB RX/TX buffers) in `State::Listen` for every concurrent handshake (`sys-io/src/runtime/net/{tcp_listener.rs, tcp_listener/backlog.rs, tcp_listener/half_open.rs, socket/tcp.rs}`, ~2,500 LOC). Each listener pre-spawns up to 64 full sockets + async tasks, manually evicts half-open sockets, and switches to SYN cookies when all 64 slots fill.
- **Simplification**: Add a lightweight passive-open listener entry + bounded mini-request table (with seamless SYN-cookie overflow incorporating **IO-18**) directly in `moto-netstack`'s `Interface`, instantiating a `tcp::Socket` only upon valid 3WHS completion and deleting `half_open.rs` and `backlog.rs`.

#### S-2. Single Per-Stream Event Loop and Shared `StreamChannelIo` Across TCP and Vsock (~700 LOC Removed)
- **Current complexity**: Active TCP connections spawn 5 cooperative tasks and Vsock connections spawn 4 tasks on the same single-threaded `LocalRuntime`, coordinating via `Rc<RefCell<...>>`, `state_notify`, and `output_lock` while duplicating `io_channel` stream framing, subchannel page allocation, and TX queuing across `socket/tcp.rs` and `vsock.rs`.
- **Simplification**: Drive each TCP or Vsock stream from one per-stream `select!` loop backed by a shared `StreamChannelIo` helper enforcing `get_remote_page`, `subchannel_mask` validation, and bounded TX queues (**IO-1**, **IO-11**, **IO-20**).

#### S-3. Shared `io_channel` Listener-Pool Supervisor With OOM Backoff for `FS_URL` and `NET_URL` (~200 LOC Removed)
- **Current complexity**: `fs.rs` and `net.rs` maintain separate `io_channel::listen` pool supervisors (causing **IO-10**'s recursive `fs.rs` OOM spin-bomb) and pre-fill 64-element `mpsc` channels with `()` tickets per connection.
- **Simplification**: Extract one iterative `io_channel` listener supervisor with OOM backoff and a lightweight counter+`LocalNotify` semaphore shared by `FS_URL` and `NET_URL`.

#### S-4. Delete Unused `src/sys/lib/timeq` Crate (~135 LOC Removed)
- **Current complexity**: `src/sys/lib/timeq` (135 LOC) has zero callers across the workspace.
- **Simplification**: Remove the unused `timeq` crate from `src/sys/lib/` and workspace manifests.

#### S-5. Prune Dead `Select` Scaffolding From `moto_sdk::mpmc` (~350 LOC Removed)
- **Current complexity**: `moto-sdk/src/mpmc` retains ~350 LOC of unused multi-channel `Select` scaffolding with no callers.
- **Simplification**: Remove the dead `Select` modules and helpers from `moto_sdk::mpmc`.

#### S-6. Remove Legacy `io_channel::{ClientConnection, ServerConnection}` Duplicate Implementation (~500 LOC Removed)
- **Current complexity**: `moto-sdk/src/ipc/io_channel.rs` (2,089 LOC) maintains two parallel ring/page implementations: legacy `ClientConnection`/`ServerConnection` (used only by `NetChannel` and `icmp.rs`, with `listen()` constructing and `ManuallyDrop`-dismantling `ServerConnection`) alongside `Arc<IoChannelImpl>` `(Sender, Receiver)`.
- **Simplification**: Expose non-blocking `try_send`/`try_recv`/`try_alloc_page` on `(Sender, Receiver)`, migrate `NetChannel` and `icmp.rs`, and delete `ClientConnection`/`ServerConnection`.

#### S-7. Make `moto_sdk::io::fs::FsClient` `Send + Sync` and Delete `rt_fs::AsyncFsClient` Task-Channel Proxy (~300 LOC Removed)
- **Current complexity**: `FsClient` uses `!Send` `RefCell`, forcing `rt.vdso/src/rt_fs.rs` to maintain the `AsyncFsClient` task-hopping proxy with `unsafe` cross-thread raw-pointer buffer passing (**RT-14**).
- **Simplification**: Split `FsClient` into `Send + Sync` `(Arc<FsClient>, FsDriver)` (matching `(NetClient, NetDriver)`), letting caller threads enqueue FS requests directly and deleting `AsyncFsClient`.

#### S-8. Multiplex `rt.vdso` `NetPool` / `NetDriver` Onto `rt::io_runtime` (~200 LOC Removed)
- **Current complexity**: `rt.vdso` runs a separate thread-per-4-sockets `LocalRuntime` pool in `net/pool.rs` alongside `rt::io_runtime`, driving `NetPool`'s eager `1 -> 0` OS-thread teardown (**P-11**).
- **Simplification**: Run `NetDriver` tasks on `rt::io_runtime` and remove `net/pool.rs`'s dedicated worker-thread pool.

#### S-9. Unify `stdio_relay.rs` OS-Thread Relays With `rt::io_runtime` Async Stdio Tasks (~150 LOC Removed)
- **Current complexity**: `rt.vdso` maintains two separate stdio relay implementations: dedicated OS threads in `stdio_relay.rs` and async tasks in `stdio.rs`.
- **Simplification**: Consolidate stdio relay forwarding onto `rt::io_runtime` async tasks and delete `stdio_relay.rs`.

#### S-10. Consolidate `rt.vdso` `net/blocking.rs` and Custom Wakers Onto `sync_bridge` (`WaitSet` + `AtomicNotify`) (~150 LOC Removed)
- **Current complexity**: `rt.vdso/src/net/blocking.rs` duplicates `moto_sdk::async_runtime::sync_bridge`'s futex blocking poll bridge while `rt.vdso` defines 6 separate custom `RawWaker` implementations.
- **Simplification**: Merge `net/blocking.rs` into `sync_bridge` and standardize custom wakers on `WaitSet` + `AtomicNotify`.

#### S-11. Eliminate `StaticPerCpu::get_per_cpu() -> &'static mut T` Aliasing UB in `util/percpu.rs` (~60 LOC Net Cleanup)
- **Current complexity**: `StaticPerCpu::get_per_cpu()` hands out `&'static mut T` from `&self` and is called reentrantly from IRQ handlers on `Scheduler` and `X2APIC`, creating concurrent aliasing `&mut` references.
- **Simplification**: Make `StaticPerCpu` return `&'static T` only, moving `Scheduler`'s two local load counters onto `sched_loop`'s stack and using `&self` / direct MSR accesses on `X2APIC`.

#### S-12. Eliminate Kernel `Process::get_mut` and `Thread::get_mut` `&mut`-From-`&` UB (~150 LOC Net Cleanup)
- **Current complexity**: `Process::get_mut` and `Thread::get_mut` (`uspace/process.rs`) manufacture `&mut` references from `&self` via `UnsafeCell` casts across concurrent thread/process operations.
- **Simplification**: Wrap mutable `Process` and `Thread` lifecycle state in `SpinLock<ProcessInner>` / `SpinLock<ThreadInner>` + `UnsafeCell<ThreadControlBlock>`, transition `ProcessStatus` to `Exiting(code)` as soon as `threads.is_empty()`, and tie `DebugSession` (`Weak<Process>`) detach/resume to `Process::release_object`.

#### S-13. Replace Dual-Map `sched/timers.rs` With a Single `BTreeMap<(Instant, u64), Job>` (~100 LOC Removed)
- **Current complexity**: `src/sys/kernel/src/sched/timers.rs` maintains two synchronized maps (`BTreeMap<Instant, BTreeSet<u64>>` + `BTreeMap<u64, Timer>`) plus unused `Ord` implementations.
- **Simplification**: Store `(Instant, timer_id) -> Job` in one `BTreeMap<(Instant, u64), Job>` (passing `(Instant, u64)` handles directly to `cancel_timer`).

#### S-14. Replace 30-Lock `mm/cache.rs::SegmentCache` With Exact-Size `KernelStackCache` (~120 LOC & 33%–43% Kernel-Stack RAM Saved)
- **Current complexity**: `SegmentCache` embeds 30 power-of-two `SpinLock<Vec<...>>` buckets inside every `UserAddressSpace` (~700 bytes), 29 of which are permanently unused, forcing kernel stacks (`6` pages release / `10` pages debug) to round up to `8` / `16` pages.
- **Simplification**: Replace `SegmentCache` with a ~40-line exact-size `KernelStackCache`, shrinking `UserAddressSpace` and saving 2 physical frames per thread in release (6 in debug).

#### S-15. Consolidate `arch/x64/paging.rs` Page-Table Walkers and Inline `SpinLock<PageTableImpl>` (~160 LOC Removed)
- **Current complexity**: `paging.rs` duplicates 4-level page-table walks across `user_phys_addr`, `virt_to_phys`, `is_readable`, `leaf_kind`, and `copy_from_user`, and heap-boxes `PageTable` via `UnsafeRef<SpinLock<PageTableImpl>>`.
- **Simplification**: Implement `read_from_user_into` via `pin_user_page` (deleting `PageTable::copy_from_user` and `user_phys_addr`), unify the remaining page-table walks into one helper, and inline `SpinLock<PageTableImpl>` directly inside `PageTable`.

#### S-16. Share One Direct-Map Intrusive Node Slab in `mm/virt_intrusive.rs` (~70 LOC Removed)
- **Current complexity**: `mm/virt_intrusive.rs` duplicates two identical direct-map intrusive node slabs (`PageAllocatorInner` and `SegmentMap`).
- **Simplification**: Extract one shared 45-line generic direct-map intrusive node slab in `virt_intrusive.rs`.

#### S-17. Delete Dead `PageSize*` Types in `kernel::mm` (~50 LOC Removed)
- **Current complexity**: `src/sys/kernel/src/mm/mod.rs:83-150` retains unused `PageSize*` trait/struct definitions with zero callers.
- **Simplification**: Remove the dead `PageSize*` types from `mm/mod.rs`.

#### S-18. Consolidate `sys-io`'s Three ELF Parsers Into `spawn/elf.rs` and Pre-Relocate `rt.vdso` Once at Boot (~300 LOC Removed)
- **Current complexity**: `sys-io` links `third_party/elfloader` solely to re-parse and re-relocate `rt.vdso` (`rt_vdso.rs`, `spawn/vdso.rs`) on every child spawn alongside its own `spawn/elf.rs` parser (**P-4**).
- **Simplification**: Parse `rt.vdso` once at boot using `spawn/elf.rs`, cache a pre-relocated writable segment template for child spawns, and remove the `third_party/elfloader` dependency from `sys-io`.

#### S-19. Delete Unused `BlockCache::pinned_blocks` (~70 LOC Removed)
- **Current complexity**: `moto-sdk/src/async_fs/block_cache.rs` maintains `pinned_blocks` state populated by 64 serialized VirtIO reads at mount (**P-1**) that is never accessed after initialization.
- **Simplification**: Remove `pinned_blocks` from `BlockCache` and read journal blocks directly during `TxnLogger` replay only when needed.

#### S-20. Unify `copy_file_range` Above `FileSystem` and Share `async_fs::checks` Policy Helpers (~180 LOC Removed)
- **Current complexity**: `MotorFs` and `MemFs` each implement `copy_file_range` (with `MotorFs::copy_file_range` holding a 4 KiB array across `.await`, **P-25**, and diverging on partial-write error semantics) and duplicate chmod/create/move validation checks.
- **Simplification**: Implement `copy_file_range` once at the `sys-io` `FS` layer using reusable page buffers and share pure validation helpers in `moto_sdk::async_fs::checks`.

#### S-21. Replace `stats_server.rs` Dual Throwaway `LocalRuntime` Scrapes With One Persistent Channel (~80 LOC Removed)
- **Current complexity**: `sys-io/src/stats_server.rs` constructs two throwaway `LocalRuntime::new()` instances on every stats scrape.
- **Simplification**: Query `sys-io:runtime` over one persistent cross-thread stats channel initialized at startup.

#### S-22. Delete Dead Helpers in `sys-io/src/util.rs` (~110 LOC Removed)
- **Current complexity**: `sys-io/src/util.rs:52-160` (109 LOC) has no callers.
- **Simplification**: Remove the unused helpers from `sys-io/src/util.rs`.

#### S-23. Remove Unused `crc` Dependency and Dead `city_hash.rs` Variants in `motor-fs` (~500 LOC Removed)
- **Current complexity**: The `crc` dependency in `motor-fs/Cargo.toml` and ~500 LOC of unused hash variants in `motor-fs/src/city_hash.rs` have no callers.
- **Simplification**: Remove `crc` from `motor-fs/Cargo.toml` and prune unused functions from `motor-fs/src/city_hash.rs`.

#### S-24. Eliminate Shadow CIDR, Routing, and Port Tables in `sys-io` Duplicating `moto-netstack` (~300 LOC Removed)
- **Current complexity**: `sys-io/src/runtime/net.rs` and `net/device.rs` maintain parallel `ip_addresses: HashMap<IpCidr, usize>`, `ipv4_routes`, `ipv6_routes`, `assigned_tcp_ports`, and `assigned_udp_ports` structures mirroring state already owned and indexed by `moto-netstack`'s `Interface` (`ip_addrs`, `routes`, `DemuxIndex`).
- **Simplification**: Query `moto-netstack`'s `Interface` and `SocketSet`/`DemuxIndex` directly as the single source of truth for local address ownership, route selection, and port binding.
