# Motor OS Core Crates Review (2026-12-09)

## Scope & Methodology

This review covers Motor OS's core subsystems under `src/sys/`:
- **Kernel**: `src/sys/kernel` (`arch/x64`, `sched`, `mm`, `uspace`, `xray`, `util`, `init`) and
  `src/sys/lib/moto-sys`.
- **I/O Subsystem & Storage**: `src/sys/sys-io` (filesystem runtime, ELF spawn/demand pager,
  TCP/UDP/ICMP runtime, vsock, `moto-netstack`), `src/sys/lib/motor-fs`, `src/sys/lib/memfs`, and
  `src/sys/lib/virtio-async`.
- **Userspace Runtime, SDK & Core Services**: `src/sys/lib/rt.vdso`, `src/sys/lib/moto-sdk`,
  `src/sys/lib/moto-rt`, `src/sys/lib/frusa`, `src/sys/lib/moto-dns`, `src/sys/lib/timeq`,
  `src/sys/sys-init`, `src/sys/sys-tty`, `src/sys/strobe`, and `src/sys/dns-resolver`.

**Filtering criteria**:
- **Included**: Material security vulnerabilities, memory-safety/UB bugs, privilege escalations,
  unprivileged VM-halt/panic/hang vectors, protocol/data-corruption bugs, significant
  performance/boot-latency bottlenecks, and high-leverage architectural/code simplifications aligned
  with Motor OS's priorities (*security first, correctness second, simple/clean code third*).
- **Excluded**: Minor style issues and items tracked separately in `docs/plans/sched-followup.md`,
  `docs/plans/networking-remaining-steps.md`, and `docs/plans/boot-time.md`. Open items from the
  former `docs/plans/future-work.md` have been merged into the sections below (with **IO-7**,
  **IO-8**, and **IO-9** identifying the root causes of its VirtIO/WireGuard stall investigations).
- **Governance note (`AGENTS.md`)**: Fixes that touch `src/sys/lib/moto-rt` or introduce static
  variables under `src/sys/` require explicit vetting before implementation. Every not-yet-fixed
  item below is **one logical issue** scoped for a focused 100–300 LOC patch with tests wired into
  `src/tests/core-test.sh` / `src/tests/full-test.sh`.

---

## Executive Summary — Top Priorities

1. **Unprivileged (`MOTOR_OS_CAPS=0`) Ring-0 Memory Corruption, Hardware Protection Bypass, Crypto
   Leakage, and VM-Halt Vectors**:
   - Userspace can unmap its own live `UserStack` via `SysMem::unmap`, causing Ring 0 to write
     `current_cpu` into a freed/reallocated physical page (**K-1**, fixed).
   - `syscall_handler_asm` overwrites popped user `r11` (`RFLAGS`) with stale `tcb.rflags`, latching
     `RFLAGS.DF = 1` across future syscalls and silently corrupting userspace `memcpy`/`memset`
     (**K-2**, fixed).
   - Ring-3 `wrgsbase` tricks `slow_swapgs()` into swapping Ring-0 `GS_BASE` to a user-controlled
     address on nested kernel exceptions/NMIs, and Ring-3 `RFLAGS.AC = 1` survives preemption into
     Ring 0, disabling `CR4.SMAP` (**K-3**, fixed).
   - Cross-process `SysCpu::wait` (`pause`/`resume`) and `switch_to` leave live `XMM`/`YMM`/`x87`
     registers unscrubbed, leaking `russhd` crypto state to unprivileged processes (**K-4**, fixed).
   - Unchecked `SysCpu::spawn` arguments (`thread_fn`, `stack_size`) and Ring-3 `#SS`, `#NP`, `#DE`,
     `#DB`, `#OF`, `#BR` exceptions halt or infinite-loop the entire guest VM (**K-5**, fixed).
   - `SysRay::OP_DBG` allows `Interactive` users to attach to `CAP_SYS`/`CAP_IO_MANAGER` services,
     trigger unbounded kernel-heap panics, and create OOM-immune `Arc`-leaked paused processes
     (**K-6**, fixed).
2. **`sys-io` & `motor-fs` Crash, UB, and Disk-Bricking Bugs**:
   - Server-side IPC decoders across `api_fs`, TCP, UDP, and vsock call `sender.get_page` instead of
     `sender.get_remote_page`, letting any `MOTOR_OS_CAPS=0` client alias/free `sys-io`'s own in-use
     server pages (**IO-1**, fixed).
   - `motor-fs` B+-tree underflow on previously truncated trees aborts `sys-io` and permanently
     bricks the root disk image once such a file sits on `freelist_head` (**IO-2**, fixed).
   - Unchecked `u64` `offset + len` wraparound in `motor-fs` (**IO-3**, fixed), 16-slot
     `Txn::txn_cache` overflow on clean reads (**IO-4**, fixed), non-idempotent journal replay
     (**IO-5**, fixed), and silent post-I/O-error transaction commits (**IO-6**, fixed) abort
     `sys-io` or scramble/lose blocks.
   - TCP SYN cookies fail to bind the client's SYN sequence number, silently deleting the prefix of
     a TCP stream under initial packet reordering/loss (**IO-18**).
3. **Root Cause of VirtIO/WireGuard Stalls**:
   - `LocalRuntime` starves `SysCpu::wait` (and therefore `Virtqueue::reclaim_task`) under sustained
     UDP/WireGuard load because UDP paths omit `yield_to_io()` (**IO-7**, fixed), compounded by
     TX-gated `receive()` (**IO-8**, fixed) and a `u16` wraparound lost-kick bug in `virtio-async`
     (**IO-9**).
4. **High-Leverage Simplifications (~5,400+ LOC removable across single-issue patches)**:
   - Replacing pre-spawned TCP listener socket pools with table-driven passive open (**S-1**),
     collapsing per-socket multi-task webs (**S-2**) and sharing listener supervision (**S-3**),
     deduplicating `io_channel` (**S-6**) + `Send + Sync` `FsClient` (**S-7**) + `rt.vdso` I/O
     runtimes/relays/wakers (**S-8**, **S-9**, **S-10**), removing kernel `StaticPerCpu` and
     `Process`/`Thread` `get_mut` UB (**S-11**, **S-12**) and streamlining `timers` (**S-13**),
     `SegmentCache` (**S-14**), `paging` (**S-15**), and `virt_intrusive` (**S-16**), and
     consolidating `sys-io`'s three ELF loaders (**S-18**) + dead `BlockCache::pinned_blocks`
     (**S-19**).

---

## 1. Major Bugs & Security Vulnerabilities

### 1.1 Kernel (`src/sys/kernel` & `src/sys/lib/moto-sys`)

#### K-1. [FIXED] [CRITICAL] Userspace Can Unmap Live `UserStack`s -> Ring-0 UAF & Frame Corruption

Added an internal `MappingOptions::USER_STACK` policy bit rejected by user-facing
`UserAddressSpace::unmap` (using an internal unmap helper in `do_drop_user_stack`), and pinned the
UTCB page in `Thread` with an owning `SlabArc<Frame>` until `Thread::cleanup`.

#### K-2. [FIXED] [CRITICAL] `syscall_handler_asm` Clobbers User `RFLAGS` With Stale `tcb.rflags`

Removed the stale `mov r11, [rbx + 40]` reload before `sysretq` so `r11` comes from the syscall
stack frame, and passed `&mut SyscallResult` from assembly to load return registers after
`syscall_handler_rust` returns.

#### K-3. [FIXED] [CRITICAL] Ring-0 `GS_BASE` Hijack, `RFLAGS.AC` SMAP Bypass & `IA32_FMASK` Gaps

Fixed `slow_swapgs()` to branch on `uspace` (`cs & 3 == 3`) and compare `GS_BASE` against the CPU's
kernel GS block on kernel entries, zeroed and per-thread saved/restored user `GS_BASE`, cleared
`RFLAGS.AC` on interrupt/exception entry, and masked `TF | IF | DF | IOPL | NT | AC` (`0x47700`) in
`IA32_FMASK`.

#### K-4. [FIXED] [CRITICAL] Cross-Process `XMM`/`YMM`/`x87` Disclosure Across `SysCpu::wait` & IPC

Cross-address-space `resume()` and `switch_to()` now reset x87/SSE/AVX registers via `XRSTOR` from
a zero `XSTATE_BV` image before restoring `MXCSR` and the x87 control word, skipping the reset for
same-process switches.

#### K-5. [FIXED] [CRITICAL] Unprivileged Userspace Guest VM Halt & Infinite-Fault-Loop Vectors

Validated `is_user(thread_entry_point)` (`< VMEM_USER_END`) and `1 <= stack_size <= (1 << 30)` in
`Process::spawn_thread`, checked overflow in `stats_user_add`, implemented `Thread::kill`, killed
user threads on Ring-3 `#SS`/`#NP`/`#DE`/`#DB`/`#OF`/`#BR`, removed bogus `EOI` from
`kill_current_thread`, and assigned an IST stack to NMI/MCE.

#### K-6. [FIXED] [CRITICAL] `SysRay::OP_DBG` Escalation, Heap Panic, `Arc` Leak & Detach Panics

Gated `sys_dbg_attach` on capability dominance (protecting `CAP_SYS`/`CAP_IO_MANAGER`), capped
`sys_dbg_get_mem` to a 1024-byte stack buffer, switched `DebugSession` to `Weak<Process>` with
auto-detach/resume on handle release (**S-12**) and last-resort OOM eligibility, and deferred first
userspace entry for threads starting under `PausedDebuggee`.

#### K-7. [FIXED] [CRITICAL] KHEAP OOM Bypass & Recursive `KProcessStats` Drop Stack Overflow

Added an RAII `HandlePermit` capping per-process handles at 65,536, enforced `Retry::check_kheap`
with recipient-class refill, wired `mm::kheap::reclaim()` into OOM recovery and teardown, and made
`KProcessStats::drop` unwind parent chains iteratively via `Arc::into_inner`.

#### K-8. [FIXED] [HIGH] Missing Syscall Cap Checks, `F_KILL_PID` Escalation & PID-Wrap Aliasing

Enforced monotonic `kernel_pid()` ancestry checks and role/`CAP_SYS`/`CAP_IO_MANAGER` protections
across `SysCpu::OP_KILL`, fixed concurrent handle-drop races in `Process::kill`, gated
`OP_SYS_PANIC_NOTIFY`, `SysMem::OP_RECLAIM`, and `SysMem::OP_QUERY` (plus `is_user` + own address
space), and fixed `!pte_l3`/`!pte_l2` presence checks in `paging.rs`.

#### K-9. [FIXED] [HIGH] SMP Lost-Wakeup / Permanent Idle Halt in `Scheduler::sched_loop`

Published per-CPU idle state in a shared 64-bit bitmap with `SeqCst` ordering paired against
`GLOBAL_QUEUE_LENGTH` increments in `post_runnable`, and re-checked `wake`, `queue_length`, and
`GLOBAL_QUEUE_LENGTH` before halting.

#### K-10. [FIXED] [HIGH] Torn `KernelStaticPage` Clock Updates & Time Conversion Overflows

Moved shared `#[repr(C)] TscScale` with exact saturating `u128` conversions into `moto-sys`,
initialized static `KernelStaticPage` fields during `KernelAddressSpace::new()`, and published
wall-clock refreshes atomically under an odd/even `version` seqlock (`read_clock`).

#### K-11. [FIXED] [HIGH] Kernel Log Routing, Panic Self-Deadlocks & Unbounded `get_backtrace`

Unified per-CPU log reentrancy on `LOGGER.in_log` using `SpinLock::try_lock()`, poked a scheduler
after `log_to_uspace`'s `wake_irq`, switched `panic()`/`log_backtrace()` to lock-free
`write_serial!`, terminated kernel frame chains with `xor ebp, ebp` within bounded stack ranges,
and read user backtrace frames via checked `read_from_user_into`.

#### K-12. [FIXED] [HIGH] `F_CUSTOM_USER` Missing `total_usage` Accounting & Boundary Off-by-One

Unified custom/normal region lookup via `UserAddressSpaceBase::region_for`, validated sizes and
exclusive end bounds with checked arithmetic, and charged `stats_user_add` (with rollback) and
`retry.check_space` on `F_CUSTOM_USER` allocations.

#### K-13. [FIXED] [MEDIUM-HIGH] APs Retain Stale Low-Memory TLB Entries After `init_paging_bsp`

Added `INIT_STATUS_PAGING` so APs reload `CR3` via `flush_kpt()` after `init_paging_bsp()` clears
`table_l4[0]` and before `phys::release_low_memory()`, and unified the BSP/AP stack pivot into
`enter_cpu_main`.

#### K-14. [FIXED] [HIGH] `HandlePermit::add_at` Skips `HANDLES_CLOSED`, Stranding IPC Endpoints

Moved per-process handle state into `process::handles::HandleTable` so both `HandlePermit::add` and
`add_endpoint` check `HANDLES_CLOSED` under the table lock, close late arrivals outside the lock,
and count wakes from endpoint creation across `shared::{create, get}` and `create_ipc_pair`.

#### K-15. [FIXED] [HIGH] `Thread::oom_wait` Overloads `InWait`, Colliding With User & Object Wakes

Separated `OomWait` (wakeable only by `oom_resume` or kill) from `InWait`, serialized early resume
delivery and thread/direct-switch wake claiming under the thread status lock, preserved pending
user/object wakes across OOM parks, and scoped timeouts to their own `InWait`.

#### K-16. [FIXED] [MEDIUM-HIGH] Killed Threads Leak Armed Timers & `SysObject` Wait Registrations

`Thread::on_thread_exited` now cancels armed timers, unregisters `SysObject` waits, and drops the
wait list before waking joiners or releasing handles; `new_timeout` publishes `timer_cpu` before
`timer_id`, object wake paths ignore terminal threads, and `Thread::cleanup` frees wait/handle
buffers.

#### K-17. [FIXED] [HIGH] Kernel Aliasing & Data-Race UB Reading Userspace-Mutable UTCB Memory

Replaced kernel borrows of user UTCB memory with `UtcbPtr` (`offset_of!` volatile accesses and
relaxed atomic stores to `current_cpu`), guarded debugger reads with the thread status lock, and
copied/validated thread names into kernel-owned `ThreadDataV1` buffers.

#### K-18. [FIXED] [CRITICAL] `SysObj::OP_GET` Post-Publication Peer-Wake Rollback Panics Ring 0

Rejected `F_WAKE_PEER` on capabilities, IRQs, and the serial console in `OP_GET`, woke listeners in
`HandlePermit::add_connected_endpoint` before publishing client handles (dropping on failure without
consuming an ID), and resolved/woke `main_thread` before publishing its reserved handle.

#### K-19. [FIXED] [MEDIUM] Unsound `Arc::get_mut_unchecked` Usage in IPC Pair Construction

Added `SysObject::new_cyclic` and `Shared::new_sharer` to initialize `Shared::sharer` from the
cyclic `Weak<SysObject>` before sharing, eliminating both unsafe writes and the kernel's
`#![feature(get_mut_unchecked)]` gate.

#### K-20. [HIGH] Safe `UserAddressSpace::process_static_page_mut(&self)` Aliasing UB in Ring 0
- **Locations**: `src/sys/kernel/src/mm/virt.rs:1177-1187, 1278-1287`;
  `src/sys/kernel/src/mm/user.rs:239-241`;
  `src/sys/kernel/src/uspace/process.rs:284-286, 864-867, 1352-1356`.
- **Mechanism**: `process_static_page_mut` is a safe `&self` method returning
  `&'static mut ProcessStaticPage` over a per-process physical frame freed in `release_user_memory`
  (with only a `debug_assert_ne!(0, phys_addr)` guarding `phys_addr == 0`, which in release builds
  maps to physical address `0` at `PAGING_DIRECT_MAP_OFFSET`). While `Process::new`
  (`process.rs:284-286`) writes `pid` and `capabilities` before threads start, `Thread::new`
  (`process.rs:1352-1356`) and `Process::on_thread_exited` (`process.rs:864-867`) call
  `process_static_page_mut().active_threads.fetch_add/sub(1, Ordering::Relaxed)` unsynchronized
  across CPUs while user threads concurrently hold
  `ProcessStaticPage::get() -> &'static ProcessStaticPage`, creating aliasing
  `&mut ProcessStaticPage` references in Ring 0.
- **Fix**: Initialize immutable `ProcessStaticPage` fields (`version`, `pid`, `capabilities`) once
  before publishing the shared page (or via an exclusive `&mut` init path during `Process`
  construction), replace `process_static_page_mut` with a lifetime-bound `&ProcessStaticPage`
  accessor (asserting `phys_addr != 0` unconditionally) for `active_threads` atomic updates, and add
  a kernel self-test.

#### K-21. [FIXED] [CRITICAL] Userspace Can Map Read-Only/vDSO Frames `WRITABLE` via `shared:` IPC

Restricted user `shared:` IPC to `normal_memory`, rejected `WRITABLE | EXECUTABLE` user PTEs,
tracked installed `MappingOptions` on `VmemSegment` so `share_range_with` requires `WRITABLE`
sources and never upgrades read-only destinations, and flipped `alloc_shared` to allocate the
writable alias before sharing into the target.

#### K-22. [LOW] Service Ownership Conflicts in `shared::create`

Decide whether `shared::create` should return `E_ALREADY_IN_USE` when a different owner holds the
name. The kernel currently returns `E_INVALID_ARGUMENT`, which the ownership assertions in
`systest/src/ipc_service.rs` also expect.

#### K-23. [MEDIUM-HIGH] `rmux` Service-Name Ownership Binding

The client authenticates the server's capability mask, but the intended server can be denied its
name before startup. Decide whether service-name ownership should be bound to the creator's mask in
the kernel.

#### K-24. [LOW] Optional Change to the Victimless OOM Abort Policy

Decide whether a run with no eligible victim below 512 free pages should enter the latched state,
keep the User gate closed and let System callers continue. Specify fault handling, error returns and
rearming before changing the abort rule or its `cross_oom_abort` fixture.
[OOM handling](../oom-handling.md) describes the current policy.

#### K-25. [MEDIUM] Memory and Process Accounting

Define per-process resident high-water marks and shared-page attribution. Current resident counters
and periodic samples cannot report a peak between samples. A complete descendant execution audit
would need an opt-in bounded start/exit stream, stable process identities and explicit event-loss
reporting.

---

### 1.2 `sys-io`, Netstack, Storage & VirtIO (`sys-io`, `motor-fs`, `virtio-async`, `moto-sdk`)

#### IO-1. [FIXED] [CRITICAL] Shared-Page Pool Confusion (`get_page`) -> `&mut [u8]` UB in `sys-io`

Switched FS, TCP, UDP, and vsock decoders to `get_remote_page`, required a connected channel for
raw server access, released all distinct donated pages even on decode error or refusal, and added
`send_with_owned_page` for unpublished pages (see
[SDK migration](../crates.md#unpublished-sdk-channel-changes)).

#### IO-2. [FIXED] [CRITICAL] `motor-fs` B+-Tree Underflow on Truncated Trees Bricks Disk Images

Fixed B+-tree underflow/truncation to unlink empty non-root nodes through their parent, restrict
sole-child assimilation to the root, update routing keys on slot-0 shifts, tag all new tree nodes
with `BlockType::TreeNode`, account for all freed nodes on shrink, cap files at 8 PiB, and enforce
Motor FS v2 consistency (rejecting v1 superblocks).

#### IO-3. [FIXED] [CRITICAL] Unchecked `offset + len` Wrap & Missing `MAX_FILE_SIZE` in `motor-fs`

Added checked `offset + len` arithmetic across `MotorFs` `read`, `write`, and `copy_file_range`
(saturating in `prefetch`), and enforced an 8 PiB (`1 << 53`) `MAX_FILE_SIZE` cap returning
`FileTooLarge` on oversize writes/resizes and invalid data on oversized on-disk entries.

#### IO-4. [FIXED] [HIGH] `motor-fs` 16-Slot `Txn::txn_cache` Overflow Panic on Clean B+-Tree Reads

Raised the per-transaction cache limit to 32 blocks (`MAX_BLOCKS_IN_TXN`) and checked capacity in
`Txn::get_block` and `get_empty_block_mut` before fetching or clearing so oversized transactions
fail cleanly and roll back.

#### IO-5. [FIXED] [CRITICAL] Non-Idempotent Journal Replay & Unvalidated Metadata in `TxnLogger`

Switched `TxnBatch` to deterministic `BTreeMap` ordering, validated superblock and replay headers
before spawning `committer_task` or writing, made replay write/flush main-area runs before block 0
without mutating the journal, identified batches explicitly across flushes/timers/rotations, and
made `BlockCache` latch write/flush errors and drop cold `get_empty_block` misses on rollback.

#### IO-6. [FIXED] [HIGH] `motor-fs` accepted transactions after the committer failed

Latched the first checkpoint, device, or shutdown error in `BlockCache` and checked it on
transaction admission and queue-wait resumption, discarded failed batches in the committer while
still answering flushes, and disconnected Motor MPSC channels on receiver drop before running
queued destructors.

#### IO-7. [FIXED] [CRITICAL] VirtIO IRQ & Timer Starvation in `LocalRuntime` Under UDP/WG Load

Bounded `LocalRuntime` task polls to 64 before servicing I/O with `Instant::nan()` (`F_DONTBLOCK`)
when handles are armed, reused/rearmed handle waits across IPC and VirtIO with counted
`WaitingToSend` registrations and immediate drop removal (**RT-10**), and handled UDP TX/drops
inline in `serve_net_client` yielding every 32 messages with bounded FIFO reply flushing.

#### IO-8. [FIXED] [HIGH] TX-Gated `receive()` in `VirtioDevice`/`PacketDevice` Stalls RX Delivery

Decoupled `Device::receive` from TX availability via optional reply tokens, bounded VirtIO RX
buffering with dedicated 16 KiB reply headroom and surplus spillover, prioritized RX on shared-pool
devices with one-slot egress holdback, and updated TCP to commit replies only on dispatch while
keeping standalone ACK/SACKs ahead of probes and Nagle-withheld data.

#### IO-9. [HIGH] VirtIO `EVENT_IDX` `u16` Wraparound Suppresses Kick After 65,536 Descriptors
- **Locations**: `src/sys/lib/virtio-async/src/virtio_queue.rs:435-465, 490-518`.
- **Mechanism**: `last_kick_idx: u16` only updates when a kick fires. If a polling VMM drains 65,536
  descriptors without needing a kick, `new_idx` wraps `u16` to equal `last_kick_idx`, making
  `new_idx.wrapping_sub(self.last_kick_idx) == 0` and suppressing the doorbell even after the host
  re-arms `avail_event = new_idx - 1`.
- **Fix**: Cap un-kicked distance in `Virtqueue` (e.g., tracking kicked state or clamping un-kicked
  delta at `<= 32768`) so `u16` index wrap cannot alias `new_idx == last_kick_idx`.

#### IO-10. [CRITICAL] Unthrottled Recursive `fs.rs::spawn_new_listener` OOM Spin-Bomb
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:515-529`.
- **Mechanism**: When `io_channel::listen(FS_URL)` fails synchronously with `E_OUT_OF_MEMORY`,
  `fs_listener` fires `started_tx` and `spawn_new_listener` immediately recurses with zero backoff,
  pegging `sys-io`'s single runtime thread at 100% CPU and starving the pager and disk I/O needed to
  relieve memory pressure.
- **Fix**: Replace recursive `spawn_new_listener` with an iterative listener supervisor with OOM
  backoff (shared with `net.rs`, **S-3**).

#### IO-11. [HIGH] Unbounded `TcpState::tx_queue` Client-Page Accumulation Against Zero-Window Peers
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/tcp.rs:300, 2234-2302`.
- **Mechanism**: Unlike vsock (`MAX_PENDING_TX_PAGES = 16`), `TcpState::tx_queue` has no depth cap,
  allowing a client writing against a zero-window peer to push unlimited `PendingTxPage` entries
  into `sys-io`'s heap.
- **Fix**: Bound `TcpState::tx_queue` depth per stream (applying backpressure before draining more
  client TX messages, unified in **S-2**).

#### IO-12. [HIGH] Unbounded Granted File Locks & Missing Access Check in `on_cmd_file_lock`
- **Locations**: `src/sys/sys-io/src/runtime/fs/lock_manager.rs:73-121`;
  `src/sys/sys-io/src/runtime/fs.rs:781-863`.
- **Mechanism**: `LockManager::acquire` caps queued waiters (`64`) but puts no cap on `Granted`
  locks per connection (an `open_id = 0..N` loop on `ROOT_ID` grows `sys-io` heap without bound),
  and `on_cmd_file_lock` validates neither target entry existence nor caller read/access
  permissions.
- **Fix**: Enforce a per-connection granted-lock limit and verify entry existence + caller access
  permissions in `on_cmd_file_lock`.

#### IO-13. [CRITICAL] `CMD_SPAWN` Maps Eager `PT_LOAD` Under `System` Class Before Cap Checks
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn.rs:210-246, 324-370`.
- **Mechanism**: `CMD_SPAWN` maps eager `PT_LOAD` `memsz` segments via `SysMem::map2` under
  `sys-io`'s `System` allocation class *before* checking `req.capabilities` or charging the target
  child process's memory class, allowing an unprivileged caller to exhaust `System` RAM with a
  crafted ELF header.
- **Fix**: Validate spawn capabilities and admission upfront and avoid charging large eager child
  BSS tails to `sys-io`'s `System` memory class.

#### IO-14. [HIGH] Unbounded Synchronous `DT_RELASZ` Relocation Scan in `CMD_SPAWN` Freezes `sys-io`
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn/elf.rs:175-260`.
- **Mechanism**: `scan_relocations` loops synchronously without `yield_to_io()` or an entry cap over
  untrusted `DT_RELASZ`, allowing a malformed sparse ELF in `/none/tmp` to stall `sys-io`'s runtime
  thread indefinitely.
- **Fix**: Bound `DT_RELASZ` against valid ELF segment bounds/limits and yield periodically during
  large relocation scans.

#### IO-15. [HIGH] Infallible Allocation in `VirtioTxToken::consume` OOM Fallback Aborts `sys-io`
- **Locations**: `src/sys/sys-io/src/runtime/net/device.rs:505-522`.
- **Mechanism**: Because `panic = "abort"` in `sys-io`, `VirtioTxToken::consume`'s fallback when
  `VirtioIoBuf` allocation fails allocates `vec![0u8; len]` (up to 65,549 bytes) on the infallible
  global heap — aborting `sys-io` on the exact OOM condition it is trying to handle.
- **Fix**: Drop the outgoing packet cleanly without heap allocation when `VirtioIoBuf` allocation
  fails.

#### IO-16. [MEDIUM-HIGH] Unconditional 256 KiB Infallible Allocation per Loopback `icmp::echo`
- **Locations**: `src/sys/sys-io/src/runtime/net/icmp.rs:157-184`.
- **Mechanism**: Loopback `icmp::echo` allocates `vec![0u8; 262060]` on the infallible `sys-io` heap
  for every loopback ping regardless of actual payload size.
- **Fix**: Size loopback ICMP packet buffers to validated `ICMP_HEADER_LEN + payload_len` (within
  MTU/IPv4 bounds) using fallible allocation.

#### IO-17. [HIGH] Infallible `BlockHolder::new` & Unbounded/Unreclaimed `BlockCache::free_blocks`
- **Locations**: `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:52, 304`.
- **Mechanism**: `BlockHolder::new()` calls `IoBuf::new_from_size_align(4096).unwrap()` (aborting
  `sys-io` on OOM), while `SupportingCaches::free_blocks` grows without cap and is not wired to
  `FreeCaches::reclaim()`.
- **Fix**: Make `BlockHolder` allocation fallible, bound `SupportingCaches::free_blocks`, and
  release cached free buffers on `reclaim()`.

#### IO-18. [HIGH] TCP SYN Cookies Omit Client `sseq`, Deleting Stream Prefix on Packet Reordering
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/syn_cookies.rs:82-120, 198-237`;
  `src/sys/sys-io/netstack/src/iface/interface/tcp.rs:148-168`.
- **Mechanism**: `syn_cookies::mint` does not bind the client's SYN `seq_number`, and
  `check_cookie_ack` sets `rcv_nxt = repr.seq_number` from whichever post-handshake packet carrying
  `ack == cookie + 1` arrives first (also discarding any payload on that packet and dropping
  pipelined `PSH|ACK` segments in the same `poll()` batch). If initial data segment #1 is lost or
  reordered behind segment #2, segment #2 restores the socket at `rcv_nxt = ISN_C + 1461`, and
  retransmitted segment #1 is ACKed and discarded as pre-window duplicate data — **silently
  deleting the first MSS of the TCP stream**.
- **Fix**: Bind `sseq` in the SYN cookie (`cookie = H1 + sseq + (t << 24) + (H2_mss & 0xffffff)`,
  verifying `repr.seq_number == sseq + 1` on completion) and deliver any payload on the completing
  ACK into the restored socket's RX buffer.

#### IO-19. [HIGH] Vsock `SHUTDOWN_RECEIVE` Buffers RX Data & `RST` Misses Queued Control Frames
- **Locations**: `src/sys/sys-io/src/runtime/vsock/connection.rs:150-195, 257-269`;
  `src/sys/sys-io/src/runtime/vsock.rs:1609`.
- **Mechanism**: `request_shutdown(SHUTDOWN_RECEIVE)` fails to clear `self.receive` and
  `Connection::receive` keeps buffering incoming bytes after `vsock_client_rx_task` exits (violating
  `docs/vsock.md:78`), causing `take_orderly_reset_if_ready()` to stay `false` forever and pinning
  one of 64 global vsock slots for the 8 s forced-reset timeout on drop; when that `RST` is queued,
  `queue_vsock_reset` sets `pending_reset` without upgrading queued `PendingControl::Stream` entries
  to `RST`.
- **Fix**: Clear `self.receive` and discard incoming stream data after `SHUTDOWN_RECEIVE`, and
  upgrade queued control entries to `RST` in `queue_vsock_reset`.

#### IO-20. [MEDIUM-HIGH] Missing `subchannel_mask` Validation in `TcpListener::accept`
- **Locations**: `src/sys/sys-io/src/runtime/net/tcp_listener.rs:564, 729`.
- **Mechanism**: Unlike vsock, `TcpListener::accept` does not validate client-supplied
  `subchannel_mask` (`0` deadlocks RX; `u64::MAX` claims all 64 channel pages).
- **Fix**: Validate `subchannel_mask == io_channel::subchannel_mask(idx)` in `TcpListener::accept`
  (unified in **S-2**).

#### IO-21. [MEDIUM] Net Stats Responder Not Spawned on Vsock-Only VMs
- **Locations**: `src/sys/sys-io/src/runtime/net.rs:1184`.
- **Mechanism**: `net::init` skips `spawn_stats_responder` whenever `device_idx == 0`, breaking `ss`
  and socket stats queries on vsock-only VMs without VirtIO-net NICs.
- **Fix**: Spawn the net stats responder unconditionally in `net::init`.

#### IO-22. [MEDIUM-HIGH] `validate_filename` Allows `""`, `"."`, NUL and Rejects Valid `"..foo"`
- **Locations**: `src/sys/lib/moto-sdk/src/async_fs/checks.rs:31-38`.
- **Mechanism**: `validate_filename` rejects any component starting with `".."` (falsely rejecting
  valid names like `"..foo"`) while accepting empty `""`, single-dot `"."`, and embedded `\0` bytes
  (which truncate paths in C/`mlibc` NUL-terminated `readdir` callers).
- **Fix**: Reject `""`, `"."`, `".."`, `'/'`, and `'\0'` while allowing ordinary filenames beginning
  with `".."` followed by other characters.

#### IO-23. [MEDIUM] Define When the `sys-io` Statistics Provider Is Ready

`sys-io` starts its statistics server after a 500 ms sleep. A caller of `Collector::providers` can
get a valid snapshot that omits `sys-io`. Callers that need its metrics need an explicit readiness
or error contract. Filesystem startup cannot wait on `strobe`.

#### IO-24. [MEDIUM-HIGH] Prevent `ss` From Panicking During Boot

`sys-io` also defers `sys-io-stats-service` for 500 ms after spawning `sys-init`. A fresh Instant VM
can accept SSH commands before this socket listing service starts. Running `ss` then panics when
sysbox unwraps `NotFound` (10) from `IoStatsService::connect()`. Start the listener earlier, handle
connection errors in `ss` and test the first call after boot.

#### IO-25. [MEDIUM-HIGH] Blocked TCP Write Deadline (`shutdown(Write)`)

`rnetbench`'s `timed_write_interrupts_blocking_io` joins a thread calling `shutdown(Write)`.
`sys-io` waits for accepted data to enter the send ring and the FIN to be queued. A peer that stops
reading can therefore stall the shutdown caller. Decide whether to acknowledge local shutdown as
soon as further writes are refused and drain queued data asynchronously.

#### IO-26. [MEDIUM] Filesystem Error Codes (`DirectoryNotEmpty`, `IsADirectory`)

`sys-io` maps `DirectoryNotEmpty` to `FileTooLarge` and `IsADirectory` to `InvalidArgument`. The
latter obscures why a file cannot replace a directory on rename. Add distinct results at the native
ABI and Rust stdlib boundaries.

#### IO-27. [MEDIUM] Stale Entry IDs in `CMD_STAT`

A cached parent sent with `CMD_STAT` can refer to a freed slot or to an older generation.
Distinguish a stale caller ID from a corrupt on-disk reference and report a missing entry to the
caller.

#### IO-28. [MEDIUM-HIGH] Open-Time Access Checks

An ordinary non-truncating write open can succeed on an existing file whose role permissions refuse
the subsequent write. Have `sys-io` check requested access for the authenticated role at open. Keep
checks on later operations so that revoking permission takes effect.

#### IO-29. [MEDIUM-HIGH] Directory Enumeration Under Mutation (`readdir` Cursor)

`rt.vdso` saves the next entry ID. If that entry is removed, `readdir` returns an error and loses
the rest of the listing. This blocks pipelining in Lorry's native executor. A cursor ordered by
`(name hash, name)` could return the next name, metadata and continuation under one filesystem lock.
It must make progress through collisions, deletion and slot reuse in `motor-fs` and `memfs`.

#### IO-30. [HIGH] `None`-Role Writes in System Trees

Image modes protect `/system` and `/user`, but a later mode change can grant `None` write access
there. Decide whether `sys-io` should enforce this independently of modes and whether even `System`
may grant such access. `motor-fs` stores parent IDs. Compare the cost of ancestor lookup with
maintaining tree membership across renames, including the two role-specific temporary mounts.

#### IO-31. [MEDIUM] Global Filesystem Flush Authority

Decide whether a client without filesystem-write authority may request the global flush. Review the
cost imposed on other clients, the read-only handle case and how the server rejects unknown
commands. Account for inherited file-backed stdio using the relay parent's authority in any future
confinement design.

#### IO-32. [MEDIUM] Deferred PCI BAR-Boundary Hardening (2026-09-15)

If the virtio mapper's trust boundary is extended, validate the selected BAR and the width of a
64-bit pair before probing either register. Review the additional boot-time PCI reads. See the
[vsock transport profile](../vsock.md#transport-and-dma-ownership).

#### IO-33. [MEDIUM-HIGH] VirtIO Descriptor Allocation Waiters

Register an allocation future once, update its waker on repoll and remove it on success or
cancellation. Releasing a chain wakes at most two queued entries. Ensure a fitting waiter can
progress if other entries are stale or need more descriptors.

---

### 1.3 Userspace Runtime, SDK & Core Services (`rt.vdso`, `moto-sdk`, `moto-rt` & System Daemons)

#### RT-1. [FIXED] [CRITICAL] Process allocator ignored alignment above 4 KiB

Updated `rt.vdso`'s process allocator to reserve aligned subranges (recording the original mapping
base for free), made FRUSA use page-aligned batches and forward over-aligned requests, and added
`VirtioIoBuf::new_for_dma` to cap network DMA pool alignment at one page.

#### RT-2. [FIXED] [HIGH] Zero-sized requests at the vDSO allocator boundary

`rt.vdso` now rejects zero-sized allocation and resize requests before calling `GlobalAlloc`,
preserving the old allocation on refused resizes (`moto-dns` already rejected empty successes).

#### RT-3. [FIXED] [CRITICAL] Reentrant `&'static mut ThreadBlock` Aliasing UB in TLS Map Edits

Wrapped the TLS map in `RefCell` alongside `Cache4K` with disjoint raw-pointer field access and
scoped `with_thread_cache` borrows, falling back to the shared allocator on OOM and clearing
`utcb.tls` and releasing map borrows before running TLS destructors on exit.

#### RT-3.1. [FIXED] [HIGH] Safe `UserThreadControlBlock::{get, get_mut}` Alias Live UTCB Mutations

Replaced `UserThreadControlBlock::{get, get_mut, get_thread_name}` with `raw_ptr()` and by-value
accessors (excluding live UTCB access on host builds), and updated `set_current_thread_name` to
validate length upfront and use volatile writes ordered by release fences (matching **K-17**).

#### RT-4. [HIGH] Unchecked Offset/Size Arithmetic Wraparound in `moto_sdk::ipc::sync::RawChannel`
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/sync.rs:81-146`.
- **Mechanism**: `RawChannel::{get_at, get_at_mut, get_bytes, get_bytes_mut, put_bytes}` compute
  `start_addr + size_of::<T>() * size` with unchecked arithmetic, wrapping around `usize::MAX` in
  release builds to bypass shared-memory channel bounds checks.
- **Fix**: Validate all offset and byte-length calculations in `RawChannel` with `checked_mul` /
  `checked_add` against channel buffer size before forming raw pointers or slices.

#### RT-5. [HIGH] Untrusted `StdioPipe` Counters Can Panic Parent Services (`sys-tty`, `russhd`)
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/stdio_pipe.rs:167-236, 723-752`.
- **Mechanism**: `PipeBuffer::{assert_invariants, write, peek}` trust peer-writable `reader_counter`
  and `writer_counter` on the shared page; a malicious child setting
  `writer_counter < reader_counter` or `writer_counter - reader_counter > work_buf_len` panics
  `sys-tty` (shutting down the VM via `sys-init`), `russhd`, or `rmux`.
- **Fix**: Validate `writer_counter.wrapping_sub(reader_counter) <= work_buf_len` fallibly in
  `PipeBuffer`, returning a broken-pipe/corrupt-channel error instead of panicking.

#### RT-6. [MEDIUM-HIGH] Blocking `StdioPipe` Write in `DiagnosticGuard` Deadlocks Panic Reporting
- **Locations**: `src/sys/lib/rt.vdso/src/util/logging.rs:83-90, 263-301`.
- **Mechanism**: `_panic` (`DiagnosticGuard::write`) writes panic output through blocking
  `StdioPipe::write`, deadlocking the panicking thread before process exit whenever `stderr` is full
  or its lock is already held on the panicking stack.
- **Fix**: Use non-blocking best-effort `stderr` writes in `DiagnosticGuard` during panic reporting.

#### RT-7. [MEDIUM-HIGH] Blocking `child_stdin` Writes in `sys-tty` Freeze Kernel-Log Draining
- **Locations**: `src/sys/sys-tty/src/main.rs:188-232`.
- **Mechanism**: `sys-tty`'s `stdin_thread` performs blocking `child_stdin.write_all` on the sole
  thread draining `kernel_log_buf`, freezing kernel serial-log output whenever the console child
  stops reading `stdin`.
- **Fix**: Decouple `kernel_log_buf` draining from blocking `child_stdin` backpressure in `sys-tty`.

#### RT-8. [HIGH] `u32` Length Overflow in `encode_args`, `encode_env` & `create_remote_args`
- **Locations**: `src/sys/lib/moto-rt/src/process.rs:376-472`;
  `src/sys/lib/rt.vdso/src/rt_process.rs:273-334`.
- **Mechanism**: `encode_args`, `encode_env`, and `create_remote_args` accumulate `needed_len` in an
  unchecked `u32` before allocating `needed_len as usize` and copying full `usize` slices,
  overflowing heap/shared-page buffers if total args/env reach `4 GiB`.
- **Fix**: Compute arg/env buffer lengths with checked `usize` arithmetic and reject payloads
  exceeding an explicit `ARG_MAX` bound (*vet any `moto-rt` change per `AGENTS.md` Note 4*).

#### RT-9. [HIGH] 100% CPU Spin in `rt::io_runtime` After Polled `ChildFd` Process Exits
- **Locations**: `src/sys/lib/rt.vdso/src/runtime.rs:397-417`.
- **Mechanism**: Once a polled `ChildFd` process exits, kernel `SysObject::done()` is permanently
  `true`, so `wait_handle.as_future().await` returns `Ok(())` immediately forever;
  `unmanaged_readiness_task` only terminates on `Err` or `Weak` drop, pegging `rt::io_runtime` at
  100% CPU until the `ChildFd` is closed.
- **Fix**: Exit `unmanaged_readiness_task` (after latching readable/exit readiness) once the
  underlying child process has exited.

#### RT-10. [FIXED] [HIGH] `SysHandleFuture::drop` Leaks Armed Waits and Steals Process Wakeups

Indexed armed waits in an ordered `(handle, seq)` map on the owning runtime (held via weak ref) so
dropping a `SysHandleFuture` immediately removes its registration and releases its waker outside
runtime borrows, keeping one kernel wait entry per handle.

#### RT-11. [MEDIUM-HIGH] `YieldToIo` Wakes Outer Task Header Instead of `cx.waker()`
- **Locations**: `src/sys/lib/moto-sdk/src/async_runtime/local_runtime.rs:1149-1169, 1325-1336`.
- **Mechanism**: `YieldToIo::poll` wakes the outer task header instead of `cx.waker()` (hanging
  inside `select!` / `FuturesUnordered` sub-wakers) and trips `debug_assert!` when two `join!`
  branches call `yield_to_io()` in the same outer poll.
- **Fix**: Clone/queue `cx.waker()` in `YieldToIo::poll` without assuming at most one
  `yield_to_io()` call per outer task poll.

#### RT-12. [HIGH] Missing `descriptor_count` / `on_last_close` on `RtTcpListener` and `RtTcpStream`
- **Locations**: `src/sys/lib/rt.vdso/src/net/rt_tcp.rs:307-368, 606-647`.
- **Mechanism**: Unlike `RtUdpSocket`, `RtTcpListener` and `RtTcpStream` omit
  `descriptor_count()`/`on_last_close()`, so closing the last FD fails to synchronously release
  ports (`EADDRINUSE` on immediate re-bind), stop `AcceptPump`, or wake concurrent blocked FD
  threads while background `Arc` upgrades remain alive.
- **Fix**: Implement `descriptor_count()` and `on_last_close()` on `RtTcpListener` and `RtTcpStream`
  to close the underlying socket/listener and wake blocked waiters immediately when the last user FD
  closes.

#### RT-13. [HIGH] Cancelled `FsClient` `ResponseFuture` Leaks Channel `IoPage`s Until Deadlock
- **Locations**: `src/sys/lib/moto-sdk/src/io/fs.rs:53-133`.
- **Mechanism**: `ResponseFuture` has no `Drop` impl, so dropping/cancelling an in-flight FS RPC
  leaks its `responses` map entry and any server-attached `IoPage` permanently until all 64 channel
  pages are exhausted (and hits `todo!()` at `io/fs.rs:120` on unexpected wire completions).
- **Fix**: Track cancelled request IDs on `ResponseFuture::drop` so `FsDriver` drains and frees late
  response `IoPage`s, and return errors instead of panicking on unexpected wire responses.

#### RT-14. [MEDIUM-HIGH] `AsyncFsClient::get()` `Relaxed` Load UB & Permanent Init-Error Latching
- **Locations**: `src/sys/lib/rt.vdso/src/rt_fs.rs:179-201`.
- **Mechanism**: `AsyncFsClient::get()` loads `ASYNC_CLIENT` with `Ordering::Relaxed` (missing
  `Acquire` ordering for the published allocation) and permanently latches `CLIENT_ERROR` after a
  single transient startup/OOM failure.
- **Fix**: Load `ASYNC_CLIENT` with `Ordering::Acquire` and allow retry on transient initialization
  failure (superseded if `AsyncFsClient` is deleted in **S-7**).

#### RT-15. [MEDIUM] `create_child_stdio` Leaks Allocated Parent Descriptors on Partial Failure
- **Locations**: `src/sys/lib/rt.vdso/src/stdio.rs:1485-1635`.
- **Mechanism**: If creating stdout or stderr fails after stdin's `ChildStdio` descriptor has
  already been installed in the parent FD table, `create_child_stdio` returns `Err` without closing
  the earlier descriptors.
- **Fix**: Wrap newly allocated parent stdio FDs in an RAII rollback guard until all three streams
  succeed.

#### RT-16. [MEDIUM-HIGH] Unauthenticated `strobe` Stats `CMD_REGISTER` & Unpruned Dead-PID Entries
- **Locations**: `src/sys/strobe/src/stats.rs:46-77`.
- **Mechanism**: `strobe`'s stats `CMD_REGISTER` handler performs no capability/role check, trusts
  client-supplied `provider_id` if `get_pid` fails, and never prunes dead provider PIDs.
- **Fix**: Gate `CMD_REGISTER` on peer role/capability using kernel-verified peer PIDs and prune
  dead provider registrations automatically.

#### RT-17. [MEDIUM-HIGH] Unbounded `Collector::paged_client` RPCs and `stats::encode_fixed` Panic
- **Locations**: `src/sys/lib/moto-sdk/src/stats/userspace.rs:275-312`;
  `src/sys/lib/moto-sdk/src/stats/mod.rs:79-88`.
- **Mechanism**: `Collector::paged_client` calls `do_rpc(None)` with no timeout and trusts unclamped
  `num_entries` / `total_entries` from stats providers (risking infinite loops or OOM), while
  `stats::encode_fixed` panics (`assert!`) instead of truncating oversized strings.
- **Fix**: Enforce per-RPC timeouts and entry/progress bounds in `Collector::paged_client`, and
  truncate on UTF-8 char boundaries in `stats::encode_fixed`.

#### RT-18. [MEDIUM] Non-Char-Boundary UTF-8 Truncation in `LogRequest::prepare` Drops Loggers
- **Locations**: `src/sys/lib/moto-sdk/src/log.rs:271-276`.
- **Mechanism**: `LogRequest::prepare` slices `> 4064`-byte log messages at a fixed byte index
  without `floor_char_boundary`, sending invalid UTF-8 when splitting a multi-byte character and
  causing `strobe` to disconnect the logging service permanently.
- **Fix**: Truncate oversized log payloads at `payload.floor_char_boundary(MAX_PAYLOAD)`.

#### RT-19. [MEDIUM] Empty/Comment Command String Panics `sys-init`
- **Locations**: `src/sys/sys-init/src/main.rs:164-170`.
- **Mechanism**: `shell_words::split` returns `Ok(vec![])` on whitespace or comment-only command
  strings, panicking on `&words[0]`.
- **Fix**: Reject empty `words` slices with a configuration error instead of indexing `words[0]`.

#### RT-20. [MEDIUM] `dns-resolver` Single-Pass `parse_response` Drops Out-of-Order `CNAME` Targets
- **Locations**: `src/sys/dns-resolver/src/dns.rs:242-298`.
- **Mechanism**: Single-pass `parse_response` drops `A`/`AAAA` Answer RRs that appear before the
  `CNAME` RR introducing their owner name in the same DNS packet.
- **Fix**: Resolve the `CNAME` chain (`<= 16` hops) to a fixed point of accepted owner names before
  collecting `A`/`AAAA` records.

#### RT-21. [FIXED] [MEDIUM-HIGH] Safe `RtVdsoVtable::get()` & Off-Motor Fixed Vaddrs (GitHub #51)

Marked `RtVdsoVtable::get`, `moto_rt::init`, and `moto_rt::internal_helper` `unsafe`, made
`to_result!` safe/checked, enforced once-only `rt.vdso` init and sealed/shared
`RT_VDSO_VTABLE_VADDR` read-only, and rejected non-Motor targets at compile time in `moto-rt` and
`moto-sys` (cross-process `shared:` amplification fixed separately in **K-21**).

#### RT-25. [HIGH] Wake Callers When a `NetPool` Channel Slot Becomes Free

In `rt.vdso`, `NetPool::reserve` parks callers until a new channel is published. A slot released on
an existing channel can satisfy the request, but nothing wakes that waiter. Notify it after queued
writes and close have entered the ring. Preserve cancellation and final-channel shutdown ordering
(see also **P-11**, **S-8**; note **RT-22**–**RT-24** are in Section 4).

#### RT-26. [MEDIUM-HIGH] Bound Idle Unauthenticated Connections in `strobe` and `dns-resolver`

`strobe` logging and the DNS resolver account for a connection before authorizing its first request.
Bound idle occupancy while preserving normal long polls and the documented `NotAllowed` response to
a forbidden request. Decide on per-peer limits or a first-request deadline.

#### RT-27. [MEDIUM-HIGH] Fallible Allocations on Socket Bind

The `rt.vdso` bind path and `moto-sdk`'s `NetChannel::rpc_bind` use infallible allocations for the
observer and pending request. Propagate allocation refusal to the caller.

#### RT-28. [MEDIUM-HIGH] Sequence-Number Mismatch Handling in `ClientConnection::do_rpc`

In `moto-sdk/src/ipc/sync.rs`, `ClientConnection::do_rpc` asserts on sequence numbers read from
shared request and response pages. Return a protocol error and disconnect on a mismatch so a faulty
server cannot panic its client (see also **RT-4**, **RT-23**).

#### RT-29. [MEDIUM] Bounded TLS Destructor Rounds in `rt.vdso`

In `rt.vdso/src/rt_tls.rs`, a destructor can repopulate its key on every pass through
`while run_dtor_round()`. Bound thread teardown while allowing Rust's cleanup guard to run after the
other destructors (see also **RT-3**).

#### RT-30. [MEDIUM] Network Channel Memory Ordering Audit

Audit the `SeqCst` fences in `dispatch_incoming` and `tx_send_batch` individually against the
publication and wake protocol. The wait-bit handshakes in `io_channel` have a separate ordering
requirement.

#### RT-31. [MEDIUM] Final Kernel Log Drain on Orderly `sys-tty` Exit

On orderly `sys-tty` exit, drain the kernel ring to a defined boundary and acknowledge the
forwarder's file queue. Define how to report records a failed sink could not accept, including what
a panic path can guarantee (see also **RT-7**).

#### RT-32. [MEDIUM-HIGH] Buffered File-Relay Failure Reporting

A child's write may finish before its parent copies the bytes from the pipe to the file. If the file
refuses the write and the child exits without writing again, the file can be empty and the exit
status zero. Decide how the caller learns of the failure. A spawn-time access check could catch a
permission failure. Reporting a relay error at wait would also cover a full filesystem, and would
change the meaning of a successful wait (see also **S-9**).

#### RT-33. [MEDIUM-HIGH] Broken Pipe Classification (`moto-rt` & Rust Stdlib)

A reader that signals closure produces `NotConnected`. Dropping a directly captured child-output
reader can also expose `BadHandle`, which Rust stdout treats as a locally closed descriptor. Give
loss of a pipe reader a distinct error through `moto-rt` and the external Rust stdlib port. Preserve
local-close and socket semantics. Cover Rust stdout and re-enable `gix`'s
`closed_stdout_reports_broken_pipe` and the WASI `p2_cli_stdout_epipe` fixture when they receive the
expected error.

#### RT-34. [MEDIUM] Terminal Input (`fd 3`) Ownership Across Child Spawns

A helper with three captured streams can still receive `fd 3` and hold its parent's terminal reader
for its entire lifetime. Decide whether a child needs terminal output to inherit `fd 3`, or whether
each editor and other terminal owner must opt its helpers out. Account for interactive pipeline
stages such as `cmd | less`.

---

### 1.4 Shell, SSH, Sysbox & Userland Tools

#### U-1. [MEDIUM-HIGH] SSH Session Child and Descendant Lifetime

`release_channel` closes command input. A compute-only command and its descendants can continue
indefinitely after the SSH client leaves. Define child and descendant lifetime separately for PTY
and non-PTY sessions.

#### U-2. [LOW] Rush `unset MOTOR_OS_CAPS` In-Process Recovery

Rush refuses even `unset MOTOR_OS_CAPS` while the mask is exported. Decide whether the shell should
provide a way to recover in-process while continuing to enforce an explicit mask on command
invocations. The current contract is in [Capabilities](../caps.md).

#### U-3. [MEDIUM-HIGH] Private Staging for `sed -i`

The external Motor `sed` fork can create its staging file with broader read permissions than the
original. Choose memory staging or a create-with-permissions operation that protects the file from
its first instant. Memory staging needs a recovery policy for a failed write-back.

#### U-4. [MEDIUM] QuickJS REPL Multiline Paste Queuing

When several complete lines arrive in one read, the upstream REPL can append the next line to one it
is already evaluating. Address line queuing in `repl.js`. Script input and `qjs -e` provide
alternatives for bulk input.

#### U-5. [MEDIUM] Gears Session Locking

Check the separate Gears checkout before changing session locks. The reported race is between
creating a `.jsonl.lock` and publishing its owner's PID. If it still uses a PID file, hold an
exclusive file lock for the session lifetime and keep the lock file at a stable path across owners.

#### U-6. [MEDIUM] Sysbox Broken-Pipe Handling (`sort`, `uniq`, `cut`, `tr`, `echo`)

`sort`, `uniq`, `cut`, `tr` and `echo` report ordinary write errors when a downstream reader exits.
Decide their broken-pipe behavior and share the handling with `head`, `tail` and `diff`. Native pipe
error classification is tracked in **RT-33**.

#### U-7. [MEDIUM] `xargs` EOF Quoting and `-I` Scope

`xargs_tokens::arguments` tests for a nonempty byte buffer at EOF. It can drop an empty quoted
argument or accept an unterminated empty quote. Check the intended scope of `-I` in the command name
before changing substitution.

#### U-8. [LOW] Sysbox `sort -hf`, `tr` Class-Length, and `cut` Newline Buffering

Check `sort -hf` suffix handling against the intended compatibility rules. Replace `tr`'s hard-coded
26-byte class-length check. Decide whether `cut` needs to buffer the entire input for a newline
delimiter.

#### U-9. [MEDIUM] `gix` Large Git Object Streaming and Delta Memory Bounds

Decide whether `gix` should stream large blobs and how to bound memory during delta resolution.
Streaming a delta base can require temporary storage in `gix-pack`.

#### U-10. [LOW] `gix rebase REV`

Start a local rebase.

#### U-11. [LOW] `gix push` Refspecs, Defaults, Deletion, and `--set-upstream`

Add default remote and branch selection, multiple refspecs, ref deletion, and `--set-upstream`.

---

## 2. Material Performance & Boot-Latency Issues

### 2.1 Boot-Time, Process-Spawn & Core Services

#### P-1. 64 Serialized 4 KiB VirtIO Reads at Boot for Unused `BlockCache::pinned_blocks`
- **Locations**: `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:579-594`.
- **Bottleneck**: Before `sys-io` starts `sys-init`, every `MotorFs` mount issues 64 sequential
  single-block VirtIO reads (64 queue kicks/VM exits/IRQs) and pins 256 KiB of RAM in
  `pinned_blocks`, even though clean boots inspect only 1 block (`txn_log_start`) and
  `pinned_blocks` is never read again after `open()`.
- **Fix**: Delete `pinned_blocks` (**S-19**), reading `txn_log_start` once and batch-reading replay
  blocks only when the journal is dirty.

#### P-2. 8× Full 64-Page `FsClient` Setups at Boot in `strobe::io_thread`
- **Locations**: `src/sys/strobe/src/io_thread.rs:46-105`.
- **Bottleneck**: `strobe` constructs and tears down two `LocalRuntime` + 64-page `io_channel`
  instances per initial log file (8× at boot).
- **Fix**: Keep one persistent `(LocalRuntime, FsClient)` across `strobe::io_thread`'s lifetime.

#### P-3. Unused `Stdio::piped()` Shared-Memory Allocations per Daemon in `sys-init`
- **Locations**: `src/sys/sys-init/src/main.rs:174-183`.
- **Bottleneck**: `sys-init::spawn_service` allocates 3 shared-memory `Stdio::piped()` pairs per
  service and immediately drops `_child`, wasting boot allocations and leaving daemons with broken
  `E_BAD_HANDLE` pipes.
- **Fix**: Spawn headless background services with `Stdio::null()`.

#### P-4. 6–7 Sequential FS RPCs per `Command::spawn` in `rt.vdso`
- **Locations**: `src/sys/lib/rt.vdso/src/rt_process.rs:433, 586-610`;
  `src/sys/sys-io/src/runtime/fs/spawn.rs`.
- **Bottleneck**: Every `Command::spawn` executes `stat` -> (`$PATH` `stat`) -> `open` -> `metadata`
  -> 4-byte `read` (magic check) -> duplicate `metadata` -> `CMD_SPAWN` across IPC.
- **Fix**: Pass the resolved path (or `entry_id` from a single `stat`) directly to `CMD_SPAWN`,
  returning a distinct shebang response for `#!` scripts so native ELF spawns take 1–2 RPCs
  (paired with **S-18** for `rt.vdso` template caching).

#### P-5. Per-Lookup `moto_dns::Client` IPC Connection Setup/Teardown in `rt.vdso`
- **Locations**: `src/sys/lib/rt.vdso/src/net/rt_net.rs:139`.
- **Bottleneck**: `rt_net::dns_lookup` connects and tears down a fresh `moto_dns::Client` IPC
  channel on every `ToSocketAddrs` / `getaddrinfo` lookup.
- **Fix**: Reuse a persistent process-wide `moto_dns::Client` connection (reconnecting on channel
  disconnect).

#### P-6. `dns-resolver` Per-Query Disk Re-Read and TOML Re-Parse of Config and `hosts` Files
- **Locations**: `src/sys/dns-resolver/src/{bridge.rs:34, config.rs:108}`.
- **Bottleneck**: Every incoming DNS query re-reads and re-parses `hosts`, `sys-net.toml`, and
  `dhcp.toml` from disk.
- **Fix**: Cache parsed resolver configuration and `hosts` entries in memory, refreshing `dhcp.toml`
  only on mtime or TTL expiry.

#### P-7. Sequential `A` Then `AAAA` Upstream UDP Queries in `dns-resolver`
- **Locations**: `src/sys/dns-resolver/src/dns.rs:69`.
- **Bottleneck**: `dns-resolver` awaits upstream `A` and `AAAA` UDP queries sequentially, doubling
  WAN DNS lookup latency.
- **Fix**: Send and await `A` and `AAAA` queries concurrently on a single UDP socket.

#### P-30. [MEDIUM] Boot Timestamps From `kloader` Entry

Attribute guest time from the `kloader` entry. The VMM can spend seconds syncing a recently copied
qcow2 file before any guest instruction runs. See the [boot-time plan](boot-time.md).

#### P-31. [MEDIUM] Debug Installation Overlay Mode Walk and File-Logging Append Cost

The external toolchain's `lib/toolchain-native-install.sh` walks the same destination to apply modes
for each contributing overlay. Apply modes once per merged tree. In file logging mode each kernel
record still costs a filesystem append. Frequent per-operation records need a way to detect that
cost.

### 2.2 Userspace Allocator, vDSO, Async Runtime & Stdio

#### P-8. Userspace Double-Zeroing of Every `> 4 KiB` `GlobalAlloc::alloc_zeroed`
- **Locations**: `src/sys/lib/rt.vdso/src/rt_alloc.rs:19-27, 117-122`;
  `src/sys/lib/frusa/src/lib.rs`.
- **Bottleneck**: Neither `BackEndAllocator`, `Frusa4K`, nor `CachedAlloc` overrides
  `GlobalAlloc::alloc_zeroed`, causing Rust's default implementation to `memset` pages just zeroed
  by the kernel in `PageTable::map_page`.
- **Fix**: Implement `alloc_zeroed` on `BackEndAllocator` (fresh `SysMem::alloc` pages are
  kernel-zeroed) and forward `> 4 KiB` `alloc_zeroed` requests directly in `Frusa4K` and
  `CachedAlloc`.

#### P-9. 4 Heap Allocations and `BTreeMap` Churn per `LocalRuntime::spawn`
- **Locations**: `src/sys/lib/moto-sdk/src/async_runtime/local_runtime.rs:884-908`.
- **Bottleneck**: Every `LocalRuntime::spawn` performs 4 heap allocations (`oneshot`, `Box::pin(f)`,
  `Box::pin(wrapper)`, `Arc<MotoWaker>`) plus `BTreeMap` insert, per-poll lookup, and remove.
- **Fix**: Unify `Task` and `MotoWaker` into a single intrusive `Arc<Task>` node (and add
  `spawn_detached` skipping `oneshot`).

#### P-10. [FIXED] Per-Interrupt `SysHandleFuture` Allocation in `Virtqueue::reclaim_task`

`Virtqueue::reclaim_task` now creates one `SysHandleFuture` before its loop and calls `rearm()`
after each completed wait (with **IO-7** / **RT-10**).

#### P-11. `NetPool` Eager `1 -> 0` 65-Page `io_channel` & OS-Thread Teardown
- **Locations**: `src/sys/lib/rt.vdso/src/net/pool.rs:133-288`;
  `src/sys/lib/moto-sdk/src/io/net/channel.rs:1624-1648`.
- **Bottleneck**: Closing the last active socket immediately destroys the 65-page (`260 KiB`)
  `io_channel` and kills its worker OS thread, forcing processes like `dns-resolver` (which opens
  and closes one `UdpSocket` per query) to pay full thread + 65-page shared-memory setup/teardown on
  every query.
- **Fix**: Retain one warm `NetChannel` per process (and multiplex `NetDriver`s onto
  `rt::io_runtime`, **S-8**).

#### P-12. Double `Vec` Heap Allocation on Every `readv` / `writev` Across `moto-rt` and `rt.vdso`
- **Locations**: `src/sys/lib/moto-rt/src/fs.rs:254-307`;
  `src/sys/lib/rt.vdso/src/posix.rs:146-196`.
- **Bottleneck**: Vectored I/O allocates temporary `Vec`s on both sides of the vDSO vtable boundary
  instead of passing ABI-compatible `(ptr, len)` `IoSlice` descriptors directly.
- **Fix**: Pass `(iov_ptr, iov_cnt)` directly across the vDSO entry point without intermediate `Vec`
  conversions (*vet `moto-rt` ABI touch per `AGENTS.md` Note 4*).

#### P-13. Unconditional `SysCpu::sched_yield()` on Every `StdioImpl::write` and `flush`
- **Locations**: `src/sys/lib/rt.vdso/src/stdio.rs:215, 226, 674, 866`.
- **Bottleneck**: Every write/flush to `stdout` or `stderr` — including `Stdio::null()` and
  non-blocking descriptors — issues a `SysCpu::sched_yield()` syscall after `StdioPipe` already
  woke the peer via `SysCpu::wake`, throttling pipe, TUI, and SSH output throughput.
- **Fix**: Remove redundant `SysCpu::sched_yield()` calls from `StdioImpl::write`, `flush`, and
  stdio relay loops.

#### P-32. [MEDIUM-HIGH] Larger Heap Allocation Classes (`frusa` > 4 KiB & `mlibc` `frigg` > 32 KiB)

Rust's `frusa` heap maps and unmaps individual allocations above 4 KiB, and `mlibc`'s `frigg`
allocator does so above 32 KiB. Consider larger `frusa` classes with the required alignment,
recovering layout from an address for C callers, and moving reclaim off the allocation path. For
`mlibc`, compare large-block reuse, in-place growth and populating pages at allocation. QuickJS's
Unicode tests repeatedly grow such buffers.

#### P-33. [MEDIUM-HIGH] Filesystem Client Per-Request Task/Slot and Path-`stat` Overhead

Each synchronous request spawns a task and allocates a reply slot. Compare bounded resident workers
or reusable slots while keeping the response pump runnable (see also **S-7**). A path `stat` also
makes separate lookup and metadata requests. Return both under the same role check and filesystem
lock (see also **P-4**).

#### P-34. [LOW] Rush Non-Socket `stdin` Peek Overhead

Rush peeks at `stdin` so reading one line leaves a following command its input. Measure
byte-at-a-time reads on Motor before proposing removal of non-socket peek. Preserve input boundaries
for both pipes and terminals.

### 2.3 Kernel SMP, Memory Management & Syscall Hot Paths

#### P-14. Burst-Wake Idle-CPU Convoy and Duplicate IPI Storm
- **Locations**: `src/sys/kernel/src/sched/scheduler.rs`; `src/sys/kernel/src/sched/idle.rs`.
- **Bottleneck**: Because an idle CPU's bit in the idle bitmap stays set until the target vCPU exits
  `hlt` (~25 µs), burst wakes (e.g., `futex_wake_all`) repeatedly pick the *same* lowest-numbered
  idle CPU and send `N` duplicate wakeup IPIs while other idle CPUs stay asleep.
- **Fix**: Atomically claim or rotate target bits in the idle bitmap on wakeup dispatch so
  concurrent burst wakes fan out across distinct idle CPUs without duplicate IPIs.

#### P-15. Global `KERNEL_STATS` `Arc` Refcount Bouncing on Every IRQ, Tick, and Wait
- **Locations**: `src/sys/kernel/src/xray/stats.rs:1098` (24 hot kernel call sites).
- **Bottleneck**: Calling `kernel_stats()` clones the global `Arc<KProcessStats>` (2 atomic RMWs per
  call, 4–6 global cacheline bounces per timer IRQ) when
  `kernel_stats_ref() -> &'static KProcessStats` already exists.
- **Fix**: Replace `kernel_stats()` calls with `kernel_stats_ref()`.

#### P-16. Per-Process `PerCpuStats` 84-Metric Allocation Bloat for Kernel-Only Counters
- **Locations**: `src/sys/kernel/src/xray/stats.rs:390-460`.
- **Bottleneck**: Every process allocates all 84 kernel metrics per CPU (`11.2 KiB`/process on 16
  CPUs), even though ~89% of counters are kernel-only and permanently zero on user processes.
- **Fix**: Split the ~12 per-process counters from global kernel-only counters and make the metric
  catalog `static`.

#### P-17. Silent Single-Page Truncation of Process CPU Stats in `fill_percpu_stats_page`
- **Locations**: `src/sys/kernel/src/xray/stats.rs:1147-1175`.
- **Bottleneck**: `fill_percpu_stats_page` stops without indication once a single 4 KiB page fills
  (truncating after ~14 processes on 16 CPUs or ~6 processes on 32 CPUs).
- **Fix**: Add cursor-based pagination to `get_percpu_stats_v1` so userspace collectors read all
  active processes cleanly.

#### P-18. Spinlock-Held Eager Page Zeroing and Missing `total_small_pages()` Preflight
- **Locations**: `src/sys/kernel/src/mm/virt.rs:421-506`;
  `src/sys/kernel/src/mm/virt_intrusive.rs:477-545`.
- **Bottleneck**: Eager allocations zero backing frames while holding `used_segments.lock()` and
  lack a preflight check against `phys::total_small_pages()` (allowing impossible requests to
  trigger OOM kills before failing).
- **Fix**: Preflight eager page counts against `total_small_pages()` and allocate/zero frames
  outside `used_segments.lock()`.

#### P-19. Unbatched Per-Page TLB Shootdowns in `share_range_with`
- **Locations**: `src/sys/kernel/src/mm/virt_intrusive.rs:885-924`.
- **Bottleneck**: `share_range_with` calls `remap_page` in a per-page loop, issuing one cross-CPU
  TLB shootdown IPI per 4 KiB page across 64-page `io_channel` setups.
- **Fix**: Batch PTE updates in `share_range_with` and issue a single range TLB invalidation after
  updating the range.

#### P-20. Full-CR3 TLB Flushes on Small 2 MiB Huge-Page Unmaps
- **Locations**: `src/sys/kernel/src/arch/x64/paging.rs:692-712, 1006`.
- **Bottleneck**: Unmapping even a single 2 MiB huge page passes `num_pages` in 4 KiB units
  (`512 > 33`), triggering a full CR3 flush instead of one `invlpg`.
- **Fix**: Count invalidated TLB leaf entries rather than 4 KiB sub-pages when choosing between
  `invlpg` and full CR3 reload.

#### P-21. `Slab4096` Linear Bitmap Scan From Index 0 on Every Allocation
- **Locations**: `src/sys/kernel/src/mm/slab.rs:180`.
- **Bottleneck**: `Slab4096::alloc` linearly scans full bitmap words from index 0 on every slab
  allocation.
- **Fix**: Track a `next_word: AtomicU8` hint in `Slab4096` updated on allocation and free.

#### P-22. Per-Handle `wait_objects` Spinlock Thrashing in `SysCpu::wait`
- **Locations**: `src/sys/kernel/src/uspace/sys_cpu.rs:80-110, 159`.
- **Bottleneck**: `SysCpu::wait` acquires and releases `wait_objects.lock()` `H + W` times per
  syscall (`H` waited handles + `W` woken handles).
- **Fix**: Batch handle resolution and wake acknowledgments under two lock holds per `SysCpu::wait`.

#### P-23. Heap Allocation Churn in `SysObj` URL Parsing
- **Locations**: `src/sys/kernel/src/uspace/sys_obj.rs`.
- **Bottleneck**: `SysObj` URL parsing performs 5–6 small kernel-heap allocations (`String`/`Vec`)
  on every IPC `get`/`create`/`listen` call.
- **Fix**: Parse and validate `SysObj` URL slices in-place using a bounded stack buffer.

#### P-35. [MEDIUM] Coalesce Cross-CPU Broadcasts at Process Exit

`UserAddressSpace::release_user_memory` interrupts every CPU twice in a row: once to move the CPUs
off the dying page table, and once to invalidate the cached kernel stacks it unmapped. Clear the
stack mappings first and send one message that does both. The message has to carry an eviction and a
kernel range together. A process with one thread, which gained nothing from batching its stacks,
would benefit too.

#### P-36. [MEDIUM] Descending Dense Unmap Order in `unmap_page`

After clearing an entry, `unmap_page` scans the table from entry 0 to see whether it is empty. A
dense segment is cleared in ascending order, so each scan reads every entry already cleared: about
256 reads per page for a full table. In descending order the first read finds a live entry. This
applies to every dense unmap, including the release of a whole address space at exit. Measure a
large small-page unmap and a process exit before changing the order.

#### P-37. [MEDIUM] Skip Per-Thread User-Stack TLB Shootdowns at Process Exit

Each thread's cleanup unmaps its user stack while the page table is still live, with a TLB shootdown
to the CPUs on that table. When the process is exiting, leave the stack to `release_user_memory`,
which frees it on the dead table without one. A thread that exits in a live process must still unmap
its stack.

#### P-38. [MEDIUM] System-Wide Kernel Stack Pool / Reuse

A kernel stack is mapped when a thread starts and unmapped, with a broadcast, when its process
exits. A system-wide pool of stacks would save both. Decide who is charged for a pooled stack, how
many are kept, and how the pool is emptied under memory pressure (see also **S-14**).

#### P-39. [LOW] Lock-Free `PageTable::phys_addr` and Atomic `is_dead`

`PageTable::phys_addr` takes a lock for an immutable root address, and `is_dead` could use an atomic
flag. Both are infrequent, so measure before changing the lock (see also **S-15**).

#### P-40. [MEDIUM] Reclaim Empty `PageAllocatorInner` Descriptor Slabs

`PageAllocatorInner` keeps even entirely unused slabs until address-space teardown. Reclaim them
safely during touch/unmap cycles and concurrent faults (see also **S-16**).

#### P-41. [MEDIUM] Shared CoW Zero Page and Immutable Executable Page Sharing

Evaluate a shared copy-on-write zero page for sparse reservations, including Wasm memory64.
Executable pager fills give each process private text pages. Assess sharing immutable executable
pages and identify any avoidable double copy at spawn.

#### P-42. [LOW] Idle CPU Selection and Halt-Poll Window Evaluation

Evaluate preferring an already polling idle CPU against preserving cache affinity in `sched::post`.
Measure idle host CPU cost before adopting an activity-based halt-poll window (see also **P-14**).

#### P-43. [MEDIUM] Persistent Kernel Wait Sets and Ready Queue

Specify persistent registrations and a ready queue to avoid scanning every handle on each wait.
Account for handle closure, duplication, cancellation and missed wakes, and preserve the small
inline wait used for ordinary RPC (see also **P-22**).

### 2.4 `sys-io` Demand Pager, Storage & Networking Hot Paths

#### P-24. Per-Fault `SysMem::map` / `unmap` TLB Shootdowns for `PageBuf` in `sys-io`'s Demand Pager
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn/pager.rs:163-191, 299`;
  `src/sys/sys-io/src/runtime/fs/spawn.rs:147`.
- **Bottleneck**: Every multi-page demand fault (`8..128 KiB`) allocates and frees a temporary
  `PageBuf` via `SysMem::map` + double-zero + `SysMem::unmap` (cross-CPU TLB shootdown across
  `sys-io` threads), while 1-page faults issue a redundant 1-block `fs.prefetch` before
  `read_exact_at`.
- **Fix**: Reuse a small bounded pool of `128 KiB` `PageBuf`s in `Pager` and skip `prefetch` when
  `first_key == last_key`.

#### P-25. `#[async_trait]` Heap Boxing on Concrete `FS` Enum in `sys-io`
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:137-371`;
  `src/sys/lib/motor-fs/src/fs.rs:569, 959`.
- **Bottleneck**: `dyn FileSystem` is unused in `sys-io`, yet `#[async_trait]` heap-boxes every
  `MemFs` operation and double-boxes every `MotorFs` 4 KiB chunk (with `MotorFs::copy_file_range`'s
  `[u8; 4096]` future exceeding 4 KiB and triggering `SysMem::map`/`unmap` TLB shootdowns per
  chunk).
- **Fix**: Use native `async fn` / concrete `FS` dispatch without `Box<dyn Future>` boxing (paired
  with **S-20**).

#### P-26. Redundant `Entry` Block Fetches and `get_empty_block` Double-Buffer CoW in `MotorFs`
- **Locations**: `src/sys/lib/motor-fs/src/fs.rs:571-595`;
  `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:902-907`.
- **Bottleneck**: `MotorFs` metadata/write paths fetch and validate the same `Entry` block up to 4
  times per RPC, while `BlockCache::get_empty_block` zeroes a clean block only for the caller to
  immediately CoW-allocate and zero a second dirty block.
- **Fix**: Pass already-fetched `CachedBlock`s into `check_access`/`lookup_child`. (**Partially
  fixed** by **IO-5**: `BlockCache::get_empty_block` now clears the dirty buffer directly, skipping
  clean-buffer allocation/zeroing on a miss and skipping the before-image copy on a hit.)

#### P-27. Per-Batch Detached 500 ms Flush-Timer Task Spawns in `MotorFs` `TxnLogger`
- **Locations**: `src/sys/lib/motor-fs/src/txn_log.rs:172`.
- **Bottleneck**: `TxnLogger` spawns a fresh detached 500 ms timer task on every transaction batch
  even when the batch flushes immediately before the timer expires.
- **Fix**: Drive batch flush deadlines from a single reusable timer inside `committer_task`.

#### P-28. Vsock 3× RX Wakeup Amplification and Per-Page `CreditUpdate` Traffic
- **Locations**: `src/sys/sys-io/src/runtime/vsock.rs:1237, 1451, 2138`.
- **Bottleneck**: Vsock triggers 3 `state_notify.notify_one()` wakeups per incoming RX frame and
  emits a `CreditUpdate` VirtIO frame on every single 4 KiB page consumed.
- **Fix**: Coalesce vsock RX notifications into one wakeup per frame and watermark `CreditUpdate`
  emissions (e.g., at 25% of `buf_alloc`).

#### P-29. O(N) TCP Socket Scans on Unmatched SYNs and Ephemeral Port Probes
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/tcp.rs:131, 194`;
  `src/sys/sys-io/src/runtime/net.rs:942`.
- **Bottleneck**: Because `DemuxIndex` does not index listening/bound local TCP ports by port,
  `netstack` linearly scans all sockets before unmatched-SYN `RST` rate limiting and `net.rs`
  linearly scans all sockets on every ephemeral TCP port probe.
- **Fix**: Index bound/listening local TCP ports in `DemuxIndex` (paired with **S-1** and **S-24**)
  so listener lookup and ephemeral port conflict checks are O(1) while unmatched-SYN rate limiting
  runs without scanning sockets.

#### P-44. [MEDIUM] Dynamic Block Cache Capacity Scaling (`RAM/16`)

Decide whether to scale capacity as far as `RAM/16`. The present 144 MiB cache on an 8 GiB guest can
hold either `rustc` or LLVM individually. Weigh avoiding repeated executable reads against the cache
retaining memory after demand falls.

#### P-45. [MEDIUM-HIGH] Multi-Block `on_cmd_write_multi` Transactions & Journaling Overhead

`on_cmd_write_multi` executes a `motor-fs` transaction per block-sized chunk. A bounded multi-block
transaction must preserve partial-write accounting. Metadata-only journaling for new blocks needs
data-before-metadata ordering, and enlarging the 64-block journal would change the disk format.

#### P-46. [MEDIUM] VirtIO Block I/O Request & Completion Overhead

Try an inline response for single-chunk requests. Evaluate draining used entries at poll entry,
inbox sizing and a nonspinning receive separately. Compare sequential throughput, threaded tail
latency and networking under disk load.

#### P-47. [LOW] Lightweight TCP `TIME-WAIT` Footprint

Each connection in `TIME-WAIT` keeps a netstack socket, a `sys-io` socket and a linger task for ten
seconds. Evaluate retaining just the tuple and timer. Small TCP writes and receive batching are
tracked in the [networking plan](networking-remaining-steps.md).

---

## 3. High-Leverage Architectural & Code Simplifications

Each item below is a single cohesive simplification scoped for an incremental 100–300 LOC patch.

#### S-1. Table-Driven TCP Passive Open in `moto-netstack` (~1,500 LOC & ~1 MiB/Listener Removed)
- **Current complexity**: `moto-netstack` requires a full pre-allocated `tcp::Socket` (16 KiB RX/TX
  buffers) in `State::Listen` for every concurrent handshake
  (`sys-io/src/runtime/net/{tcp_listener.rs, tcp_listener/backlog.rs, tcp_listener/half_open.rs,
  socket/tcp.rs}`, ~2,500 LOC). Each listener pre-spawns up to 64 full sockets + async tasks,
  manually evicts half-open sockets, and switches to SYN cookies when all 64 slots fill.
- **Simplification**: Add a lightweight passive-open listener entry + bounded mini-request table
  (with seamless SYN-cookie overflow incorporating **IO-18**) directly in `moto-netstack`'s
  `Interface`, instantiating a `tcp::Socket` only upon valid 3WHS completion and deleting
  `half_open.rs` and `backlog.rs`.

#### S-2. Single Per-Stream Event Loop & Shared `StreamChannelIo` for TCP/Vsock (~700 LOC Removed)
- **Current complexity**: Active TCP connections spawn 5 cooperative tasks and Vsock connections
  spawn 4 tasks on the same single-threaded `LocalRuntime`, coordinating via `Rc<RefCell<...>>`,
  `state_notify`, and `output_lock` while duplicating `io_channel` stream framing, subchannel page
  allocation, and TX queuing across `socket/tcp.rs` and `vsock.rs`.
- **Simplification**: Drive each TCP or Vsock stream from one per-stream `select!` loop backed by a
  shared `StreamChannelIo` helper enforcing `get_remote_page`, `subchannel_mask` validation, and
  bounded TX queues (**IO-1**, **IO-11**, **IO-20**).

#### S-3. Shared `io_channel` Listener Supervisor With OOM Backoff (~200 LOC Removed)
- **Current complexity**: `fs.rs` and `net.rs` maintain separate `io_channel::listen` pool
  supervisors (causing **IO-10**'s recursive `fs.rs` OOM spin-bomb) and pre-fill 64-element `mpsc`
  channels with `()` tickets per connection.
- **Simplification**: Extract one iterative `io_channel` listener supervisor with OOM backoff and a
  lightweight counter+`LocalNotify` semaphore shared by `FS_URL` and `NET_URL`.

#### S-4. Delete Unused `src/sys/lib/timeq` Crate (~135 LOC Removed)
- **Current complexity**: `src/sys/lib/timeq` (135 LOC) has zero callers across the workspace.
- **Simplification**: Remove the unused `timeq` crate from `src/sys/lib/` and workspace manifests.

#### S-5. Prune Dead `Select` Scaffolding From `moto_sdk::mpmc` (~350 LOC Removed)
- **Current complexity**: `moto-sdk/src/mpmc` retains ~350 LOC of unused multi-channel `Select`
  scaffolding with no callers.
- **Simplification**: Remove the dead `Select` modules and helpers from `moto_sdk::mpmc`.

#### S-6. Remove Duplicate `io_channel::{ClientConnection, ServerConnection}` (~500 LOC Removed)
- **Current complexity**: `moto-sdk/src/ipc/io_channel.rs` (2,089 LOC) maintains two parallel
  ring/page implementations: legacy `ClientConnection`/`ServerConnection` (used only by `NetChannel`
  and `icmp.rs`, with `listen()` constructing and `ManuallyDrop`-dismantling `ServerConnection`)
  alongside `Arc<IoChannelImpl>` `(Sender, Receiver)`.
- **Simplification**: Expose non-blocking `try_send`/`try_recv`/`try_alloc_page` on
  `(Sender, Receiver)`, migrate `NetChannel` and `icmp.rs`, and delete
  `ClientConnection`/`ServerConnection`.

#### S-7. Make `FsClient` `Send + Sync` and Delete `rt_fs::AsyncFsClient` Proxy (~300 LOC Removed)
- **Current complexity**: `FsClient` uses `!Send` `RefCell`, forcing `rt.vdso/src/rt_fs.rs` to
  maintain the `AsyncFsClient` task-hopping proxy with `unsafe` cross-thread raw-pointer buffer
  passing (**RT-14**).
- **Simplification**: Split `FsClient` into `Send + Sync` `(Arc<FsClient>, FsDriver)` (matching
  `(NetClient, NetDriver)`), letting caller threads enqueue FS requests directly and deleting
  `AsyncFsClient`.

#### S-8. Multiplex `rt.vdso` `NetPool` / `NetDriver` Onto `rt::io_runtime` (~200 LOC Removed)
- **Current complexity**: `rt.vdso` runs a separate thread-per-4-sockets `LocalRuntime` pool in
  `net/pool.rs` alongside `rt::io_runtime`, driving `NetPool`'s eager `1 -> 0` OS-thread teardown
  (**P-11**).
- **Simplification**: Run `NetDriver` tasks on `rt::io_runtime` and remove `net/pool.rs`'s dedicated
  worker-thread pool.

#### S-9. Unify `stdio_relay.rs` Thread Relays With `rt::io_runtime` Tasks (~150 LOC Removed)
- **Current complexity**: `rt.vdso` maintains two separate stdio relay implementations: dedicated OS
  threads in `stdio_relay.rs` and async tasks in `stdio.rs`.
- **Simplification**: Consolidate stdio relay forwarding onto `rt::io_runtime` async tasks and
  delete `stdio_relay.rs`.

#### S-10. Consolidate `net/blocking.rs` & Custom Wakers Onto `sync_bridge` (~150 LOC Removed)
- **Current complexity**: `rt.vdso/src/net/blocking.rs` duplicates
  `moto_sdk::async_runtime::sync_bridge`'s futex blocking poll bridge while `rt.vdso` defines 6
  separate custom `RawWaker` implementations.
- **Simplification**: Merge `net/blocking.rs` into `sync_bridge` and standardize custom wakers on
  `WaitSet` + `AtomicNotify`.

#### S-11. Remove `StaticPerCpu::get_per_cpu() -> &'static mut T` UB (~60 LOC Net Cleanup)
- **Current complexity**: `StaticPerCpu::get_per_cpu()` hands out `&'static mut T` from `&self` and
  is called reentrantly from IRQ handlers on `Scheduler` and `X2APIC`, creating concurrent aliasing
  `&mut` references.
- **Simplification**: Make `StaticPerCpu` return `&'static T` only, moving `Scheduler`'s two local
  load counters onto `sched_loop`'s stack and using `&self` / direct MSR accesses on `X2APIC`.

#### S-12. Eliminate Kernel `{Process, Thread}::get_mut` `&mut`-From-`&` UB (~150 LOC Net Cleanup)
- **Current complexity**: `Process::get_mut` and `Thread::get_mut` (`uspace/process.rs`) manufacture
  `&mut` references from `&self` via `UnsafeCell` casts across concurrent thread/process operations.
- **Simplification**: Wrap mutable `Process` and `Thread` lifecycle state in
  `SpinLock<ProcessInner>` / `SpinLock<ThreadInner>` + `UnsafeCell<ThreadControlBlock>`, transition
  `ProcessStatus` to `Exiting(code)` as soon as `threads.is_empty()`, and tie `DebugSession`
  (`Weak<Process>`) detach/resume to `Process::release_object`.

#### S-13. Replace Dual-Map `sched/timers.rs` With One `BTreeMap<(Instant, u64), Job>` (~100 LOC)
- **Current complexity**: `src/sys/kernel/src/sched/timers.rs` maintains two synchronized maps
  (`BTreeMap<Instant, BTreeSet<u64>>` + `BTreeMap<u64, Timer>`) plus unused `Ord` implementations.
- **Simplification**: Store `(Instant, timer_id) -> Job` in one `BTreeMap<(Instant, u64), Job>`
  (passing `(Instant, u64)` handles directly to `cancel_timer`).

#### S-14. Replace 30-Lock `SegmentCache` With Exact-Size `KernelStackCache` (~120 LOC Removed)
- **Current complexity**: `SegmentCache` embeds 30 power-of-two `SpinLock<Vec<...>>` buckets inside
  every `UserAddressSpace` (~700 bytes), 29 of which are permanently unused, forcing kernel stacks
  (`6` pages release / `10` pages debug) to round up to `8` / `16` pages.
- **Simplification**: Replace `SegmentCache` with a ~40-line exact-size `KernelStackCache`,
  shrinking `UserAddressSpace` and saving 2 physical frames per thread in release (6 in debug).

#### S-15. Unify `paging.rs` Walkers and Inline `SpinLock<PageTableImpl>` (~160 LOC Removed)
- **Current complexity**: `paging.rs` duplicates 4-level page-table walks across `user_phys_addr`,
  `virt_to_phys`, `is_readable`, `leaf_kind`, and `copy_from_user`, and heap-boxes `PageTable` via
  `UnsafeRef<SpinLock<PageTableImpl>>`.
- **Simplification**: Implement `read_from_user_into` via `pin_user_page` (deleting
  `PageTable::copy_from_user` and `user_phys_addr`), unify the remaining page-table walks into one
  helper, and inline `SpinLock<PageTableImpl>` directly inside `PageTable`.

#### S-16. Share One Direct-Map Intrusive Node Slab in `mm/virt_intrusive.rs` (~70 LOC Removed)
- **Current complexity**: `mm/virt_intrusive.rs` duplicates two identical direct-map intrusive node
  slabs (`PageAllocatorInner` and `SegmentMap`).
- **Simplification**: Extract one shared 45-line generic direct-map intrusive node slab in
  `virt_intrusive.rs`.

#### S-17. Delete Dead `PageSize*` Types in `kernel::mm` (~50 LOC Removed)
- **Current complexity**: `src/sys/kernel/src/mm/mod.rs:83-150` retains unused `PageSize*`
  trait/struct definitions with zero callers.
- **Simplification**: Remove the dead `PageSize*` types from `mm/mod.rs`.

#### S-18. Unify `sys-io` ELF Parsers & Pre-Relocate `rt.vdso` Once at Boot (~300 LOC Removed)
- **Current complexity**: `sys-io` links `third_party/elfloader` solely to re-parse and re-relocate
  `rt.vdso` (`rt_vdso.rs`, `spawn/vdso.rs`) on every child spawn alongside its own `spawn/elf.rs`
  parser (**P-4**).
- **Simplification**: Parse `rt.vdso` once at boot using `spawn/elf.rs`, cache a pre-relocated
  writable segment template for child spawns, and remove the `third_party/elfloader` dependency from
  `sys-io`.

#### S-19. Delete Unused `BlockCache::pinned_blocks` (~70 LOC Removed)
- **Current complexity**: `moto-sdk/src/async_fs/block_cache.rs` maintains `pinned_blocks` state
  populated by 64 serialized VirtIO reads at mount (**P-1**) that is never accessed after
  initialization.
- **Simplification**: Remove `pinned_blocks` from `BlockCache` and read journal blocks directly
  during `TxnLogger` replay only when needed.

#### S-20. Unify `copy_file_range` & Share `async_fs::checks` Policy Helpers (~180 LOC Removed)
- **Current complexity**: `MotorFs` and `MemFs` each implement `copy_file_range` (with
  `MotorFs::copy_file_range` holding a 4 KiB array across `.await`, **P-25**, and diverging on
  partial-write error semantics) and duplicate chmod/create/move validation checks.
- **Simplification**: Implement `copy_file_range` once at the `sys-io` `FS` layer using reusable
  page buffers and share pure validation helpers in `moto_sdk::async_fs::checks`.

#### S-21. Replace `stats_server.rs` Throwaway `LocalRuntime`s With One Channel (~80 LOC Removed)
- **Current complexity**: `sys-io/src/stats_server.rs` constructs two throwaway
  `LocalRuntime::new()` instances on every stats scrape.
- **Simplification**: Query `sys-io:runtime` over one persistent cross-thread stats channel
  initialized at startup.

#### S-22. Delete Dead Helpers in `sys-io/src/util.rs` (~110 LOC Removed)
- **Current complexity**: `sys-io/src/util.rs:52-160` (109 LOC) has no callers.
- **Simplification**: Remove the unused helpers from `sys-io/src/util.rs`.

#### S-23. Remove Unused `crc` Crate & Dead `city_hash.rs` Variants in `motor-fs` (~500 LOC)
- **Current complexity**: The `crc` dependency in `motor-fs/Cargo.toml` and ~500 LOC of unused hash
  variants in `motor-fs/src/city_hash.rs` have no callers.
- **Simplification**: Remove `crc` from `motor-fs/Cargo.toml` and prune unused functions from
  `motor-fs/src/city_hash.rs`.

#### S-24. Remove Shadow CIDR, Route & Port Tables Duplicating `moto-netstack` (~300 LOC Removed)
- **Current complexity**: `sys-io/src/runtime/net.rs` and `net/device.rs` maintain parallel
  `ip_addresses: HashMap<IpCidr, usize>`, `ipv4_routes`, `ipv6_routes`, `assigned_tcp_ports`, and
  `assigned_udp_ports` structures mirroring state already owned and indexed by `moto-netstack`'s
  `Interface` (`ip_addrs`, `routes`, `DemuxIndex`).
- **Simplification**: Query `moto-netstack`'s `Interface` and `SocketSet`/`DemuxIndex` directly as
  the single source of truth for local address ownership, route selection, and port binding.

#### S-25. [LOW] Evaluate `LocalServer` `retired` Endpoint Retention

Decide whether all `LocalServer` users need the `retired` endpoint held across disconnect and a
failed refill. Any simplification must account for service-name ownership while the last listener is
gone.

#### S-26. [MEDIUM] Evaluate Single Bidirectional `io_channel` for `rmux`

`rmux` uses two authenticated connections per client, a pairing token, output forwarders and a
doorbell. Evaluate whether one bidirectional `io_channel` would simplify the thread-based server
while preserving peer-mask checks, backpressure and hangup detection. Keep probe coverage for states
the ordinary client cannot exercise.

#### S-27. [LOW] Share Sysbox Error Formatting, Directory Mapping, and Option Parsing

Consider sharing the error formatting in `wc::strerror`, the directory error mapping and common
option parsing. The parsing shared by `head` and `tail` still lives in `head.rs` and uses
command-specific function pointers.

#### S-28. [LOW] Define GNU `diff` Compatibility Contract and Simplify Confusing-Line Selection

Decide which GNU `diff` tie-breaking and format options are part of the compatibility contract
before simplifying confusing-line selection or removing fixtures. Preserve bounded search, usable
hunk boundaries and exit statuses.

#### S-29. [LOW] Deduplicate Sysbox Test `stderr` Filtering

Sysbox's command tests duplicate `stderr` filtering in the `head`, `tail` and `diff` fixtures. The
utilities harness uses a narrower filter. Share the rule without hiding a command's own output.

#### S-30. [LOW] Share Stylesheet and Navigation Markup Across Installed HTML Manuals

The installed HTML manuals repeat the stylesheet and navigation markup. Evaluate how to share them
while keeping the offline manuals usable.

---

## 4. GitHub Issue 52

These items stem from https://github.com/moturus/motor-os/issues/52.

#### RT-22. [MEDIUM] `IoPage::bytes_mut(&self)` & Duplicate `get_remote_page` `&mut [u8]` Aliasing
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/io_channel.rs:367-384, 898-904, 1111-1117, 1420-1426,
  1609-1611, 1896-1898`; `src/sys/sys-io/src/runtime/net/socket/tcp.rs:2751-2753`.
- **Mechanism**:
  1. `IoPage::bytes_mut(&self) -> &mut [u8]` delegates to `RawChannel::page_bytes`
     (`#[allow(clippy::mut_from_ref)]`), allowing safe Rust to obtain multiple overlapping
     `&mut [u8]` (or `&[u8]` + `&mut [u8]`) slices to the same 4 KiB channel page simultaneously
     (`noalias` UB).
  2. Even with `IoPage::bytes_mut(&mut self)`, safe
     `{ClientConnection, ServerConnection, Sender, Receiver}::get_remote_page(&self, index)` does
     not track locally live recovered peer pages, allowing safe code to call `get_remote_page(idx)`
     twice and hold two distinct `mut IoPage` instances aliasing the same peer page before either
     drops.
- **Fix**: Change `IoPage::bytes_mut` (and `TcpRxBuf::bytes_mut`) to take `&mut self`, and reject
  duplicate concurrent `get_remote_page` recoveries of the same peer page (or restrict remote pages
  to non-`&mut` access) so safe code cannot construct two live mutable handles to one page.

#### RT-23. [MEDIUM-HIGH] Unsound Typed Reinterpretation & Unmapped Access in `ipc::sync` & `stats`
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/sync.rs:29-44, 322-340, 401-430, 451-464, 533-551`;
  `src/sys/lib/moto-sdk/src/stats/mod.rs:134-153`; `src/sys/lib/moto-sdk/src/sys_io/stats.rs:16-48`;
  `src/sys/sys-io/src/runtime/net/stats.rs:890-898`.
- **Mechanism**:
  1. **Arbitrary-type & over-aligned reinterpretation**: `ClientConnection::{req, resp}` and
     `LocalServerConnection::{req, resp}` accept any `T: Sized`, checking only
     `size_of::<T>() <= channel_size` (neither bit-pattern validity nor
     `align_of::<T>() <= PAGE_SIZE_SMALL`), allowing safe Rust to reinterpret channel bytes as
     `&T`/`&mut T` for types with bit invariants (`&'static u8`, `bool`, `NonZero*`, `enum`s) or
     alignment `> 4096`. `moto_sdk::stats::{encode_pods, decode_pods}` has the same soundness flaw
     with `T: Copy` (and divides by zero on ZSTs).
  2. **Unconnected server page fault**: `LocalServerConnection::new` (`pub fn`) reserves unmapped
     virtual address space (`flags = 0`) until a client connects, yet safe `data()`, `data_mut()`,
     `req()`, and `resp()` never check `self.connected()`, faulting (`#PF`) when called before
     connection.
  3. **Cross-process UB in `sys-io`**: `TcpSocketStatsV1` embeds Rust `enum`s `TcpState` (`0..=7`)
     and `TcpProtocolState` (`0..=10`), and `sys-io`'s unprivileged `CMD_TCP_STATS` handler forms
     `&mut GetTcpSocketStatsResponse<MAX_TCP_SOCKET_STATS>` directly over the client-writable shared
     page before overwriting only `0..stats.len()` — allowing an unprivileged client pre-filling
     its page with `0xFF` to trigger invalid-discriminant UB in `sys-io`.
- **Fix**: Bound `ipc::sync` typed accessors and `stats::{encode_pods, decode_pods}` by an `unsafe`
  POD/wire-type contract enforcing any-bit-pattern validity, no uninitialized padding writes, and
  `align_of::<T>() <= PAGE_SIZE_SMALL` (e.g. `bytemuck::Pod` once `RequestHeader`/`ResponseHeader`
  store `seq` as raw `u64` accessed via `AtomicU64::from_ptr`, or a dedicated `unsafe` wire trait);
  replace `enum` fields on `TcpSocketStatsV1` with raw integer wire fields + explicit padding
  (matching `moto-dns`); and check `self.connected()` before exposing `LocalServerConnection`
  buffers.

#### RT-24. [MEDIUM] `GetTcpSocketStatsResponse::socket_stats` Overflow & Slice Provenance UB
- **Locations**: `src/sys/lib/moto-sdk/src/sys_io/stats.rs:205-258`.
- **Mechanism**:
  1. **Unchecked arithmetic overflow**: `GetTcpSocketStatsResponse::socket_stats` computes
     `(self.num_results as usize) * size_of::<TcpSocketStatsV1>()` and `start_addr + len` without
     checked arithmetic; with overflow checks disabled, large `num_results` wraps past the page-end
     check and passes an oversized count to `slice::from_raw_parts` (and with overflow checks
     enabled, panics instead of returning `Err`; see also **RT-4** for `ipc::sync::RawChannel`).
  2. **Provenance UB for `2 <= num_results <= 56`**: `IoStatsService::get_tcp_socket_stats` calls
     `self.conn.resp::<GetTcpSocketStatsResponse<1>>().socket_stats()`, forming
     `&GetTcpSocketStatsResponse<1>` (`[TcpSocketStatsV1; 1]`, 72-byte field provenance) and calling
     `slice::from_raw_parts(..., num_results)` to read up to 56 entries past the borrowed `[T; 1]`
     object (Stacked/Tree Borrows UB whenever `>= 2` TCP sockets exist).
- **Fix**: Remove `<const N: usize>` and `unsafe { slice::from_raw_parts(...) }` from
  `GetTcpSocketStatsResponse`, using a fixed `[TcpSocketStatsV1; MAX_TCP_SOCKET_STATS]` array,
  validating `self.num_results <= MAX_TCP_SOCKET_STATS as u64`, and returning
  `&self.socket_stats[..self.num_results as usize]` in safe Rust (matching
  `ListExternalNetDevicePidsResponse::pids`).

---

## 5. Test Gates, Coverage & Open Investigations

### 5.1 `full-test.sh --all-debug` Blockers

#### T-1. [MEDIUM-HIGH] System OOM Fixture Recovery-Round and Child-Wait Assertions

After the gate uses a RAM filesystem, a `System` allocation can be charged a whole 512-page block.
The fixture assumes a single recovery round. Recovery can end at 768 free pages, so the next
whole-block charge can take free memory below 512 and start a second round before the large victim
releases its memory. Decide what the assertion should prove about victim selection and when recovery
should end. A separate assertion infers that a child parked by sampling it from the parent and can
miss the wait.

#### T-2. [MEDIUM-HIGH] `rt.vdso` `DEBUG` Records in Exact Command-Output Comparisons

Rush tests in `phase0`, `phase3`, `phase5`, `phase6` and `shared_input`, and `rmux` pane tests, can
receive `rt.vdso` `DEBUG` records along with command output. Decide where these records belong or
teach the affected comparisons to recognize them. Keep command diagnostics visible. The remaining
native suites still need a complete pass with normal logging in both capability profiles.

#### T-3. [MEDIUM-HIGH] Wasm Role Matrix and Editor Deadlines on Debug Images

The four-role Wasm matrix has a 120 s budget and takes roughly 180–210 s on a debug image. The
toolchain editor check can miss its 20 s deadline for `rust-analyzer`'s diagnostic after a save.
Establish which costs belong to the debug system and which the checks are intended to bound.

### 5.2 Test Coverage & Small-Guest Gates

#### T-4. [MEDIUM] Native Filesystem, Netstack, and Allocator Unit-Test Coverage

The `motor-fs` unit tests use Tokio and a host file-backed block device. Port the fixture to a
runtime and disposable device available on Motor. Native release coverage also omits `netstack` unit
tests because of their build cost, and the `frusa` `stress_test` because of large-allocation cost.

#### T-5. [LOW] Wasm Suite on Below-256-MiB Guests

The 256 MiB gate misses `sys-io`'s below-256-MiB limits. Decide whether release images should
exercise the Wasm suite at 224 MiB. The debug image needs more memory for `javy build`.

#### T-6. [LOW] 96 MiB `systest` Suite Scope

Decide whether this size must run the full suite. `spawn_wait_kill::test_first_calls_at_once` starts
32 children together. Their working sets exceed the available RAM and the OOM killer ends children
whose exit statuses the fixture expects to be successful.

#### T-7. [MEDIUM] One-vCPU Poll Contention Coverage

The hammer in `test_add_races_source_close` and `test_registration_races_source_close` can occupy a
full scheduler tick between operations. A woken waiter can lose the registry mutex again. Preserve
contention coverage when assessing ordinary test cost, mutex handoff or scheduler changes.

#### T-8. [MEDIUM-HIGH] WireGuard Under Sustained UDP Load (`systest wireguard-load`)

The manual `systest wireguard-load` can lose its single ICMP reply during a sustained UDP flood. The
receive ring and host tap queue can fill while `sys-io` is off-CPU. UDP TX backpressure alone does
not account for the lost probe. Establish where RX progress stops before putting the load case back
in the gate (see **IO-7** [fixed], **IO-8** [fixed], and **IO-9** [open]).

### 5.3 Open Failure Investigations (Unconfirmed Root Cause)

#### INV-1. [MEDIUM] Occasional Loopback Resets in Debug `systest`

The poll and net-driver cases expect data followed by an orderly close. If a reset recurs, identify
which reset branch ran and whether the last write reached the peer. Unread input, zero linger and
orphan limits can each legitimately produce a reset.

#### INV-2. [HIGH] Native Lorry Self-Build Stall

Compiler output and a separate SSH status query both stopped. If it recurs, capture the dispatched
unit, child PID, pipe EOF, filesystem waits and server stacks together. A blocked compiler alone
does not explain an unresponsive SSH query.

#### INV-3. [MEDIUM-HIGH] `strobe` Logging Rotation RPC Stall

A rotation request waited indefinitely while the kernel log and other services continued. Correlate
the RPC sequence with `strobe`'s bounded I/O queue and file flush completion.

#### INV-4. [MEDIUM] Host SSH Full-Duplex Channel-Send Failure

In the full-duplex `russhd` case a child writes a large `stdout` while leaving `stdin` unread.
Capture both channel and connection-close errors on recurrence. The channel error can obscure the
underlying transport error.

#### INV-5. [MEDIUM] VirtIO RX Monitor Intervention State Capture

If the monitor has to wake a stalled completion waiter, capture the used-ring indices, armed event
index, IRQ wake count and waiter state together (see also **IO-7** [fixed] and **IO-9** [open]).

#### INV-6. [HIGH] Network Loss After SSH Disconnect

The reported loss of network service has no confirmed cause. If it recurs, capture `sys-io` and the
busy threads' stacks from the console.

#### INV-7. [HIGH] Unresolved `sys-io` Abort During Listener Exhaustion (2026-09-10)

The abort during listener pressure has no confirmed stack or allocation site. If it recurs, retain
the abort site and socket and memory state before attributing it to TCP ring growth.
