# Scheduler

The kernel scheduler decides which thread runs on which CPU. Every CPU runs
the same loop: take a runnable thread from a queue, run it until it waits,
exits, or is preempted, then take the next one. There are no priorities and
no scheduling groups. All runnable threads are equal, so a process with many
busy threads gets more CPU time than a process with few.

A time slice is 10 ms. Two rules keep a thread from waiting that long when
it should not have to: a thread that was just woken runs ahead of threads
that were preempted, and a thread that takes a page fault keeps its CPU.

Workloads that must be isolated from each other belong in separate VMs.

## Threads and the kernel

A thread in user mode can be preempted at any point. The kernel cannot:
kernel code never blocks except in the wait syscall, so a thread inside a
syscall keeps its CPU until the syscall returns or waits. An interrupt that
arrives while the kernel runs only records what has to be done.

## Queues

Each CPU has a queue of its own, and there is one global queue.

A CPU's own queue holds the threads that only this CPU will run, mostly
threads pinned to it and threads given to it while it was idle. No other CPU
takes threads from it.

The global queue holds every other runnable thread, and any CPU can take
from it. This keeps threads from waiting on one CPU while another has
nothing to do.

A CPU takes one thread from its own queue, then one from the global queue,
and so on; an empty queue is skipped. CPU 0 takes two threads from its own
queue for each one from the global queue, because the `sys-io` runtime
thread is pinned there and all I/O goes through it.

Each time around the loop, before it takes a thread, a CPU delivers the
wakes that are pending and the timeouts that are due.

## Where a runnable thread goes

When a thread that is not pinned becomes runnable, the kernel looks for an
idle CPU, starting with the CPU the thread last ran on, where its data is
most likely still in the cache. An idle CPU gets the thread at once. If
every CPU is busy, the thread goes to the global queue: to the back, unless
it was just woken (see [Wakes](#wakes)).

A pinned thread goes to the back of its CPU's queue.

## Time slices

Each CPU has one timer. It fires at the end of the slice, or earlier if a
timeout on that CPU is due.

If the timer fires while a thread runs in user mode and nothing is waiting
for this CPU, the thread carries on. Otherwise it is preempted and goes to
the back of the global queue, or of its CPU's queue if it is pinned.

If the timer fires while a thread is inside a syscall, the thread first
finishes the syscall. Then it gives up the CPU and is queued like a
preempted thread. A thread that spends nearly all its time in syscalls
therefore cannot hold a CPU for much longer than a slice.

A device interrupt wakes the driver thread that waits for it. If the
interrupt arrives while a thread runs in user mode, the CPU has nothing else
to run, and another CPU is idle, the idle CPU delivers the wake and the
interrupted thread carries on. Otherwise the interrupted thread is
preempted.

## Wakes

A thread is woken when another thread or an interrupt ends its wait: a futex
wake, data arriving on a pipe or a socket, a reply to an IPC request, a
device interrupt for a driver. Such a thread usually has little to do before
it waits again, and something else is waiting for the result. If it queued
behind preempted threads while every CPU was busy, it would wait a full
slice for each thread ahead of it.

So when no CPU is idle, a woken thread is treated differently:

- In the global queue it goes ahead of every thread that was not woken, and
  behind the woken threads already there.
- One busy CPU is told to end its current slice within 200 µs. It is the
  CPU the woken thread last ran on, or the next CPU if the wake comes from
  that one.
- For the next 2 ms, that CPU uses 200 µs slices whenever a thread is
  waiting in its own queue or in the global queue. One wake is usually
  followed by others (a request, its reply, the next request), and the short
  slices serve them without an interrupt for each.

A woken thread that is pinned goes to the back of its CPU's queue, and that
CPU shortens its slices in the same way.

A CPU that has taken eight woken threads in a row while a thread that was
not woken is waiting takes that thread next, so a steady stream of wakes
cannot starve the other threads.

These are not wakes, and the thread is queued like a preempted thread:

- a timeout that expires;
- a wait that returns because a wake was already pending, so that the thread
  never slept;
- a yield;
- a new thread;
- a thread that waited for memory or was paused by a debugger.

`wait` gives up the CPU whenever another thread is waiting for it, even if a
wake is already pending. If a wake is pending and nothing else is waiting,
it returns at once.

### Direct switch

A thread can wake another thread and wait in one call, naming the other
thread as the one to run next (`SysCpu::wait` with a swap target). If that
thread is waiting, the kernel switches to it on the same CPU without using
a queue. Synchronous IPC between two processes works this way: a request and
its reply cost one switch each.

## Page faults

A page fault that the kernel resolves at once, such as the first touch of a
lazily allocated page, is not a reason to reschedule. The thread continues
on the same CPU, however many threads are waiting. Its slice still ends at
the timer.

Within 2 ms of a wake, a CPU lets one waiting thread from its own queue or
one global woken thread run ahead when the current thread takes a page fault
(ordinary non-woken threads on the global queue do not run ahead). The
faulting thread continues after it.

A fault on a file-backed page that is not in memory yet makes the thread
wait until `sys-io` has read the page, and a fault that cannot get memory
waits for memory ([oom-handling.md](oom-handling.md)). In both cases the
thread is then queued like a preempted thread.

## Timeouts

A timeout belongs to the CPU on which the thread started to wait. That CPU's
timer fires when the earliest of its timeouts is due, and the CPU queues the
thread like a preempted thread. With every CPU busy a sleep therefore ends
late: a 1 ms sleep next to one compute thread per CPU takes about 4 ms on
four CPUs, 8 ms on two, and 11 ms on one.

## Idle CPUs

A CPU that finds nothing to run spins for up to 200 µs, watching for work,
and then halts. A spinning CPU notices new work in about a microsecond and
needs no interrupt; waking a halted CPU on a VM takes about 25 µs. After
three spins in a row that found nothing, the spin shrinks to 10 µs until
work arrives.

Motor OS supports up to 64 vCPUs. Each sets its bit in the idle bitmap
before spinning and keeps it set until it resumes scheduling. Before
halting it checks for a pending wake and checks both queues. A CPU that
adds a thread to the global queue checks the bitmap again after the
enqueue. That way, if a CPU went idle too late to get the thread directly
and too early to see it in the queue, the sender wakes it. A busy CPU
still gets the short slice for a woken thread because the idle CPU may
run a local thread first.

A halted CPU other than the boot CPU stops its timer unless a timeout is
pending. The boot CPU keeps its timer running to update the system clock
about once a second.

## Pinning a thread to a CPU

`SysCpu::affine_to_cpu` pins the calling thread to one CPU or removes the
pin. The change takes effect the next time the thread is queued. A thread
cannot be pinned to a set of CPUs. Only the I/O manager may pin a thread to
CPU 0, where `sys-io` keeps its runtime thread.

## What the scheduler does not do

- It has no priorities, nice values, or deadlines.
- It does not look at how much CPU time a thread has used. Threads are
  served in queue order.
- It does not balance the CPUs' own queues. Only the global queue moves
  threads between CPUs, and a pinned thread never moves.
- It has no groups and no limits per process.

## Measurements

The numbers below were measured in November 2026 with a release build on
four vCPUs, under Cloud Hypervisor on a host that is itself a KVM guest.
Compute threads keep all four CPUs busy: four of them for the page-fault
row, eight for the others. "Before" is the kernel without the wake and
page-fault rules (commit `603b657c`).

| With every CPU busy                    | Before   | Now         |
|----------------------------------------|----------|-------------|
| Pipe round trip to a child process     | 21 ms    | 1.2 ms      |
| Message exchange between two threads   | 25 ms    | 2 µs        |
| Loopback TCP connect                   | 80 ms    | 0.28 ms     |
| Starting a process                     | 410 ms   | 2.9 ms      |
| One ssh command                        | 2.7 s    | 26 ms       |
| TCP request-response from the host     | 23 per s | 4,700 per s |
| First touch of a lazily allocated page | 10 ms    | 1.2 µs      |

The message exchange is shown as a median; its 95th percentile is 0.15 ms.

Threads that only compute are not affected: without wakes nothing changes.
Threads that wake each other all the time pay for the rules. Four pairs of
threads that do nothing but pass messages to each other get 7% less done,
and the ping-pong phase of the futex stress test takes 30% longer. Compute
threads that share the CPUs with such threads used to get nearly all the CPU
time. Now the time is split about evenly between all runnable threads.

## Observing it

The kernel counts what the scheduler does. Read the counters with
`stats get 1::1` (kernel provider and kernel scope) before and after a run and take the
difference ([profiling](recipes/profiling.md)).

| Metric                         | Counts                                                   |
|--------------------------------|----------------------------------------------------------|
| `placement_hint_idle`          | Runnable threads given to their last CPU, which was idle |
| `placement_other_idle`         | Runnable threads given to another idle CPU               |
| `placement_queue_global`       | Runnable threads put on the global queue                 |
| `irq_fast_return_timer`        | Timer interrupts that left the running thread alone      |
| `irq_preempt_timer`            | Timer interrupts that preempted it                       |
| `irq_fast_return_wake`         | Device interrupts that left the running thread alone     |
| `irq_preempt_wake`             | Device interrupts that preempted it                      |
| `sched.syscall_exit_yields`    | Threads that gave up the CPU at the end of a syscall     |
| `sched.page_fault_tick_yields` | Yields after a tick during fault resolution, per process |
| `wait_fast_path`               | Waits that returned at once                              |
| `wait_paused`                  | Waits that gave up the CPU                               |
| `direct_switch`                | Swap waits that switched to their target directly        |
| `direct_switch_miss`           | Swap waits that missed, system-wide and per caller PID   |
| `sched.poll_hit`               | Idle spins that found work                               |
| `sched.poll_miss`              | Idle spins that ended in a halt                          |
| `sched.ipi_elided`             | Work given to a spinning CPU without an interrupt        |

## Code

Under `src/sys/kernel/src`: `sched/scheduler.rs` holds the queues, the
per-CPU loop, the choice of a CPU for a runnable thread, and the timer
handling; `sched/timers.rs` holds the timeouts. Waiting, waking, and the
direct switch are in `uspace/sys_cpu.rs` and `uspace/process.rs`, the
interrupt entry points in `arch/x64/irq.rs`.

The numbers above are constants in `scheduler.rs`:

| Constant               | Value  | Meaning                                              |
|------------------------|--------|------------------------------------------------------|
| `SCHED_SLICE`          | 10 ms  | Time slice                                           |
| `WAKE_SLICE`           | 200 µs | Time slice on a CPU that was told about a wake       |
| `WAKE_WINDOW`          | 2 ms   | How long after a wake that CPU keeps the short slice |
| `MAX_WOKEN_IN_A_ROW`   | 8      | Woken threads a CPU takes ahead of a waiting thread  |
| `HALT_POLL`            | 200 µs | How long an idle CPU spins before it halts           |
| `HALT_POLL_IDLE`       | 10 µs  | The same once several spins in a row found nothing   |
| `HALT_POLL_IDLE_AFTER` | 3      | How many such spins                                  |

## Tests

`src/sys/tests/systest/src/sched_fairness.rs` runs inside Motor OS as part
of `src/tests/full-test.sh`. With compute threads on every CPU it checks
that 512 page faults take less than 500 ms and that 64 message exchanges
between two threads take less than 300 ms. With two or more CPUs it also
wakes unpinned peers after confirming they are waiting, varying the delay
across the polling window. It checks that a 1 ms sleep on a CPU shared with
a thread that spends nearly all its time in syscalls, or with one that
takes page faults all the time, never takes longer than 150 ms. In the
page-fault check, a peer yields 16 times on the same CPU. At least one of
the faulting thread's slices must end on a tick during those turns.
`futex_stress.rs` in the same directory exercises waits and wakes under
load; `full-test.sh` runs it briefly and `stress-soak.sh` for longer.
