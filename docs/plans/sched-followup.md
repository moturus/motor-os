# Scheduler follow-up

Open questions left by the change that runs woken threads first and lets a
thread keep its CPU after a page fault (commit `1dbf27d4`).
[scheduler.md](../scheduler.md) describes the behaviour.

## Queue turns and idle CPUs

A non-boot CPU could halt with a pinned job waiting as far back as
`dbfd27c3`, before the wake changes. A remote CPU could queue the job and
deliver its wake IPI after the last local queue check. The next pass could
clear `wake`, take an empty global turn and enter halt polling. The poll
watches `wake` and the global queue. With no pending software timer, the
job could wait for an unrelated interrupt. The scheduler now rechecks the
local queue before either idle path and takes another turn if work is pending.
[Halt poll](../../src/sys/kernel/src/sched/scheduler.rs#L348)
[Idle entry](../../src/sys/kernel/src/sched/scheduler.rs#L646)

With only global work waiting, CPU 0 can run the loop's housekeeping twice
on empty local turns before dispatching a job. The release build also emits
a hardware divide for `(curr_iteration - 1) % (local_turns + 1)`. A small
turn counter and a probe of the other queue on a miss would avoid both
costs while preserving CPU 0's 2:1 share when both queues have work.
[Queue selection](../../src/sys/kernel/src/sched/scheduler.rs#L607)

## Cost for threads that wake each other often

With every CPU busy, wakes can interrupt a CPU and shorten its slices.
Workloads that wake threads all the time pay for it.

|                                               | Four vCPUs   | Two vCPUs      |
|-----------------------------------------------|--------------|----------------|
| Futex stress, ping-pong phase                 | 122 → 159 ms | 40 → 57 ms     |
| Futex stress, wake-all phase                  | within noise | 9 → 16 ms      |
| Futex stress, barrier phase                   | within noise | 13 → 25 ms     |
| Threads that only pass messages to each other | 7% less done | 10% less done  |
| Mix of computing and file-system calls        | 3% less done | 6–8% less done |

Three things have not been tried:

- sending no interrupt when the waking thread is about to wait itself;
- choosing a different CPU to interrupt (today it is the woken thread's
  last CPU, or the next one);
- keeping the short slices for a time other than 2 ms.

### Wakes during dispatch

A busy CPU can dequeue a compute job just before `run_job()` sets
`running_a_job`. A poster that reads the flag in that interval skips
`serve_woken()`.
The compute job can then start a normal 10 ms slice with the woken thread
already waiting. Publish the short-slice window for a contended wake and
check it as the target commits to running a job.
[Job entry](../../src/sys/kernel/src/sched/scheduler.rs#L460)
[Wake placement](../../src/sys/kernel/src/sched/scheduler.rs#L858)

A wake for a pinned thread always calls `wake()`, even when `serve_woken()`
finds that the busy target's timer will fire within 200 µs. Coalescing
those IPIs could reduce the cost of remote pinned wakes. Preserve the
polling and halted CPU wake protocol when deciding whether to send the IPI.
[Pinned wake path](../../src/sys/kernel/src/sched/scheduler.rs#L875)

The architecture guide says a woken thread runs within about 0.2 ms.
Describe that figure as the requested slice on one busy CPU. Earlier
woken jobs and work already queued for a pinned thread's CPU can delay
dispatch.
[Architecture guide](../../img_files/motor-toolchain/user/lib/www/architecture.html#L448)

## TCP with no other load

Neither result is confirmed or explained.

- At two vCPUs the request-response rate from the host went from 16,000 to
  15,300 per second, and receive throughput from 730 to 690 MiB/s.
- At four vCPUs send throughput measured 392 MiB/s against 427, with
  samples between 344 and 418. Request-response and receive did not get
  worse.

Measure both kernels again with more boots before looking for a cause.

## Timeouts and new threads on busy CPUs

A thread whose sleep or wait timeout expires, and a thread that was just
created, queue behind the threads that were preempted. A 1 ms sleep next to
one compute thread per vCPU takes about 4 ms at four vCPUs, 8 ms at two and
11 ms at one. At two vCPUs it took 4.8 ms in the one boot measured before
the change. How long a new thread waits has not been measured.

Decide whether either should run first like a woken thread. If timeouts
did, a thread that sleeps in a loop with short timeouts would run ahead of
compute threads every time.

## Page faults next to woken threads

A thread normally resumes on the same CPU after a resolved page fault.
During the 2 ms wake window the scheduler can run one waiting job ahead
of the faulting thread.

- **A faulting thread can keep the CPU past its tick.**
  `post_resolved_pf()` checks the tick before putting the faulting thread
  at the front of the local queue. If the tick arrives just after the
  check, the next pass clears it for load accounting and still gives the
  thread its continuation. A runnable peer can wait another 10 ms. Decide
  whether to resume after draining due timers, while the loop still knows
  whether a tick occurred. [Fault posting](../../src/sys/kernel/src/sched/scheduler.rs#L803)
  [Tick consumption](../../src/sys/kernel/src/sched/scheduler.rs#L550)
- **The fault path bypasses the eight-wake limit.** `take_woken_job()`
  takes a global woken job without consulting or updating
  `woken_in_a_row`. If the eighth preferred job faults, a ninth can run
  ahead of the same waiting ordinary job. Apply the same budget at both
  global dequeue sites. [Fault dequeue](../../src/sys/kernel/src/sched/scheduler.rs#L491)
  [Ordinary dequeue](../../src/sys/kernel/src/sched/scheduler.rs#L629)
- **A second fault can displace the first continuation.** When A faults,
  the scheduler can run B ahead of it. The local selection takes the job
  at index 1, which can be an ordinary pinned compute job. If B also
  faults, it goes in front of A. Resuming B clears the CPU's single
  `resolved_pf_waiting` flag and leaves A waiting for an ordinary local
  turn. An explicit per-CPU slot could hold A's continuation and let B
  queue normally while that slot is occupied.
  [Local selection](../../src/sys/kernel/src/sched/scheduler.rs#L483)
  [Continuation dispatch](../../src/sys/kernel/src/sched/scheduler.rs#L591)

## Scheduler tests

In a four-vCPU debug guest, both busy-CPU checks in `systest sched-fairness`
passed. The subsequent check compares median elapsed times for a 1 ms
sleep alongside each worker on the same CPU.

| Four-vCPU debug run                     | Syscall-bound worker | Fault-bound worker | Ratio check |
|-----------------------------------------|---------------------:|-------------------:|-------------|
| Overlapping sys-io boot self-tests      |             3.900 ms |          11.826 ms | Failed      |
| After all 94 boot self-tests completed  |            11.031 ms |          11.019 ms | Passed      |

The test requires the second median to be below 1.5 times the first.
The faster syscall-bound sleeps during boot set a 5.850 ms threshold for
the separate fault-bound phase.
Test directly whether a runnable peer gets CPU time when a tick lands
during a page fault. Keep the existing worst-sleep check.
[Fairness test](../../src/sys/tests/systest/src/sched_fairness.rs#L45)

On `a43d01bb`, `systest sched-fairness` and `systest futex-stress 1`
passed in release guests with one and four vCPUs. The one-vCPU fairness
run exercises the two busy-CPU checks. Futex stress also passed on four
vCPUs in debug.

### Poll contention tests at one vCPU

The one-vCPU release `systest test-poll` suite passed, including
`test_add_races_source_close` and `test_registration_races_source_close`.
Keep both cases in future scheduler comparisons.
[One-vCPU poll contention](future-work.md)
