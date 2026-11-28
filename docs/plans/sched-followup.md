# Scheduler follow-up

Open questions left by the change that runs woken threads first and lets a
thread keep its CPU after a page fault (commit ee3b978b).
[scheduler.md](../scheduler.md) describes the behaviour.

The numbers compare that commit with the one before it (603b657c). They
were measured in November 2026 with release builds under Cloud Hypervisor,
on a host that is itself a KVM guest: one boot before the change, two or
three after.

## Cost for threads that wake each other often

With every CPU busy, each wake now interrupts a CPU and shortens its
slices. Workloads that wake threads all the time pay for it.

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

For 2 ms after a wake, a CPU lets one waiting thread run ahead of a thread
that continues after a page fault. Two cases have neither a test nor a
measurement:

- The CPU takes the next thread in its own queue without checking that the
  thread was woken.
- If the thread it let ahead takes a page fault too, the first thread can
  wait a slice or two.

## Poll contention tests at one vCPU

`test_add_races_source_close` and `test_registration_races_source_close`
in systest were not run at one vCPU after the change. The "One-vCPU poll
contention" item in [future-work.md](future-work.md) asks to keep their
contention coverage in mind when the scheduler changes.
