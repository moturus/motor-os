// In-kernel tracing.
use core::sync::atomic::*;

use alloc::boxed::Box;

use crate::{
    arch::time::Instant,
    config::{uCpus, TRACE_BUFFER_SIZE},
};

use crate::util::{SpinLock, StaticPerCpu, StaticRef};

const _: () = assert!(TRACE_BUFFER_SIZE.is_power_of_two());

#[derive(Copy, Clone)]
struct TraceRecord {
    ts: Instant,
    event: &'static str,
    arg0: u64,
    arg1: u64,
    arg2: u64,
}

impl TraceRecord {
    const EMPTY: Self = Self {
        ts: Instant::nan(),
        event: "",
        arg0: 0,
        arg1: 0,
        arg2: 0,
    };

    fn new(event: &'static str, arg0: u64, arg1: u64, arg2: u64) -> Self {
        Self {
            ts: Instant::now(),
            event,
            arg0,
            arg1,
            arg2,
        }
    }

    fn dump(&self, cpu: uCpus) {
        crate::write_serial!(
            "{} {}: {} 0x{:x} 0x{:x} 0x{:x}\n",
            self.ts.as_u64(),
            cpu,
            self.event,
            self.arg0,
            self.arg1,
            self.arg2
        );
    }
}

fn without_interrupts<R>(f: impl FnOnce() -> R) -> R {
    // Local non-`nomem` cli/sti act as compiler memory barriers around lock access
    // (third_party/x86_64 0.14.9 marks interrupts::disable/enable `nomem`).
    const RFLAGS_IF: u64 = 1 << 9;
    let rflags = crate::arch::read_rflags();
    unsafe { core::arch::asm!("cli", options(nostack)) };
    let res = f();
    if (rflags & RFLAGS_IF) != 0 {
        unsafe { core::arch::asm!("sti", options(nostack)) };
    }
    res
}

struct TraceBufferInner {
    next_record: usize,
    traces: [TraceRecord; TRACE_BUFFER_SIZE],
}

struct TraceBuffer(SpinLock<Box<TraceBufferInner>>);

impl TraceBuffer {
    fn new() -> &'static Self {
        // Initialize in place on the heap so debug builds do not stage a 6 KiB
        // `TraceBufferInner` temporary on a 20 KiB IST or kernel stack.
        let mut inner = Box::<TraceBufferInner>::new_uninit();
        let inner = unsafe {
            let base = inner.as_mut_ptr();
            core::ptr::addr_of_mut!((*base).next_record).write(0);
            let traces = core::ptr::addr_of_mut!((*base).traces).cast::<TraceRecord>();
            for i in 0..TRACE_BUFFER_SIZE {
                traces.add(i).write(TraceRecord::EMPTY);
            }
            inner.assume_init()
        };
        Box::leak(Box::new(TraceBuffer(SpinLock::new(inner))))
    }

    fn add_trace(&self, event: &'static str, arg0: u64, arg1: u64, arg2: u64) {
        without_interrupts(|| {
            // Skip if a cross-CPU dump holds the lock (tracing is stopped) or an NMI reentered.
            let Some(mut inner) = self.0.try_lock() else {
                return;
            };
            let idx = inner.next_record;
            inner.next_record = idx.wrapping_add(1);
            inner.traces[idx & (TRACE_BUFFER_SIZE - 1)] = TraceRecord::new(event, arg0, arg1, arg2);
        });
    }

    fn dump(cpu: uCpus, buffer: &Self) {
        without_interrupts(|| {
            // Never spin on the current CPU (a fault may have interrupted add_trace),
            // and bound remote waits so a wedged CPU cannot stall watchdog dumps.
            let mut guard = buffer.0.try_lock();
            if guard.is_none() && cpu != crate::arch::current_cpu() {
                for _ in 0..10_000 {
                    core::hint::spin_loop();
                    guard = buffer.0.try_lock();
                    if guard.is_some() {
                        break;
                    }
                }
            }
            let Some(inner) = guard else {
                crate::write_serial!("\nTRACE DUMP for CPU {}: buffer locked\n\n", cpu);
                return;
            };

            crate::write_serial!("\nTRACE DUMP for CPU {}:\n\n", cpu);
            let mut next = inner.next_record;
            if next > TRACE_BUFFER_SIZE {
                next &= TRACE_BUFFER_SIZE - 1;
                for trace in &inner.traces[next..] {
                    trace.dump(cpu);
                }
            }
            for trace in &inner.traces[..next] {
                trace.dump(cpu);
            }
        });
    }
}

struct Tracer {
    tracing: AtomicBool,
    buffers: StaticPerCpu<TraceBuffer>,
}

impl Tracer {
    fn start_tracing(&self) {
        self.tracing.store(true, Ordering::Release);
    }
    fn stop_tracing(&self) {
        self.tracing.store(false, Ordering::Release);
    }
    fn is_tracing(&self) -> bool {
        self.tracing.load(Ordering::Acquire)
    }
}

static TRACER: StaticRef<Tracer> = StaticRef::default_const();

pub fn trace(event: &'static str, arg0: u64, arg1: u64, arg2: u64) {
    let Some(tracer) = TRACER.get() else {
        return;
    };
    if !tracer.tracing.load(Ordering::Relaxed) {
        return;
    }
    let buffer = match tracer.buffers.get() {
        Some(buf) => buf,
        None => {
            let buf = TraceBuffer::new();
            tracer.buffers.set_per_cpu(buf)
        }
    };

    buffer.add_trace(event, arg0, arg1, arg2)
}

pub fn trace_irq(irq: u64, arg1: u64, arg2: u64) {
    let Some(tracer) = TRACER.get() else {
        return;
    };
    if !tracer.tracing.load(Ordering::Relaxed) {
        return;
    }
    let Some(buffer) = tracer.buffers.get() else {
        return; // Don't allocate in IRQ.
    };

    buffer.add_trace("irq", irq, arg1, arg2)
}

pub fn start() {
    assert!(!TRACER.is_set());

    TRACER.set(Box::leak(Box::new(Tracer {
        tracing: AtomicBool::new(true),
        buffers: StaticPerCpu::init(),
    })))
}

pub fn stop() {
    if let Some(tracer) = TRACER.get() {
        tracer.stop_tracing();
    }
}

// NOTE: might be called from an IRQ context.
pub fn dump() {
    static DUMPING: AtomicBool = AtomicBool::new(false);
    let dumping = DUMPING.swap(true, Ordering::SeqCst);
    if dumping {
        return;
    }

    let tracer = TRACER.get();
    if tracer.is_none() {
        crate::write_serial!("tracing::dump(): tracing not enabled.\n");
        DUMPING.store(false, Ordering::Release);
        return;
    }

    let tracer = unsafe { tracer.unwrap_unchecked() };
    if !tracer.is_tracing() {
        crate::write_serial!("tracing::dump(): not tracing.\n");
        DUMPING.store(false, Ordering::Release);
        return;
    }

    let mut dump = |cpu: uCpus, buffer: &TraceBuffer| -> bool {
        TraceBuffer::dump(cpu, buffer);
        false
    };

    crate::write_serial!("tracing::dump(): starting.\n");
    tracer.stop_tracing();
    tracer.buffers.for_each_cpu(&mut dump);
    tracer.start_tracing();
    crate::write_serial!("tracing::dump(): done.\n");
    DUMPING.store(false, Ordering::Release);
}
