use crate::config::{uCpus, MAX_CPUS};
use core::{marker::PhantomData, ptr::from_ref, sync::atomic::*};

pub struct StaticPerCpu<T: 'static> {
    data: [AtomicUsize; MAX_CPUS as usize],
    // Conceptually holds per-CPU `&'static T` references without moving or
    // dropping `T`, so `StaticPerCpu<T>` is `Send`/`Sync` iff `T: Sync`.
    _unused: PhantomData<&'static T>,
}

impl<T: 'static> StaticPerCpu<T> {
    pub const fn init() -> Self {
        Self {
            data: [const { AtomicUsize::new(0) }; MAX_CPUS as usize],
            _unused: PhantomData,
        }
    }

    pub fn set_per_cpu(&self, val: &'static T) -> &'static T {
        let cpu = crate::arch::current_cpu();
        let addr = from_ref(val) as usize;
        let res =
            self.data[cpu as usize].compare_exchange(0, addr, Ordering::Release, Ordering::Relaxed);
        assert!(res.is_ok(), "StaticPerCpu slot already set for cpu {cpu}");
        val
    }

    pub fn get_per_cpu(&self) -> &'static T {
        self.get_for_cpu(crate::arch::current_cpu())
    }

    pub fn get(&self) -> Option<&'static T> {
        let ptr =
            self.data[crate::arch::current_cpu() as usize].load(Ordering::Acquire) as *const T;
        // SAFETY: `set_per_cpu` only publishes valid `&'static T` pointers with Release ordering.
        unsafe { ptr.as_ref() }
    }

    pub fn get_for_cpu(&self, cpu: uCpus) -> &'static T {
        let ptr = self.data[cpu as usize].load(Ordering::Acquire) as *const T;
        // SAFETY: `set_per_cpu` only publishes valid `&'static T` pointers with Release ordering.
        unsafe { ptr.as_ref() }.expect("uninitialized StaticPerCpu slot")
    }

    /// Call `f()` for each initialized cpu. Break the loop if `f()` returns true.
    pub fn for_each_cpu<F: FnMut(uCpus, &T) -> bool>(&self, f: &mut F) {
        for cpu in 0..crate::arch::num_cpus() {
            let ptr = self.data[cpu as usize].load(Ordering::Acquire) as *const T;
            let Some(val) = (unsafe { ptr.as_ref() }) else {
                continue;
            };
            if f(cpu, val) {
                break;
            }
        }
    }

    pub fn is_null(&self) -> bool {
        self.data[crate::arch::current_cpu() as usize].load(Ordering::Acquire) == 0
    }

    pub fn count_set(&self) -> uCpus {
        let mut count: uCpus = 0;

        for entry in &self.data {
            if entry.load(Ordering::Acquire) != 0 {
                count += 1;
            }
        }
        count
    }

    pub fn spin_until_all_set(&self) {
        while self.count_set() < crate::arch::num_cpus() {
            crate::arch::nop();
        }
    }
}
