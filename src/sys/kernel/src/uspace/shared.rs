use crate::{
    mm::{MappingOptions, PageType},
    uspace::sysobject::object_from_handle,
    util::{SpinLock, StaticRef},
};
use alloc::{
    borrow::ToOwned,
    collections::BTreeMap,
    string::String,
    sync::{Arc, Weak},
};
use moto_sys::{ErrorCode, SysHandle};

use super::oom::wait::{HandleOp, Retry};
use super::{sysobject::SysObject, Process};

// A SysObject shared between different userspace processes.
struct Shared {
    page_type: PageType,
    page_num: u16,

    owner_addr: u64,
    owner: Weak<Process>,
    url: Arc<String>,

    sharer: Weak<SysObject>,
    // We have to use a mutex here, because the field is initialized
    // dynamically on connect, which can race with a drop/wake by the sharer.
    sharee: SpinLock<Weak<SysObject>>,
}

unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

impl Shared {
    fn new_sharer(
        page_type: PageType,
        page_num: u16,
        owner_addr: u64,
        url: Arc<String>,
        service_owner: Weak<Process>,
        process_owner: Weak<Process>,
    ) -> (Arc<Self>, Arc<SysObject>) {
        let (sharer, shared) = SysObject::new_cyclic(url.clone(), process_owner, |me| {
            Arc::new(Self {
                page_type,
                page_num,
                owner_addr,
                owner: service_owner,
                url,
                sharer: me.clone(),
                sharee: SpinLock::new(Weak::new()),
            })
        });
        (shared, sharer)
    }

    fn wake_other(&self, wakee_id: u64, wakee_thread: SysHandle, this_cpu: bool) -> Result<(), ()> {
        if let Some(sharer) = self.sharer.upgrade() {
            if sharer.id() == wakee_id {
                let lock = self.sharee.lock(line!());
                if let Some(sharee) = lock.upgrade() {
                    if sharee.closed() {
                        return Err(());
                    }
                    if wakee_thread != SysHandle::NONE {
                        return sharee.wake_thread(wakee_thread, this_cpu);
                    }
                    sharee.wake(this_cpu);
                    return Ok(());
                }
            } else {
                if sharer.closed() {
                    return Err(());
                }
                if wakee_thread != SysHandle::NONE {
                    return sharer.wake_thread(wakee_thread, this_cpu);
                }
                sharer.wake(this_cpu);
                return Ok(());
            }
        }
        Err(())
    }

    // W7: wake_other(wakee_thread = NONE, this_cpu = true), but claiming
    // the peer's waiting thread for a direct switch (see
    // SysObject::wake_for_switch). Ok(None) means the peer was woken (or
    // had nothing to wake) without a claimable thread.
    fn wake_other_for_switch(
        &self,
        wakee_id: u64,
    ) -> Result<Option<Arc<super::process::Thread>>, ()> {
        if let Some(sharer) = self.sharer.upgrade() {
            if sharer.id() == wakee_id {
                let lock = self.sharee.lock(line!());
                if let Some(sharee) = lock.upgrade() {
                    if sharee.closed() {
                        return Err(());
                    }
                    return Ok(sharee.wake_for_switch());
                }
            } else {
                if sharer.closed() {
                    return Err(());
                }
                return Ok(sharer.wake_for_switch());
            }
        }
        Err(())
    }

    fn on_sharer_dropped(&self) {
        let lock = self.sharee.lock(line!());
        if let Some(sharee) = lock.upgrade() {
            sharee.on_sibling_dropped(); // Wakes the peer.
        }
    }

    fn on_drop(&self, child: &SysObject) {
        // Pointer identity still works during Drop, when Weak::upgrade fails.
        if core::ptr::eq(self.sharer.as_ptr(), child) {
            self.release_name(child.id());
            self.on_sharer_dropped();
        } else if let Some(sharer) = self.sharer.upgrade() {
            sharer.on_sibling_dropped(); // Wakes the peer.
        }
    }

    fn release_name(&self, sharer_id: u64) {
        // Unnamed IPC pairs do not participate in service discovery.
        if self.owner.ptr_eq(&Weak::new()) {
            return;
        }
        let mut listeners = LISTENERS.lock(line!());
        let Some(service) = listeners.get_mut(&self.url) else {
            return;
        };
        // An exited owner's remaining handles must not affect its successor.
        if !service.owner.ptr_eq(&self.owner) {
            return;
        }
        // Connected endpoints are already absent; a listener is removed by ID
        // without scanning other endpoints under the global registry lock.
        service.pending.remove(&sharer_id);
        service.endpoints -= 1;
        if service.endpoints == 0 {
            listeners.remove(&self.url);
        }
    }
}

struct Service {
    owner: Weak<Process>,
    // Listening and connected server endpoints both reserve the service name.
    endpoints: usize,
    // Small tree nodes avoid reallocating the entire pool on growth.
    pending: BTreeMap<u64, Arc<Shared>>,
}

// It would have been better to use a HashMap, but it is unavailable in [no-std].
// TODO: use a HashMap instead of BTreeMap.
static LISTENERS: StaticRef<SpinLock<BTreeMap<Arc<String>, Service>>> = StaticRef::default_const();

static IPC_PAIR_URL: StaticRef<Arc<String>> = StaticRef::default_const();

pub(super) fn init() {
    use alloc::boxed::Box;
    LISTENERS.set(Box::leak(Box::new(SpinLock::new(BTreeMap::new()))));
    IPC_PAIR_URL.set(Box::leak(Box::new(Arc::new("ipc_pair".to_owned()))));
}

// Validates the advertised `shared:` range inside `normal_memory`. Endpoints
// match their advertised `(page_type, page_num)` tokens while `map_shared`
// validates and shares the full equal-sized backing segments (preserving
// `io_channel`, whose 131-page `RawChannel` advertises `page_num = 64`).
fn check_shared_range(addr: u64, page_type: PageType, page_num: u16) -> Result<(), ErrorCode> {
    if page_num == 0 {
        return Err(moto_rt::E_INVALID_ARGUMENT);
    }
    let page_size = page_type.page_size();
    if !addr.is_multiple_of(page_size) {
        return Err(moto_rt::E_INVALID_ARGUMENT);
    }
    let size = u64::from(page_num) * page_size;
    // User `shared:` IPC endpoints live strictly in normal user memory, never
    // in the custom runtime/vDSO region or kernel space.
    if addr
        .checked_add(size)
        .is_none_or(|end| end > moto_sys::USERSPACE_REGION_END)
    {
        return Err(moto_rt::E_INVALID_ARGUMENT);
    }
    Ok(())
}

/// Publishes a listener in `LISTENERS` before its handle is installed.
pub(super) fn create(
    owner: &Arc<Process>,
    url: String,
    owner_addr: u64,
    page_type: PageType,
    page_num: u16,
) -> Result<Arc<SysObject>, ErrorCode> {
    // Only sys-io can create "sys-io" listeners.
    if url == "sys-io" && owner.pid() != super::process::SYS_IO_PID {
        return Err(moto_rt::E_NOT_ALLOWED);
    }
    check_shared_range(owner_addr, page_type, page_num)?;

    let url = Arc::new(url);
    let process_owner = Arc::downgrade(owner);
    let mut listeners = LISTENERS.lock(line!());
    let service = listeners.entry(url.clone()).or_insert_with(|| Service {
        owner: process_owner.clone(),
        endpoints: 0,
        pending: BTreeMap::new(),
    });
    if !service.owner.ptr_eq(&process_owner) {
        if service
            .owner
            .upgrade()
            .is_some_and(|proc| proc.status().is_alive())
        {
            log::debug!("User error: Shared URL '{url}' exists with a different owner.");
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        // Process handles can retain an exited owner; they do not reserve URLs.
        service.owner = process_owner.clone();
        service.endpoints = 0;
        service.pending.clear();
    }

    // Only registered endpoints may run service-name cleanup on drop.
    let (shared, sharer) = Shared::new_sharer(
        page_type,
        page_num,
        owner_addr,
        url,
        process_owner.clone(),
        process_owner,
    );

    service.endpoints += 1;
    service.pending.insert(sharer.id(), shared);
    Ok(sharer)
}

pub(super) fn get(
    retry: &Retry,
    requestor: &Arc<Process>,
    url: String,
    requestor_addr: u64,
    page_type: PageType,
    page_num: u16,
) -> Result<Arc<SysObject>, crate::mm::AllocationFailure> {
    check_shared_range(requestor_addr, page_type, page_num)?;
    let (listener, owner_process) = {
        let mut listeners = LISTENERS.lock(line!());
        if let Some(service) = listeners.get_mut(&url) {
            let Some(proc) = service
                .owner
                .upgrade()
                .filter(|proc| proc.status().is_alive())
            else {
                listeners.remove(&url);
                return Err(moto_rt::E_NOT_FOUND.into());
            };
            loop {
                let Some((_, shared)) = service.pending.first_key_value() else {
                    // Exhausting the listener pool does not release ownership.
                    return Err(moto_rt::E_NOT_READY.into());
                };
                // This drops the upgraded reference under LISTENERS. That is safe
                // only because a named endpoint gets a process handle right after
                // create and is closed before its last reference drops; a last
                // drop of an open endpoint would self-deadlock in release_name.
                if shared.sharer.upgrade().is_none_or(|sharer| sharer.closed()) {
                    service.pending.pop_first();
                    continue;
                }

                if shared.page_type != page_type || shared.page_num != page_num {
                    log::debug!("shared: get: '{url}': pages don't match.");
                    return Err(moto_rt::E_INVALID_ARGUMENT.into());
                }
                let (_, listener) = service.pending.pop_first().unwrap();
                // Takeover clears pending, so the listener's page is in the
                // address space of the service owner mapped below.
                debug_assert!(listener.owner.ptr_eq(&service.owner));
                log::debug!("shared: got '{url}'.");
                break (listener, proc);
            }
        } else {
            log::debug!("shared: get: bad url: '{url}'.");
            return Err(moto_rt::E_NOT_FOUND.into());
        }
    };

    debug_assert!(listener.sharee.lock(line!()).upgrade().is_none());

    let mapping_result = (|| {
        // These regions are already accounted. Both spaces can need new
        // metadata; check both recipients before consuming the listener.
        retry.check_space(owner_process.address_space(), 0)?;
        retry.check_space(requestor.address_space(), 0)?;
        crate::mm::user::UserAddressSpace::map_shared(
            owner_process.address_space(),
            listener.owner_addr,
            requestor.address_space(),
            requestor_addr,
            MappingOptions::USER_ACCESSIBLE
                | MappingOptions::READABLE
                | MappingOptions::WRITABLE
                | MappingOptions::DONT_ZERO,
        )
    })();
    if let Err(err) = mapping_result {
        log::debug!("shared: get: failed to map: {err:?}.");
        requeue(listener);
        return Err(err);
    }
    let sharee = SysObject::new_owned(
        listener.url.clone(),
        listener.clone(),
        Arc::downgrade(requestor),
    );
    *listener.sharee.lock(line!()) = Arc::downgrade(&sharee);

    Ok(sharee)
}

// Returns a listener that a failed connection left unconnected to its pool,
// unless its server closed it or lost the name in the meantime. The server is
// not woken: it has nothing to serve.
fn requeue(listener: Arc<Shared>) {
    // Declared before the guard, so it drops after unlocking: dropping the
    // last reference to an open endpoint runs name cleanup, which locks.
    let Some(sharer) = listener.sharer.upgrade() else {
        return;
    };
    let mut listeners = LISTENERS.lock(line!());
    if let Some(service) = listeners.get_mut(&listener.url) {
        // A close after this check finds the listener pooled and removes it.
        if service.owner.ptr_eq(&listener.owner) && !sharer.closed() {
            service.pending.insert(sharer.id(), listener);
        }
    }
}

/// Attempts to wake the peer.
pub(super) fn try_wake(
    maybe_shared: &SysObject,
    wakee_thread: SysHandle,
    this_cpu: bool,
) -> Result<(), ()> {
    let shared = maybe_shared.owner().downcast_ref::<Shared>().ok_or(())?;
    shared.wake_other(maybe_shared.id(), wakee_thread, this_cpu)
}

/// W7: try_wake(wakee_thread = NONE, this_cpu = true), claiming the woken
/// thread for a direct switch when possible.
pub(super) fn try_wake_for_switch(
    maybe_shared: &SysObject,
) -> Result<Option<Arc<super::process::Thread>>, ()> {
    let shared = maybe_shared.owner().downcast_ref::<Shared>().ok_or(())?;
    shared.wake_other_for_switch(maybe_shared.id())
}

pub(super) fn has_peer(maybe_shared: &Arc<SysObject>) -> Result<bool, moto_rt::ErrorCode> {
    let Some(shared) = super::sysobject::object_from_sysobject::<Shared>(maybe_shared) else {
        return Err(moto_rt::E_BAD_HANDLE);
    };

    let sharer_open = shared
        .sharer
        .upgrade()
        .is_some_and(|sharer| !sharer.closed());
    let sharee_open = shared
        .sharee
        .lock(line!())
        .upgrade()
        .is_some_and(|sharee| !sharee.closed());
    Ok(sharer_open && sharee_open)
}

pub(super) fn peer_owner(
    this: super::process::ProcessId,
    maybe_shared: &Arc<SysObject>,
) -> Option<Arc<Process>> {
    if let Some(shared) = super::sysobject::object_from_sysobject::<Shared>(maybe_shared) {
        let sharer = shared
            .sharer
            .upgrade()
            .and_then(|sharer| sharer.process_owner().upgrade());
        let sharee = shared
            .sharee
            .lock(line!())
            .upgrade()
            .and_then(|sharee| sharee.process_owner().upgrade());

        if let Some(sharer) = &sharer {
            if sharer.pid() == this {
                return sharee;
            }
        }

        if let Some(sharee) = &sharee {
            if sharee.pid() == this {
                return sharer;
            }
        }
    }

    None
}

pub(super) fn on_drop(maybe_shared: &SysObject) {
    if let Ok(shared) = Arc::downcast::<Shared>(maybe_shared.owner().clone()) {
        if maybe_shared.mark_closed() {
            shared.on_drop(maybe_shared);
        }
    }
}

pub(super) fn new_ipc_pair_objects(
    process1: Weak<Process>,
    process2: Weak<Process>,
) -> (Arc<SysObject>, Arc<SysObject>) {
    let url = IPC_PAIR_URL.clone();
    // Unnamed pairs have no service owner.
    let (shared, obj1) =
        Shared::new_sharer(PageType::Unknown, 0, 0, url.clone(), Weak::new(), process1);
    let obj2 = SysObject::new_owned(url, shared.clone(), process2);
    *shared.sharee.lock(line!()) = Arc::downgrade(&obj2);
    (obj1, obj2)
}

pub(super) fn create_ipc_pair(
    retry: &Retry,
    requesting_thread: &super::process::Thread,
    process1_handle: SysHandle,
    process2_handle: SysHandle,
) -> Result<(SysHandle, SysHandle), crate::mm::AllocationFailure> {
    let requestor = requesting_thread.owner();

    fn process_from_handle(
        owner: &Arc<Process>,
        handle: SysHandle,
    ) -> Result<Arc<Process>, ErrorCode> {
        match handle {
            SysHandle::SELF => Ok(owner.self_pinned().unwrap()),
            _ => match object_from_handle::<Process>(owner, handle) {
                Some(process) => Ok(process),
                None => Err(moto_rt::E_INVALID_ARGUMENT),
            },
        }
    }

    let process1 = process_from_handle(&requestor, process1_handle)?;
    let process2 = process_from_handle(&requestor, process2_handle)?;
    let permit1 = process1.reserve_handle()?;
    let permit2 = process2.reserve_handle()?;
    // The stricter class covers both tables and the shared allocation.
    use crate::mm::AllocationClass;
    let class = if [&requestor, &process1, &process2]
        .iter()
        .any(|p| p.address_space().allocation_class() == AllocationClass::User)
    {
        AllocationClass::User
    } else {
        AllocationClass::System
    };
    retry.check_kheap(class, HandleOp::IpcPair)?;

    let (obj1, obj2) = new_ipc_pair_objects(Arc::downgrade(&process1), Arc::downgrade(&process2));

    log::debug!(
        "created ipc pair: {}:{}-{}:{}",
        process1.pid().as_u64(),
        obj1.id(),
        process2.pid().as_u64(),
        obj2.id()
    );

    Ok((permit1.add_endpoint(obj1), permit2.add_endpoint(obj2)))
}

#[cfg(debug_assertions)]
pub(super) fn self_test(owner: &Arc<Process>) {
    assert!(LISTENERS.lock(line!()).is_empty());

    // Named listener: cyclic `sharer` weak pointer upgrades while live and
    // matches `SysObject` pointer identity during `Drop` to release the name.
    let url = String::from("self-test-cyclic-listener");
    let listener = create(owner, url.clone(), 0, PageType::SmallPage, 1).unwrap();
    let listener_shared = listener.owner().downcast_ref::<Shared>().unwrap();
    assert!(core::ptr::eq(
        listener_shared.sharer.as_ptr(),
        Arc::as_ptr(&listener)
    ));
    assert!(Arc::ptr_eq(
        &listener_shared.sharer.upgrade().unwrap(),
        &listener
    ));
    assert_eq!(LISTENERS.lock(line!()).get(&url).unwrap().endpoints, 1);
    drop(listener);
    assert!(LISTENERS.lock(line!()).is_empty());

    // Unnamed IPC pair: both endpoints share one `Shared` allocation and
    // drop-time `sharer` pointer identity notifies `sharee`.
    let (ep1, ep2) = new_ipc_pair_objects(Weak::new(), Weak::new());
    let s1 = ep1.owner().downcast_ref::<Shared>().unwrap();
    let s2 = ep2.owner().downcast_ref::<Shared>().unwrap();
    assert!(core::ptr::eq(s1, s2));
    assert!(core::ptr::eq(s1.sharer.as_ptr(), Arc::as_ptr(&ep1)));
    assert!(Arc::ptr_eq(&s1.sharer.upgrade().unwrap(), &ep1));
    assert!(Arc::ptr_eq(
        &s1.sharee.lock(line!()).upgrade().unwrap(),
        &ep2
    ));
    assert_eq!(try_wake(&ep1, SysHandle::NONE, false), Ok(()));
    assert_eq!(ep2.wake_count(), 1);
    assert_eq!(try_wake(&ep2, SysHandle::NONE, false), Ok(()));
    assert_eq!(ep1.wake_count(), 1);
    drop(ep1);
    assert!(ep2.sibling_dropped());
    assert_eq!(ep2.wake_count(), 2);

    let (ep1, ep2) = new_ipc_pair_objects(Weak::new(), Weak::new());
    drop(ep2);
    assert!(ep1.sibling_dropped());
    assert_eq!(ep1.wake_count(), 1);

    // `shared:` IPC rejects zero pages, unaligned addresses, region-end
    // overflows, and `custom_memory` / kernel addresses on both `create` and
    // `get` (before service lookup), leaving any pooled valid listener untouched.
    let small = crate::mm::PAGE_SIZE_SMALL;
    let last_normal = moto_sys::USERSPACE_REGION_END - small;
    let retry = Retry::default();
    let absent = String::from("self-test-absent-shared");
    assert_eq!(
        get(&retry, owner, absent.clone(), 0, PageType::SmallPage, 1).err(),
        Some(moto_rt::E_NOT_FOUND.into())
    );
    let listener = create(owner, url.clone(), last_normal, PageType::SmallPage, 1).unwrap();
    for (addr, kind, num) in [
        (0, PageType::SmallPage, 0),
        (1, PageType::SmallPage, 1),
        (small + 8, PageType::SmallPage, 1),
        (small, PageType::MidPage, 1),
        (moto_sys::USERSPACE_REGION_END, PageType::SmallPage, 1),
        (last_normal, PageType::SmallPage, 2),
        (u64::MAX - small + 1, PageType::SmallPage, 2),
        (
            moto_sys::CUSTOM_USERSPACE_REGION_START,
            PageType::SmallPage,
            1,
        ),
        (moto_rt::RT_VDSO_START, PageType::SmallPage, 1),
        (moto_rt::RT_VDSO_BYTES_ADDR, PageType::SmallPage, 1),
        (moto_rt::RT_VDSO_VTABLE_VADDR, PageType::SmallPage, 1),
        (
            moto_sys::CUSTOM_USERSPACE_REGION_END - small,
            PageType::SmallPage,
            1,
        ),
        (moto_sys::KernelStaticPage::VADDR, PageType::SmallPage, 1),
        (moto_sys::ProcessStaticPage::VADDR, PageType::SmallPage, 1),
    ] {
        assert_eq!(
            create(owner, String::from("self-test-bad-shared"), addr, kind, num).err(),
            Some(moto_rt::E_INVALID_ARGUMENT),
            "accepted bad listener ({addr:#x}, {kind:?}, {num})"
        );
        assert_eq!(
            get(&retry, owner, absent.clone(), addr, kind, num).err(),
            Some(moto_rt::E_INVALID_ARGUMENT.into()),
            "lookup preceded range check for ({addr:#x}, {kind:?}, {num})"
        );
        assert_eq!(
            get(&retry, owner, url.clone(), addr, kind, num).err(),
            Some(moto_rt::E_INVALID_ARGUMENT.into()),
            "accepted bad connector ({addr:#x}, {kind:?}, {num})"
        );
    }
    {
        let listeners = LISTENERS.lock(line!());
        let svc = listeners.get(&url).unwrap();
        assert_eq!(svc.endpoints, 1);
        assert_eq!(svc.pending.len(), 1);
    }
    drop(listener);
    assert!(LISTENERS.lock(line!()).is_empty());

    crate::raw_log!("shared cyclic endpoint tests PASS");
}
