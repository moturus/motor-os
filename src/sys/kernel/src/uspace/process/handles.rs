use super::WaitObject;
use crate::mm;
use crate::uspace::oom::wait::{HandleOp, Retry};
use crate::uspace::{shared, sys_ray_dbg, SysObject};
use crate::util::SpinLock;
use alloc::collections::{btree_map::Entry, BTreeMap};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use moto_sys::{ErrorCode, SysHandle};

// Per-process custom handle table (built-in handles like SysHandle::KERNEL
// live below MIN_ID). `count` tracks both published handles and outstanding
// permits; HANDLES_CLOSED seals the table during the final exit drain.
pub(super) struct HandleTable {
    objects: SpinLock<BTreeMap<SysHandle, WaitObject>>,
    count: AtomicUsize,
    next_id: AtomicU64,
}

impl HandleTable {
    const MIN_ID: u64 = 65_536;
    const MAX_HANDLES: usize = 65_536;
    const HANDLES_CLOSED: usize = 1 << (usize::BITS - 1);

    pub(super) const fn new() -> Self {
        Self {
            objects: SpinLock::new(BTreeMap::new()),
            count: AtomicUsize::new(0),
            next_id: AtomicU64::new(Self::MIN_ID),
        }
    }

    fn next_handle(&self) -> SysHandle {
        self.next_id.fetch_add(1, Ordering::Relaxed).into()
    }

    pub(super) fn reserve(&self) -> Result<HandlePermit<'_>, ErrorCode> {
        self.count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                (cur < Self::MAX_HANDLES).then_some(cur + 1)
            })
            .map(|_| HandlePermit(self))
            .map_err(|count| {
                if count & Self::HANDLES_CLOSED != 0 {
                    moto_rt::E_INVALID_ARGUMENT
                } else {
                    moto_rt::E_OUT_OF_MEMORY
                }
            })
    }

    pub(super) fn prepare(
        &self,
        retry: &Retry,
        class: mm::AllocationClass,
        op: HandleOp,
    ) -> Result<HandlePermit<'_>, mm::AllocationFailure> {
        let permit = self.reserve()?;
        retry.check_kheap(class, op)?;
        Ok(permit)
    }

    // The lookup and the new handle share one table lock: put_if removes
    // handles under it, so closing the last other handle cannot slip between.
    pub(super) fn dup(
        &self,
        retry: &Retry,
        class: mm::AllocationClass,
        handle: &SysHandle,
    ) -> Result<SysHandle, mm::AllocationFailure> {
        let mut objects = self.objects.lock(line!());
        let source = objects.get(handle).ok_or(moto_rt::E_BAD_HANDLE)?;
        let permit = self.prepare(retry, class, HandleOp::Existing)?;
        let object = WaitObject::new(source.sys_object.clone());
        Ok(permit.insert(&mut objects, object))
    }

    pub(super) fn get(&self, handle: &SysHandle) -> Option<WaitObject> {
        self.objects.lock(line!()).get(handle).cloned()
    }

    pub(super) fn put(&self, handle: &SysHandle) -> Result<(), ()> {
        self.put_if(handle, |_| Some(()))
    }

    // Claim and remove the same entry. A rejected claim leaves it untouched.
    // Release the table lock before endpoint cleanup: shared::on_drop takes
    // LISTENERS, which is held while process status locks are taken, and
    // spawn_thread holds status while adding to the handle table.
    pub(super) fn put_if<T>(
        &self,
        handle: &SysHandle,
        claim: impl FnOnce(&Arc<SysObject>) -> Option<T>,
    ) -> Result<T, ()> {
        let (removed, result) = {
            let mut objects = self.objects.lock(line!());
            let Entry::Occupied(entry) = objects.entry(*handle) else {
                return Err(());
            };
            let result = claim(&entry.get().sys_object).ok_or(())?;
            (entry.remove(), result)
        };
        self.release(removed);
        Ok(result)
    }

    pub(super) fn ack_wake(&self, handle: &SysHandle) {
        let mut objects = self.objects.lock(line!());
        if let Some(obj) = objects.get_mut(handle) {
            obj.wake_count = obj.sys_object.wake_count();
        }
    }

    fn release(&self, obj: WaitObject) {
        let prev = self.count.fetch_sub(1, Ordering::Relaxed);
        debug_assert!(prev & !Self::HANDLES_CLOSED > 0);
        if obj.sys_object.remove_process_handle() {
            // A process handle, not an incidental kernel Arc, owns a
            // shared endpoint's and debug session's lifetime.
            shared::on_drop(&obj.sys_object);
            sys_ray_dbg::on_drop(&obj.sys_object);
        }
        drop(obj);
    }

    pub(super) fn close(&self) -> usize {
        let objects = {
            let mut objects = self.objects.lock(line!());
            self.count.fetch_or(Self::HANDLES_CLOSED, Ordering::Relaxed);
            core::mem::take(&mut *objects)
        };
        let closed = objects.len();
        for (_, object) in objects {
            self.release(object);
        }
        closed
    }
}

pub(in crate::uspace) struct HandlePermit<'a>(&'a HandleTable);

impl HandlePermit<'_> {
    pub(in crate::uspace) fn add(self, object: Arc<SysObject>) -> SysHandle {
        self.add_wait_object(WaitObject::new(object))
    }

    /// Count wakes from creation. A peer can wake a fresh IPC endpoint
    /// between publication and installation of its first handle.
    pub(in crate::uspace) fn add_endpoint(self, sys_object: Arc<SysObject>) -> SysHandle {
        self.add_wait_object(WaitObject {
            sys_object,
            wake_count: 0,
        })
    }

    /// Even a silent client consumes a listener. Wake the server before
    /// publishing so failure drops the permit and endpoint without rollback.
    pub(in crate::uspace) fn add_connected_endpoint(
        self,
        client: Arc<SysObject>,
    ) -> Result<SysHandle, ErrorCode> {
        shared::try_wake(&client, SysHandle::NONE, false).map_err(|()| {
            log::debug!("failed to wake listener for '{}'", client.url());
            moto_rt::E_INVALID_ARGUMENT
        })?;
        Ok(self.add_endpoint(client))
    }

    fn add_wait_object(self, object: WaitObject) -> SysHandle {
        let table = self.0;
        let mut objects = table.objects.lock(line!());
        // A remote recipient can exit after granting the permit. Complete
        // that insertion as an immediate close, outside the table lock.
        if table.count.load(Ordering::Relaxed) & HandleTable::HANDLES_CLOSED != 0 {
            drop(objects);
            let id = table.next_handle();
            object.sys_object.add_process_handle();
            core::mem::forget(self);
            table.release(object);
            return id;
        }
        self.insert(&mut objects, object)
    }

    fn insert(
        self,
        objects: &mut BTreeMap<SysHandle, WaitObject>,
        object: WaitObject,
    ) -> SysHandle {
        debug_assert!(self.0.count.load(Ordering::Relaxed) & HandleTable::HANDLES_CLOSED == 0);
        object.sys_object.add_process_handle();
        let id = self.0.next_handle();
        objects.insert(id, object);
        core::mem::forget(self); // The table owns the slot until release.
        id
    }
}

impl Drop for HandlePermit<'_> {
    fn drop(&mut self) {
        let prev = self.0.count.fetch_sub(1, Ordering::Relaxed);
        debug_assert!(prev & !HandleTable::HANDLES_CLOSED > 0);
    }
}

#[cfg(debug_assertions)]
pub(crate) fn self_test() {
    use alloc::sync::Weak;

    let live_table = HandleTable::new();
    let peer_table = HandleTable::new();

    // A closed listener must leave no client, permit or even a consumed ID.
    // Checking the ID also catches publication followed by rollback.
    let (listener, client) = shared::new_ipc_pair_objects(Weak::new(), Weak::new());
    shared::on_drop(&listener);
    let weak_client = Arc::downgrade(&client);
    assert_eq!(
        peer_table.reserve().unwrap().add_connected_endpoint(client),
        Err(moto_rt::E_INVALID_ARGUMENT)
    );
    assert!(weak_client.upgrade().is_none());
    assert_eq!(peer_table.count.load(Ordering::Relaxed), 0);
    assert!(peer_table.objects.lock(line!()).is_empty());
    assert_eq!(
        peer_table.next_id.load(Ordering::Relaxed),
        HandleTable::MIN_ID
    );

    // A connect wake before listener handle insertion must remain pending.
    // Closing the table releases ownership even while kernel Arcs remain.
    let (sharer, sharee) = shared::new_ipc_pair_objects(Weak::new(), Weak::new());
    assert_eq!(sharer.wake_count(), 0);
    let h_sharee = peer_table
        .reserve()
        .unwrap()
        .add_connected_endpoint(sharee.clone())
        .unwrap();
    assert_eq!(sharer.wake_count(), 1);

    let h_sharer = live_table.reserve().unwrap().add_endpoint(sharer.clone());
    assert_eq!(live_table.get(&h_sharer).unwrap().wake_count, 0);
    assert!(!sharer.closed());
    assert!(!sharee.sibling_dropped());

    assert_eq!(live_table.close(), 1);
    assert!(live_table.objects.lock(line!()).is_empty());
    assert_eq!(
        live_table.count.load(Ordering::Relaxed),
        HandleTable::HANDLES_CLOSED
    );
    assert_eq!(
        live_table.reserve().err(),
        Some(moto_rt::E_INVALID_ARGUMENT)
    );
    assert!(sharer.closed());
    assert!(sharee.sibling_dropped());
    // Conditional removal returns the claimed value only after cleanup.
    assert_eq!(
        peer_table.put_if(&h_sharee, |obj| Arc::ptr_eq(obj, &sharer).then_some(())),
        Err(())
    );
    assert!(!sharee.closed());
    let claimed = peer_table
        .put_if(&h_sharee, |obj| Some(obj.clone()))
        .unwrap();
    assert!(Arc::ptr_eq(&claimed, &sharee));
    assert!(claimed.closed());
    assert_eq!(peer_table.put(&h_sharee), Err(()));
    assert_eq!(peer_table.count.load(Ordering::Relaxed), 0);

    // Permits that outlive close() must release their slots and immediately
    // close any endpoints so peers observe EOF.
    let exiting_table = HandleTable::new();
    let late_endpoint = exiting_table.reserve().unwrap();
    let late_add = exiting_table.reserve().unwrap();
    let late_drop = exiting_table.reserve().unwrap();

    assert_eq!(exiting_table.close(), 0);
    assert_eq!(
        exiting_table.count.load(Ordering::Relaxed),
        HandleTable::HANDLES_CLOSED | 3
    );

    let (listener, client) = shared::new_ipc_pair_objects(Weak::new(), Weak::new());
    let _h_client = peer_table.reserve().unwrap().add_endpoint(client.clone());
    let h_late = late_endpoint.add_endpoint(listener.clone());
    assert!(h_late.as_u64() >= HandleTable::MIN_ID);
    assert!(exiting_table.objects.lock(line!()).is_empty());
    assert_eq!(
        exiting_table.count.load(Ordering::Relaxed),
        HandleTable::HANDLES_CLOSED | 2
    );
    assert!(listener.closed());
    assert!(client.sibling_dropped());

    let (ep1, ep2) = shared::new_ipc_pair_objects(Weak::new(), Weak::new());
    let _h_ep2 = peer_table.reserve().unwrap().add_endpoint(ep2.clone());
    let h_late_add = late_add.add(ep1.clone());
    assert!(h_late_add.as_u64() >= HandleTable::MIN_ID);
    assert!(exiting_table.objects.lock(line!()).is_empty());
    assert_eq!(
        exiting_table.count.load(Ordering::Relaxed),
        HandleTable::HANDLES_CLOSED | 1
    );
    assert!(ep1.closed());
    assert!(ep2.sibling_dropped());

    drop(late_drop);
    assert_eq!(
        exiting_table.count.load(Ordering::Relaxed),
        HandleTable::HANDLES_CLOSED
    );
    assert_eq!(peer_table.close(), 2);

    crate::raw_log!("handle permit tests PASS");
}
