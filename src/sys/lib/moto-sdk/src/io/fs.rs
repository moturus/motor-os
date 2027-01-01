//! Asynchronous file operations.
//!
//! This module contains utility methods for working with the file system
//! asynchronously. This includes reading/writing to files, and working with
//! directories. Key differences from a standard async fs API (e.g. tokio):
//!    (a) moto-io API is no-std
//!    (b) moto-io API is somewhat simpler than that of Tokio, which in some
//!        areas appears to be too complex/over-engineered
//!    (c) moto-io API is "local" (current thread only)
#![allow(unused)]
extern crate alloc;

use crate::ipc::io_channel::{IoPage, Msg};
use crate::sys_io::api_fs::{self, ResponseKind};
#[doc(hidden)]
pub use crate::sys_io::api_fs::{MountBlockSource, MountInfo, MountKind};
use alloc::collections::btree_map::{BTreeMap, Entry};
use alloc::collections::vec_deque::VecDeque;
use alloc::rc::{Rc, Weak};
use alloc::string::String;
use core::{
    cell::{Cell, RefCell},
    task::{Poll, Waker},
};
use moto_rt::Result;

use crate::async_fs::BLOCK_SIZE;
pub use crate::async_fs::{
    AccessPermissions, EntryId, EntryKind, Metadata, ROOT_ID, Role, RolePermissions,
    perms_monotonic,
};

pub struct FsClient {
    io_sender: crate::ipc::io_channel::Sender,
    io_receiver: RefCell<crate::ipc::io_channel::Receiver>,

    // Because FsClient is single-threaded, we use Cell<>, not AtomicU64.
    request_counter: Cell<u64>,

    responses: RefCell<BTreeMap<u64, ResponseSlot>>,
    pending_cancels: RefCell<VecDeque<Msg>>,
    cancel_flush: RefCell<CancelFlush>,
    in_flight_cancels: Cell<usize>,
    response_pump: Cell<bool>,
    response_error: Cell<Option<moto_rt::Error>>,
    error_notify: crate::async_runtime::LocalNotify,
    direct_notify: crate::async_runtime::LocalNotify,
}

impl Drop for FsClient {
    fn drop(&mut self) {
        // Drop the flush task's SysHandleFuture before closing remote_handle,
        // so LocalRuntime never waits on a closed handle.
        let flush = self.cancel_flush.get_mut();
        flush.wait = None;
        if let Some(waker) = flush.waker.take() {
            waker.wake();
        }
        // Close remote_handle before draining server_queue: on_cmd_spawn
        // enqueues the reply then checks SysObj::is_connected, so Dekker
        // ordering guarantees at least one side cleans up any stopped child
        // even if a transient RecvSpin still holds Arc<IoChannelImpl>.
        let receiver = self.io_receiver.get_mut();
        receiver.disconnect();
        let responses = self.responses.get_mut();
        if responses.is_empty() {
            return;
        }
        if self.response_error.get().is_none() {
            while let Ok(msg) = receiver.try_recv_and_wake() {
                match responses.remove(&msg.id) {
                    Some(ResponseSlot::Cancelled(kind))
                    | Some(ResponseSlot::Pending { kind, .. }) => {
                        kind.release(&msg, &self.io_sender);
                    }
                    Some(ResponseSlot::CancelAck) => {}
                    Some(ResponseSlot::Ready { kind, msg: ready }) => {
                        kind.release(&ready, &self.io_sender);
                        break;
                    }
                    None => break,
                }
            }
        }
        for (_, slot) in core::mem::take(responses) {
            if let ResponseSlot::Ready { kind, msg } = slot {
                kind.release(&msg, &self.io_sender);
            }
        }
    }
}

enum ResponseSlot {
    Pending {
        kind: ResponseKind,
        waker: Option<Waker>,
    },
    Ready {
        kind: ResponseKind,
        msg: Msg,
    },
    Cancelled(ResponseKind),
    CancelAck,
}

struct InFlightRequest {
    fs_client: Rc<FsClient>,
    id: u64, // 0 == disarmed (reply already claimed)
    published: bool,
}

impl InFlightRequest {
    fn mark_published(&mut self) {
        self.published = true;
    }

    fn disarm(&mut self) {
        self.id = 0;
    }

    fn recv(self) -> ResponseFuture {
        ResponseFuture {
            request: Some(self),
        }
    }
}

impl Drop for InFlightRequest {
    fn drop(&mut self) {
        if self.id != 0 {
            self.fs_client.cancel_request(self.id, self.published);
        }
    }
}

struct UnpublishedMsg {
    fs_client: Rc<FsClient>,
    msg: Option<Msg>,
}

impl UnpublishedMsg {
    fn new(fs_client: &Rc<FsClient>, msg: Msg) -> Self {
        Self {
            fs_client: fs_client.clone(),
            msg: Some(msg),
        }
    }

    fn disarm(&mut self) {
        self.msg = None;
    }
}

impl Drop for UnpublishedMsg {
    fn drop(&mut self) {
        if let Some(msg) = self.msg.take() {
            api_fs::release_local_pages(&msg, &self.fs_client.io_sender);
        }
    }
}

struct DirectDrainGuard<'a> {
    client: &'a FsClient,
    polled_receiver: bool,
}

impl Drop for DirectDrainGuard<'_> {
    fn drop(&mut self) {
        if self.polled_receiver {
            self.client.drain_incoming_nonblocking();
            self.client.wake_direct_waiter(None);
        }
    }
}

#[derive(Default)]
struct CancelFlush {
    spawned: bool,
    waker: Option<Waker>,
    wait: Option<crate::async_runtime::SysHandleFuture>,
}

struct CancelFlushGuard {
    weak: Weak<FsClient>,
    send_wait_registered: bool,
}

impl Drop for CancelFlushGuard {
    fn drop(&mut self) {
        if let Some(client) = self.weak.upgrade() {
            if self.send_wait_registered {
                client.io_sender.unregister_send_wait();
            }
            *client.cancel_flush.borrow_mut() = CancelFlush::default();
            if !client.response_pump.get() {
                client.drain_incoming_nonblocking();
                client.wake_direct_waiter(None);
            }
        }
    }
}

pub struct ResponseFuture {
    request: Option<InFlightRequest>,
}

impl Future for ResponseFuture {
    type Output = Result<Msg>;

    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        let Some(fs_client) = self.request.as_ref().map(|req| req.fs_client.clone()) else {
            return Poll::Ready(Err(moto_rt::Error::NotConnected));
        };
        match fs_client.poll_recv_any(cx, core::slice::from_mut(&mut self.request)) {
            Poll::Ready(Ok((_, msg))) => Poll::Ready(Ok(msg)),
            Poll::Ready(Err(err)) => {
                // Drops the guard, removing its map entry (response_error is set).
                self.request.take();
                Poll::Ready(Err(err))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl FsClient {
    /// All boot mounts in table order, with per-mount sampled statistics.
    ///
    /// Private API, subject to change: for Motor OS system components
    /// (`src/sys`) only; see `MountInfo`.
    #[doc(hidden)]
    pub async fn mounts(self: &Rc<Self>) -> Result<alloc::vec::Vec<MountInfo>> {
        let mut mounts = alloc::vec::Vec::new();
        let mut cursor = 0;
        loop {
            let request = api_fs::get_mounts_req_encode(cursor);
            let response = self.send_recv(request).await?;
            let (mount, next) = api_fs::get_mounts_resp_decode(response, &self.io_sender)?;
            mounts.push(mount);
            if next == api_fs::MOUNTS_END {
                return Ok(mounts);
            }
            if next != cursor + 1 || next >= 256 {
                return Err(moto_rt::Error::InvalidData);
            }
            cursor = next;
        }
    }

    fn new_request_id(&self) -> u64 {
        let mut id = self.request_counter.get().wrapping_add(1);
        if id == 0 {
            id = 1;
        }
        self.request_counter.set(id);
        id
    }

    fn start_request(self: &Rc<Self>, kind: ResponseKind) -> InFlightRequest {
        let id = self.new_request_id();
        let prev = self
            .responses
            .borrow_mut()
            .insert(id, ResponseSlot::Pending { kind, waker: None });
        debug_assert!(prev.is_none());
        InFlightRequest {
            fs_client: self.clone(),
            id,
            published: false,
        }
    }

    fn cancel_request(self: &Rc<Self>, id: u64, published: bool) {
        let mut release = None;
        let mut cancel_lock = None;
        {
            let mut responses = self.responses.borrow_mut();
            if !published || self.response_error.get().is_some() {
                if let Some(ResponseSlot::Ready { kind, msg }) = responses.remove(&id) {
                    release = Some((kind, msg));
                }
            } else if let Some(slot) = responses.get_mut(&id) {
                match slot {
                    ResponseSlot::Pending { kind, .. } => {
                        let kind = *kind;
                        if let ResponseKind::FileLock { entry_id, open_id } = kind {
                            *slot = ResponseSlot::Cancelled(ResponseKind::Plain);
                            cancel_lock = Some((entry_id, open_id));
                        } else {
                            *slot = ResponseSlot::Cancelled(kind);
                        }
                    }
                    ResponseSlot::Ready { .. } => {
                        if let Some(ResponseSlot::Ready { kind, msg }) = responses.remove(&id) {
                            if let ResponseKind::FileLock { entry_id, open_id } = kind {
                                if msg.status().is_ok() {
                                    cancel_lock = Some((entry_id, open_id));
                                }
                            } else {
                                release = Some((kind, msg));
                            }
                        }
                    }
                    ResponseSlot::Cancelled(_) | ResponseSlot::CancelAck => {}
                }
            }
        }
        if let Some((kind, msg)) = release {
            kind.release(&msg, &self.io_sender);
        }
        if let Some((entry_id, open_id)) = cancel_lock {
            self.enqueue_file_lock_cancel(entry_id, open_id, id);
        }
        if !self.response_pump.get() {
            self.drain_incoming_nonblocking();
            self.wake_direct_waiter(None);
        }
    }

    fn needs_cancel_flush(&self) -> bool {
        !self.pending_cancels.borrow().is_empty()
            || (!self.response_pump.get() && self.in_flight_cancels.get() > 0)
    }

    fn wake_cancel_flush(&self) {
        let waker = self.cancel_flush.borrow_mut().waker.take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn try_send_cancel(&self, mut msg: Msg) -> Result<bool> {
        let id = self.new_request_id();
        msg.id = id;
        match self.io_sender.try_send(msg) {
            Ok(()) => {
                let prev = self
                    .responses
                    .borrow_mut()
                    .insert(id, ResponseSlot::CancelAck);
                debug_assert!(prev.is_none());
                self.in_flight_cancels.set(self.in_flight_cancels.get() + 1);
                Ok(true)
            }
            Err(moto_rt::Error::NotReady) => Ok(false),
            Err(err) => {
                self.latch_error(err);
                Err(err)
            }
        }
    }

    fn drain_pending_cancels_nonblocking(&self) -> Result<()> {
        if self.pending_cancels.borrow().is_empty() {
            return Ok(());
        }
        if let Some(err) = self.response_error.get() {
            self.pending_cancels.borrow_mut().clear();
            return Err(err);
        }
        loop {
            let Some(msg) = self.pending_cancels.borrow().front().copied() else {
                self.wake_cancel_flush();
                return Ok(());
            };
            if self.try_send_cancel(msg)? {
                let popped = self.pending_cancels.borrow_mut().pop_front();
                debug_assert!(popped.is_some());
            } else {
                return Err(moto_rt::Error::NotReady);
            }
        }
    }

    fn enqueue_file_lock_cancel(self: &Rc<Self>, entry_id: EntryId, open_id: u64, target_id: u64) {
        if self.response_error.get().is_some() {
            return;
        }
        let msg = api_fs::file_lock_cancel_msg_encode(entry_id, open_id, target_id);
        if self.pending_cancels.borrow().is_empty() {
            match self.try_send_cancel(msg) {
                Ok(true) => {
                    self.maybe_spawn_cancel_flush();
                    return;
                }
                Ok(false) => {}
                Err(_) => return,
            }
        }
        self.pending_cancels.borrow_mut().push_back(msg);
        self.maybe_spawn_cancel_flush();
    }

    async fn flush_pending_cancels_async(&self) -> Result<()> {
        self.poll_with_direct_drain(
            self.io_sender
                .send_when_ready(|_| self.drain_pending_cancels_nonblocking()),
        )
        .await
    }

    fn maybe_spawn_cancel_flush(self: &Rc<Self>) {
        if self.response_error.get().is_some()
            || !self.needs_cancel_flush()
            || !crate::async_runtime::on_runtime_thread()
        {
            return;
        }
        {
            let mut flush = self.cancel_flush.borrow_mut();
            if flush.spawned {
                let waker = flush.waker.take();
                drop(flush);
                if let Some(waker) = waker {
                    waker.wake();
                }
                return;
            }
            flush.spawned = true;
        }
        // A temporary runtime can drop the task before its first poll.
        // Capture the guard so that dropping it always releases the receiver.
        let mut guard = CancelFlushGuard {
            weak: Rc::downgrade(self),
            send_wait_registered: false,
        };
        crate::async_runtime::LocalRuntime::spawn(async move {
            core::future::poll_fn(|cx| {
                // Upgrade locally so the spawned task never pins Rc<FsClient> across Poll::Pending.
                let Some(client) = guard.weak.upgrade() else {
                    return Poll::Ready(());
                };
                client.cancel_flush.borrow_mut().waker = None;
                loop {
                    let need_send = match client.drain_pending_cancels_nonblocking() {
                        Ok(()) => {
                            if guard.send_wait_registered {
                                client.io_sender.unregister_send_wait();
                                guard.send_wait_registered = false;
                                client.cancel_flush.borrow_mut().wait = None;
                            }
                            false
                        }
                        Err(moto_rt::Error::NotReady) => true,
                        Err(_) => return Poll::Ready(()),
                    };
                    // Direct mode must keep draining server_queue until sys-io
                    // acknowledges every sent cancel, otherwise full replies can
                    // exhaust sys-io tickets before FILE_LOCK_CANCEL is popped.
                    let need_recv =
                        !client.response_pump.get() && client.in_flight_cancels.get() > 0;
                    if !need_send && !need_recv {
                        return Poll::Ready(());
                    }
                    if need_send && !guard.send_wait_registered {
                        client.io_sender.register_send_wait();
                        guard.send_wait_registered = true;
                        continue;
                    }
                    if !client.response_pump.get() {
                        match client.poll_direct_recv(cx, &mut false) {
                            Poll::Ready(Ok(())) => continue,
                            Poll::Ready(Err(_)) => return Poll::Ready(()),
                            Poll::Pending => {}
                        }
                    }
                    if need_send {
                        let wait_poll = match client.io_sender.connected_handle() {
                            Ok(handle) => {
                                let mut flush = client.cancel_flush.borrow_mut();
                                crate::async_runtime::SysHandleFuture::for_wait(
                                    &mut flush.wait,
                                    handle,
                                )
                                .do_poll(cx)
                            }
                            Err(err) => Poll::Ready(Err(err)),
                        };
                        match wait_poll {
                            Poll::Ready(Ok(())) => continue,
                            Poll::Ready(Err(err)) => {
                                if !client.response_pump.get() {
                                    client.drain_incoming_nonblocking();
                                    client.latch_error(err);
                                } else {
                                    client.pending_cancels.borrow_mut().clear();
                                }
                                return Poll::Ready(());
                            }
                            Poll::Pending => {}
                        }
                    }
                    client.cancel_flush.borrow_mut().waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            })
            .await;
        });
    }

    fn latch_error(&self, err: moto_rt::Error) {
        if self.response_error.get().is_none() {
            self.response_error.set(Some(err));
        }
        self.pending_cancels.borrow_mut().clear();
        self.in_flight_cancels.set(0);
        let discard_ready = err == moto_rt::Error::InvalidData;
        let mut wakers = alloc::vec::Vec::new();
        let mut to_release = alloc::vec::Vec::new();
        {
            let mut responses = self.responses.borrow_mut();
            responses.retain(|_, slot| match slot {
                ResponseSlot::Pending { waker, .. } => {
                    if let Some(waker) = waker.take() {
                        wakers.push(waker);
                    }
                    true
                }
                ResponseSlot::Cancelled(_) | ResponseSlot::CancelAck => false,
                ResponseSlot::Ready { kind, msg } => {
                    if discard_ready {
                        to_release.push((*kind, *msg));
                        false
                    } else {
                        true
                    }
                }
            });
        }
        for (kind, msg) in to_release {
            kind.release(&msg, &self.io_sender);
        }
        self.wake_cancel_flush();
        for waker in wakers {
            waker.wake();
        }
        self.error_notify.notify_all();
    }

    fn deliver_incoming(&self, msg: Msg, take_if: impl FnOnce(u64) -> bool) -> Result<Option<Msg>> {
        let mut wake = None;
        let mut release = None;
        let mut cancel_acked = false;
        let mut protocol_error = false;
        let mut direct = None;
        {
            let mut responses = self.responses.borrow_mut();
            match responses.entry(msg.id) {
                Entry::Occupied(mut entry) => match entry.get_mut() {
                    ResponseSlot::Pending { kind, waker } => {
                        if take_if(msg.id) {
                            entry.remove();
                            direct = Some(msg);
                        } else {
                            let kind = *kind;
                            wake = waker.take();
                            entry.insert(ResponseSlot::Ready { kind, msg });
                        }
                    }
                    ResponseSlot::Cancelled(kind) => {
                        let kind = *kind;
                        entry.remove();
                        release = Some(kind);
                    }
                    ResponseSlot::CancelAck => {
                        entry.remove();
                        cancel_acked = true;
                    }
                    ResponseSlot::Ready { .. } => {
                        protocol_error = true;
                    }
                },
                Entry::Vacant(_) => {
                    protocol_error = true;
                }
            }
        }
        if protocol_error {
            self.latch_error(moto_rt::Error::InvalidData);
            return Err(moto_rt::Error::InvalidData);
        }
        if cancel_acked {
            let remaining = self.in_flight_cancels.get();
            debug_assert!(remaining > 0);
            self.in_flight_cancels.set(remaining.saturating_sub(1));
        }
        if let Some(kind) = release {
            kind.release(&msg, &self.io_sender);
        }
        if let Some(waker) = wake {
            waker.wake();
        }
        if let Err(err) = self.drain_pending_cancels_nonblocking()
            && err != moto_rt::Error::NotReady
            && direct.is_none()
        {
            return Err(err);
        }
        if cancel_acked
            && self.in_flight_cancels.get() == 0
            && self.pending_cancels.borrow().is_empty()
        {
            self.wake_cancel_flush();
        }
        Ok(direct)
    }

    fn drain_incoming_nonblocking(&self) -> bool {
        if self.response_pump.get() || self.response_error.get().is_some() {
            return false;
        }
        let had_pending = !self.pending_cancels.borrow().is_empty();
        if let Err(err) = self.drain_pending_cancels_nonblocking()
            && err != moto_rt::Error::NotReady
        {
            return false;
        }
        let mut drained = had_pending && self.pending_cancels.borrow().is_empty();
        loop {
            let msg = {
                let Ok(mut receiver) = self.io_receiver.try_borrow_mut() else {
                    return drained;
                };
                match receiver.try_recv_and_wake() {
                    Ok(msg) => msg,
                    Err(moto_rt::Error::NotReady) => return drained,
                    Err(err) => {
                        drop(receiver);
                        self.latch_error(err);
                        return drained;
                    }
                }
            };
            drained = true;
            if self.deliver_incoming(msg, |_| false).is_err() {
                return drained;
            }
        }
    }

    fn wake_direct_waiter(&self, exclude: Option<&Waker>) {
        if self.response_pump.get()
            || self.response_error.get().is_some()
            || self.cancel_flush.borrow().spawned
        {
            return;
        }
        let waker = self
            .responses
            .borrow()
            .values()
            .find_map(|slot| match slot {
                ResponseSlot::Pending {
                    waker: Some(waker), ..
                } if exclude.is_none_or(|ex| !waker.will_wake(ex)) => Some(waker.clone()),
                _ => None,
            });
        if let Some(waker) = waker {
            waker.wake();
        }
        self.direct_notify.notify_all();
    }

    fn poll_recv_any(
        &self,
        cx: &mut core::task::Context<'_>,
        batch: &mut [Option<InFlightRequest>],
    ) -> Poll<Result<(usize, Msg)>> {
        debug_assert!(batch.iter().any(Option::is_some));
        let _ = self.drain_pending_cancels_nonblocking();
        if !self.response_pump.get() && self.cancel_flush.borrow().spawned {
            self.drain_incoming_nonblocking();
        }
        {
            let mut responses = self.responses.borrow_mut();
            for (idx, slot) in batch.iter_mut().enumerate() {
                let Some(req) = slot.as_mut() else {
                    continue;
                };
                if let Some(ResponseSlot::Ready { .. }) = responses.get(&req.id) {
                    let Some(ResponseSlot::Ready { msg, .. }) = responses.remove(&req.id) else {
                        unreachable!();
                    };
                    req.disarm();
                    *slot = None;
                    drop(responses);
                    self.wake_direct_waiter(Some(cx.waker()));
                    return Poll::Ready(Ok((idx, msg)));
                }
            }
            if let Some(err) = self.response_error.get() {
                return Poll::Ready(Err(err));
            }
            for req in batch.iter().flatten() {
                if let Some(ResponseSlot::Pending { waker, .. }) = responses.get_mut(&req.id) {
                    match waker {
                        Some(existing) if existing.will_wake(cx.waker()) => {}
                        _ => *waker = Some(cx.waker().clone()),
                    }
                }
            }
        }

        // While CancelFlush is spawned in direct mode, it is the sole poller of
        // io_receiver so a parked future cannot steal recv_future's waker.
        if self.response_pump.get() || self.cancel_flush.borrow().spawned {
            return Poll::Pending;
        }

        loop {
            let recv_poll = self.io_receiver.borrow_mut().poll_recv(cx);
            match recv_poll {
                Poll::Ready(Err(err)) => {
                    self.latch_error(err);
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(msg)) => {
                    let mut matched = None;
                    match self.deliver_incoming(msg, |id| {
                        matched = batch
                            .iter()
                            .position(|slot| slot.as_ref().is_some_and(|req| req.id == id));
                        matched.is_some()
                    }) {
                        Ok(Some(msg)) => {
                            let idx = matched.unwrap();
                            let mut req = batch[idx].take().unwrap();
                            req.disarm();
                            self.wake_direct_waiter(Some(cx.waker()));
                            return Poll::Ready(Ok((idx, msg)));
                        }
                        Ok(None) => {}
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_direct_recv(
        &self,
        cx: &mut core::task::Context<'_>,
        polled_receiver: &mut bool,
    ) -> Poll<Result<()>> {
        let Ok(mut receiver) = self.io_receiver.try_borrow_mut() else {
            return Poll::Pending;
        };
        *polled_receiver = true;
        let recv_poll = receiver.poll_recv(cx);
        drop(receiver);
        match recv_poll {
            Poll::Ready(Ok(msg)) => match self.deliver_incoming(msg, |_| false) {
                Ok(_) => Poll::Ready(Ok(())),
                Err(err) => {
                    *polled_receiver = false;
                    Poll::Ready(Err(err))
                }
            },
            Poll::Ready(Err(err)) => {
                self.latch_error(err);
                *polled_receiver = false;
                Poll::Ready(Err(err))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    async fn poll_with_direct_drain<T>(
        &self,
        fut: impl core::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        let mut fut = core::pin::pin!(fut);
        let mut guard = DirectDrainGuard {
            client: self,
            polled_receiver: false,
        };
        let mut error_wait = None;
        let mut direct_wait = None;
        core::future::poll_fn(|cx| {
            if let Some(err) = self.response_error.get() {
                return Poll::Ready(Err(err));
            }
            loop {
                if let Poll::Ready(result) = fut.as_mut().poll(cx) {
                    direct_wait = None;
                    if guard.polled_receiver {
                        guard.polled_receiver = false;
                        self.drain_incoming_nonblocking();
                        self.wake_direct_waiter(Some(cx.waker()));
                    }
                    return Poll::Ready(result);
                }
                if self.response_pump.get() {
                    let wait = error_wait.get_or_insert_with(|| self.error_notify.notified());
                    if core::pin::Pin::new(wait).poll(cx).is_ready()
                        && let Some(err) = self.response_error.get()
                    {
                        return Poll::Ready(Err(err));
                    }
                    return Poll::Pending;
                }
                if self.cancel_flush.borrow().spawned {
                    let drained = self.drain_incoming_nonblocking();
                    if let Some(err) = self.response_error.get() {
                        return Poll::Ready(Err(err));
                    }
                    if drained {
                        continue;
                    }
                } else {
                    match self.poll_direct_recv(cx, &mut guard.polled_receiver) {
                        Poll::Ready(Ok(())) => continue,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => {}
                    }
                }
                let wait = error_wait.get_or_insert_with(|| self.error_notify.notified());
                if core::pin::Pin::new(wait).poll(cx).is_ready()
                    && let Some(err) = self.response_error.get()
                {
                    return Poll::Ready(Err(err));
                }
                let handoff = direct_wait.get_or_insert_with(|| self.direct_notify.notified());
                if core::pin::Pin::new(handoff).poll(cx).is_ready() {
                    direct_wait = None;
                    continue;
                }
                return Poll::Pending;
            }
        })
        .await
    }

    async fn alloc_page(&self) -> Result<IoPage> {
        self.poll_with_direct_drain(self.io_sender.alloc_page(u64::MAX))
            .await
    }

    async fn alloc_pages(&self, count: usize) -> Result<alloc::vec::Vec<IoPage>> {
        self.poll_with_direct_drain(self.io_sender.alloc_pages(count, u64::MAX))
            .await
    }

    fn send_request(
        self: &Rc<Self>,
        msg: Msg,
    ) -> impl core::future::Future<Output = Result<InFlightRequest>> + 'static {
        // Guard client-owned pages synchronously before returning the future so
        // even an unpolled drop releases them without touching hot-path allocs.
        let mut guard = UnpublishedMsg::new(self, msg);
        async move {
            if let Some(err) = guard.fs_client.response_error.get() {
                return Err(err);
            }
            if !guard.fs_client.pending_cancels.borrow().is_empty() {
                guard.fs_client.flush_pending_cancels_async().await?;
            }
            let mut msg = guard.msg.unwrap();
            let mut req = guard
                .fs_client
                .start_request(ResponseKind::for_request(&msg));
            msg.id = req.id;
            guard
                .fs_client
                .poll_with_direct_drain(guard.fs_client.io_sender.enqueue(msg))
                .await?;
            // The message is published to the ring: transfer client page
            // ownership and arm late-reply cleanup before waking the peer.
            guard.disarm();
            req.mark_published();
            if let Err(err) = guard.fs_client.io_sender.wake_receiver() {
                guard.fs_client.latch_error(err);
                return Err(err);
            }
            Ok(req)
        }
    }

    fn send_recv(
        self: &Rc<Self>,
        msg: Msg,
    ) -> impl core::future::Future<Output = Result<Msg>> + 'static {
        let send = self.send_request(msg);
        async move { send.await?.recv().await }
    }

    async fn recv_any(
        self: &Rc<Self>,
        batch: &mut [Option<InFlightRequest>],
    ) -> Result<(usize, Msg)> {
        core::future::poll_fn(|cx| self.poll_recv_any(cx, batch)).await
    }

    pub fn connect() -> Result<Rc<Self>> {
        let (io_sender, io_receiver) =
            crate::ipc::io_channel::connect(crate::sys_io::api_fs::FS_URL)?;
        Ok(Rc::new(Self {
            io_sender,
            io_receiver: RefCell::new(io_receiver),
            request_counter: Cell::new(0),
            responses: Default::default(),
            pending_cancels: Default::default(),
            cancel_flush: Default::default(),
            in_flight_cancels: Cell::new(0),
            response_pump: Cell::new(false),
            response_error: Cell::new(None),
            error_notify: crate::async_runtime::LocalNotify::new(),
            direct_notify: crate::async_runtime::LocalNotify::new(),
        }))
    }

    /// Connects, and while sys-io has no listener free waits for one as
    /// [`ConnectBackoff`](super::ConnectBackoff) says, on the caller's async
    /// runtime. [`Self::connect`] answers `NotReady` at once instead.
    pub async fn connect_with_backoff() -> Result<Rc<Self>> {
        super::connect_backoff::retry_not_ready(Self::connect).await
    }

    pub fn enable_response_pump(&self) {
        assert!(!self.response_pump.replace(true));
    }

    #[allow(clippy::await_holding_refcell_ref)] // This task is the receiver's sole borrower.
    pub async fn run_response_pump(self: Rc<Self>) {
        assert!(self.response_pump.get());
        loop {
            let recv = self.io_receiver.borrow_mut().recv().await;
            match recv {
                Ok(msg) => {
                    if self.deliver_incoming(msg, |_| false).is_err() {
                        return;
                    }
                }
                Err(err) => {
                    self.latch_error(err);
                    return;
                }
            }
        }
    }

    /// Find a file or directory by its full path.
    pub async fn stat(self: &Rc<Self>, path: &str) -> Result<(EntryId, EntryKind)> {
        if path.len() > moto_rt::fs::MAX_PATH_LEN || path.is_empty() {
            return Err(moto_rt::Error::InvalidArgument);
        }
        if path == "/" {
            return Ok((ROOT_ID, EntryKind::Directory));
        }

        if !path.starts_with('/') {
            return Err(moto_rt::Error::InvalidArgument);
        }

        // The server walks the whole path: one round trip instead of one
        // per component.
        let io_page = self.alloc_page().await?;
        let msg = api_fs::stat_path_msg_encode(path, io_page);
        let resp = self.send_recv(msg).await?;
        api_fs::stat_resp_decode(resp)
    }

    /// Create a file or directory.
    pub async fn create_entry(
        self: &Rc<Self>,
        parent_id: EntryId,
        kind: EntryKind,
        name: &str, // Leaf name.
    ) -> Result<EntryId> {
        let io_page = self.alloc_page().await?;
        let msg = api_fs::create_entry_msg_encode(
            parent_id,
            kind == EntryKind::Directory, /* is_dir */
            name,
            io_page,
        );

        let resp = self.send_recv(msg).await?;
        let entry_id = api_fs::create_entry_resp_decode(resp, kind)?;
        Ok(entry_id)
    }

    /// Create a file or directory atomically with complete permissions.
    pub async fn create_entry_with_permissions(
        self: &Rc<Self>,
        parent_id: EntryId,
        kind: EntryKind,
        name: &str,
        permissions: RolePermissions,
    ) -> Result<EntryId> {
        let io_page = self.alloc_page().await?;
        let msg =
            api_fs::create_with_permissions_msg_encode(parent_id, kind, name, permissions, io_page);

        let resp = self.send_recv(msg).await?;
        let entry_id = api_fs::create_entry_resp_decode(resp, kind)?;
        Ok(entry_id)
    }

    /// Write bytes to a file.
    pub async fn write(
        self: &Rc<Self>,
        file_id: EntryId,
        offset: u64,
        buf: &[u8],
    ) -> Result<usize> {
        // Multi-block writes: each request carries up to WRITE_MAX_PAGES
        // io_pages of data (32K); see api_fs::write_multi_msg_encode.
        // A request whose data fits the first (boundary-limited) chunk uses
        // the classic single-page format. WINDOW requests in flight bound
        // transient page usage to WINDOW * WRITE_MAX_PAGES = 32 of the
        // channel's 64 client pages, leaving slack for concurrent
        // stat/create requests.
        const WINDOW: usize = 4;

        let mut buf_running = buf;

        let mut written = 0_usize;
        let mut send_offset = offset;
        let mut error = None;
        let mut short_write = false;

        while error.is_none() && !short_write && !buf_running.is_empty() {
            // (in-flight guard, request len, multi format) of the in-flight batch.
            let mut batch: [Option<(InFlightRequest, u32, bool)>; WINDOW] =
                [const { None }; WINDOW];
            let mut batch_idx = 0;
            while batch_idx < WINDOW && !buf_running.is_empty() {
                // The first chunk runs to a page boundary, so the request
                // spans at most WRITE_MAX_PAGES pages and no chunk crosses
                // an FS block boundary.
                let first_chunk =
                    ((BLOCK_SIZE as u64) - (send_offset & (BLOCK_SIZE as u64 - 1))) as usize;
                let req_len = buf_running
                    .len()
                    .min(first_chunk + (api_fs::WRITE_MAX_PAGES - 1) * BLOCK_SIZE)
                    as u32;
                debug_assert!(req_len as usize <= api_fs::WRITE_MAX_BYTES);
                let multi = req_len as usize > first_chunk;

                let send_result: Result<InFlightRequest> = async {
                    let msg = if multi {
                        let num_pages = api_fs::io_chunks(send_offset, req_len).count();
                        let pages = self.alloc_pages(num_pages).await?;
                        let mut filled = 0_usize;
                        for (io_page, chunk) in
                            pages.iter().zip(api_fs::io_chunks(send_offset, req_len))
                        {
                            io_page.bytes_mut()[..chunk]
                                .clone_from_slice(&buf_running[filled..(filled + chunk)]);
                            filled += chunk;
                        }
                        api_fs::write_multi_msg_encode(file_id, send_offset, req_len, pages)
                    } else {
                        let io_page = self.alloc_page().await?;
                        io_page.bytes_mut()[..(req_len as usize)]
                            .clone_from_slice(&buf_running[..(req_len as usize)]);
                        api_fs::write_msg_encode(file_id, send_offset, req_len as u16, io_page)
                    };
                    self.send_request(msg).await
                }
                .await;

                match send_result {
                    Ok(req) => {
                        batch[batch_idx] = Some((req, req_len, multi));
                        batch_idx += 1;
                        send_offset += req_len as u64;
                        buf_running = &buf_running[(req_len as usize)..];
                    }
                    Err(err) => {
                        error = Some(err);
                        break;
                    }
                }
            }

            // Process responses in send order so `written` counts a contiguous
            // prefix; after an error or a short write, later responses are
            // drained without being counted. Dropping `batch` on cancellation
            // cleanly releases any remaining entries.
            for slot in batch.iter_mut().take(batch_idx) {
                let (req, req_len, multi) = slot.take().unwrap();
                let resp = match req.recv().await {
                    Ok(resp) => resp,
                    Err(err) => {
                        if error.is_none() {
                            error = Some(err);
                        }
                        continue;
                    }
                };
                if error.is_some() || short_write {
                    continue;
                }

                // The response format follows the request format we chose:
                // the classic response is status-only (a full write).
                let done = if multi {
                    api_fs::write_multi_resp_decode(resp)
                } else {
                    resp.status().map(|_| req_len)
                };
                match done {
                    Ok(n) if n > req_len => error = Some(moto_rt::Error::InvalidData),
                    Ok(n) => {
                        written += n as usize;
                        if n < req_len {
                            short_write = true;
                        }
                    }
                    Err(err) => error = Some(err),
                }
            }
        }

        if written > 0 {
            Ok(written)
        } else if let Some(err) = error {
            Err(err)
        } else {
            Ok(0)
        }
    }

    /// Read bytes from a file.
    /// Note that cross-block reads may not be supported.
    pub async fn read(
        self: &Rc<Self>,
        file_id: EntryId,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        // Multi-block reads: each request asks for up to READ_MAX_PAGES
        // io_pages of data (48K) and gets one multi-page response (or the
        // classic single-page response when the request fits one page).
        // WINDOW requests in flight bound transient page usage to
        // WINDOW * READ_MAX_PAGES = 48 of the channel's 64 server pages,
        // leaving slack for concurrent stat/metadata responses.
        const WINDOW: usize = 4;

        let mut buf_running = buf;

        let mut actual_read = 0_usize;
        let mut send_offset = offset;
        let mut remaining_len = buf_running.len();
        let mut error = None;
        let mut eof = false;

        while error.is_none() && !eof && remaining_len > 0 {
            let mut batch: [Option<InFlightRequest>; WINDOW] = [const { None }; WINDOW];
            let mut batch_meta = [(0_u64, 0_u32); WINDOW];
            let mut batch_idx = 0;
            while batch_idx < WINDOW && remaining_len > 0 {
                // The first chunk runs to a page boundary, so the whole
                // request spans at most READ_MAX_PAGES pages.
                let first_chunk =
                    ((BLOCK_SIZE as u64) - (send_offset & (BLOCK_SIZE as u64 - 1))) as usize;
                let mut req_len = remaining_len
                    .min(first_chunk + (api_fs::READ_MAX_PAGES - 1) * BLOCK_SIZE)
                    as u32;
                // The server picks the single-page format for any request of
                // at most one page, but a single-page read may not cross a
                // block boundary. Without this, a short read starting near
                // the end of a block (say 128 bytes at offset 4088) is sent
                // as one sub-page request spanning two blocks and comes back
                // InvalidArgument. Stop such a request at the boundary; the
                // loop picks the remainder up next time round.
                if req_len as usize > first_chunk && req_len as usize <= BLOCK_SIZE {
                    req_len = first_chunk as u32;
                }
                debug_assert!(req_len as usize <= api_fs::READ_MAX_BYTES);

                let msg = api_fs::read_msg_encode(file_id, send_offset, req_len as u16);
                match self.send_request(msg).await {
                    Ok(req) => {
                        batch[batch_idx] = Some(req);
                        batch_meta[batch_idx] = (send_offset, req_len);
                        batch_idx += 1;
                        send_offset += req_len as u64;
                        remaining_len -= req_len as usize;
                    }
                    Err(err) => {
                        error = Some(err);
                        break;
                    }
                }
            }

            // Consume replies in arrival order. Waiting in request order can
            // deadlock: later replies may hold nearly all server pages while
            // every reader waits for an earlier reply that needs more pages.
            let mut batch_results = [None; WINDOW];
            let batch_offset = batch_meta[0].0;
            for _ in 0..batch_idx {
                let (idx, resp) = match self.recv_any(&mut batch[..batch_idx]).await {
                    Ok(response) => response,
                    Err(err) => {
                        for slot_result in batch_results.iter_mut().take(batch_idx) {
                            if slot_result.is_none() {
                                *slot_result = Some(Err(err));
                            }
                        }
                        for slot in batch.iter_mut().take(batch_idx) {
                            slot.take();
                        }
                        break;
                    }
                };
                let (req_offset, req_len) = batch_meta[idx];

                // The response format follows the request length we chose:
                // one page carries it => single-page format.
                let decoded = if req_len as usize <= BLOCK_SIZE {
                    api_fs::read_resp_decode(resp, &self.io_sender)
                        .map(|(len, io_page)| (len as u32, alloc::vec![io_page]))
                } else {
                    api_fs::read_multi_resp_decode(resp, &self.io_sender)
                };
                let (total, pages) = match decoded {
                    Ok(decoded) => decoded,
                    Err(err) => {
                        batch_results[idx] = Some(Err(err));
                        continue;
                    }
                };

                // Reassemble into this request's part of the caller's buffer.
                let dst_start = (req_offset - batch_offset) as usize;
                let mut copied = 0_usize;
                let mut valid = total <= req_len;
                if valid {
                    for (io_page, chunk) in pages.iter().zip(api_fs::io_chunks(req_offset, total)) {
                        let start = dst_start + copied;
                        buf_running[start..(start + chunk)]
                            .clone_from_slice(&io_page.bytes()[..chunk]);
                        copied += chunk;
                    }
                    // Fewer pages than chunks => a malformed response.
                    valid = copied == total as usize;
                }
                batch_results[idx] = Some(if valid {
                    Ok(copied)
                } else {
                    Err(moto_rt::Error::InvalidData)
                });
            }

            // Replies arrived out of order, but only a contiguous successful
            // prefix counts toward Read's result.
            let mut batch_read = 0_usize;
            for idx in 0..batch_idx {
                match batch_results[idx].expect("sent read request has a response") {
                    Ok(copied) if error.is_none() && !eof => {
                        actual_read += copied;
                        batch_read += copied;
                        if copied < batch_meta[idx].1 as usize {
                            eof = true;
                        }
                    }
                    Err(err) if error.is_none() && !eof => error = Some(err),
                    _ => {}
                }
            }
            buf_running = &mut buf_running[batch_read..];
        }

        if actual_read > 0 {
            Ok(actual_read)
        } else if let Some(err) = error {
            if err == moto_rt::Error::UnexpectedEof {
                Ok(0)
            } else {
                Err(err)
            }
        } else {
            Ok(0)
        }
    }

    /// Copy up to `size` bytes from file `from` to file `to`, both at `offset`.
    /// Returns the number of bytes actually copied, which may be less than
    /// `size` if the end of the source file is reached.
    pub async fn copy_file_range(
        self: &Rc<Self>,
        from: EntryId,
        to: EntryId,
        offset: u64,
        size: u64,
    ) -> Result<u64> {
        let msg = api_fs::copy_file_range_req_encode(from, to, offset, size);
        let resp = self.send_recv(msg).await?;
        api_fs::copy_file_range_resp_decode(resp)
    }

    /// Ask sys-io to build a stopped child from an executable; returns the
    /// child's process handle in this process's handle table.
    pub async fn spawn(self: &Rc<Self>, req: &api_fs::SpawnRequest) -> Result<u64> {
        let io_page = self.alloc_page().await?;
        let msg = api_fs::spawn_msg_encode(req, io_page);
        let resp = self.send_recv(msg).await?;
        api_fs::spawn_resp_decode(resp)
    }

    /// The metadata of the directory entry.
    pub async fn metadata(self: &Rc<Self>, entry_id: EntryId) -> Result<Metadata> {
        let msg = api_fs::metadata_msg_encode(entry_id);
        let resp = self.send_recv(msg).await?;
        let metadata = api_fs::metadata_resp_decode(resp, &self.io_sender)?;
        Ok(metadata)
    }

    /// Change the calling process role's permissions for a directory entry.
    pub async fn set_permissions(
        self: &Rc<Self>,
        entry_id: EntryId,
        access: AccessPermissions,
    ) -> Result<()> {
        let msg = api_fs::set_permissions_msg_encode(entry_id, access);
        let resp = self.send_recv(msg).await?;
        resp.status()
    }

    /// Atomically set the permissions for all three process roles.
    pub async fn set_all_permissions(
        self: &Rc<Self>,
        entry_id: EntryId,
        permissions: RolePermissions,
    ) -> Result<()> {
        let msg = api_fs::set_all_permissions_msg_encode(entry_id, permissions);
        let resp = self.send_recv(msg).await?;
        resp.status()
    }

    /// Resize the file.
    pub async fn resize(self: &Rc<Self>, file_id: EntryId, new_size: u64) -> Result<()> {
        let msg = api_fs::resize_msg_encode(file_id, new_size);
        let resp = self.send_recv(msg).await?;
        resp.status()
    }

    /// Delete the file or directory.
    pub async fn delete_entry(self: &Rc<Self>, entry_id: EntryId) -> Result<()> {
        let msg = api_fs::delete_entry_msg_encode(entry_id);
        let resp = self.send_recv(msg).await?;
        resp.status()
    }

    pub async fn flush(self: &Rc<Self>) -> Result<()> {
        let msg = api_fs::flush_msg_encode();
        let resp = self.send_recv(msg).await?;
        resp.status()
    }

    pub async fn file_lock(
        self: &Rc<Self>,
        entry_id: EntryId,
        open_id: u64,
        operation: u8,
    ) -> Result<()> {
        let msg = api_fs::file_lock_msg_encode(entry_id, open_id, operation);
        self.send_recv(msg).await?.status()
    }

    /// Rename and/or move the file or directory.
    pub async fn move_entry(
        self: &Rc<Self>,
        entry_id: EntryId,
        new_parent_id: EntryId,
        new_name: &str,
    ) -> Result<()> {
        let io_page = self.alloc_page().await?;
        let msg = api_fs::move_entry_req_encode(entry_id, new_parent_id, new_name, io_page);
        let resp = self.send_recv(msg).await?;
        resp.status()
    }

    /// Rename and/or move the file or directory. Fail if the destination exists.
    pub async fn move_noreplace(
        self: &Rc<Self>,
        entry_id: EntryId,
        new_parent_id: EntryId,
        new_name: &str,
    ) -> Result<()> {
        let io_page = self.alloc_page().await?;
        let msg = api_fs::move_noreplace_req_encode(entry_id, new_parent_id, new_name, io_page);
        let resp = self.send_recv(msg).await?;
        resp.status()
    }

    /// Get the first entry in a directory.
    pub async fn get_first_entry(self: &Rc<Self>, parent_id: EntryId) -> Result<Option<EntryId>> {
        let msg = api_fs::get_first_entry_req_encode(parent_id);
        let resp = self.send_recv(msg).await?;
        api_fs::get_first_entry_resp_decode(resp)
    }

    /// Get the next entry in a directory.
    pub async fn get_next_entry(self: &Rc<Self>, entry_id: EntryId) -> Result<Option<EntryId>> {
        let msg = api_fs::get_next_entry_req_encode(entry_id);
        let resp = self.send_recv(msg).await?;
        api_fs::get_next_entry_resp_decode(resp)
    }

    /// Get the parent of the entry.
    async fn get_parent(&mut self, entry_id: EntryId) -> Result<Option<EntryId>> {
        todo!()
    }

    /// Filename of the entry, without parent directories.
    pub async fn name(self: &Rc<Self>, entry_id: EntryId) -> Result<String> {
        let msg = api_fs::get_name_req_encode(entry_id);
        let resp = self.send_recv(msg).await?;
        api_fs::get_name_resp_decode(resp, &self.io_sender)
    }

    /// The total number of blocks in the FS.
    fn num_blocks(&self) -> u64 {
        todo!()
    }

    async fn empty_blocks(&mut self) -> Result<u64> {
        todo!()
    }
}
