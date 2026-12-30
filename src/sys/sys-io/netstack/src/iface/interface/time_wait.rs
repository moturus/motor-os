use alloc::vec::Vec;
use std::collections::HashMap;

use crate::time::{Duration, Instant, earlier_instant};
use crate::wire::{
    IpAddress, IpEndpoint, IpProtocol, IpRepr, TcpControl, TcpRepr, TcpSeqNumber,
    TcpTimestampGenerator, TcpTimestampRepr,
};

/// Fixed 10-second `TIME-WAIT` lifetime from entry (not extended by duplicate FINs).
pub(crate) const TIME_WAIT_DURATION: Duration = Duration::from_secs(10);

/// RFC 5961 per-entry challenge-ACK rate limit.
const CHALLENGE_ACK_INTERVAL: Duration = Duration::from_secs(1);

/// RFC 4861 §7.2.2 neighbor discovery probe cap per pending TIME-WAIT ACK.
const MAX_NEIGHBOR_ATTEMPTS: u8 = 3;

const NONE_IDX: u32 = u32::MAX;

/// Read-only view of a retired TCP connection held in an interface's `TIME-WAIT` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeWaitInfo {
    pub id: u64,
    pub local: IpEndpoint,
    pub remote: IpEndpoint,
}

pub(crate) struct TimeWaitOutcome {
    pub(crate) reply: Option<(IpRepr, TcpRepr<'static>)>,
    pub(crate) commit_slot: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TimeWaitEntry {
    pub(crate) id: u64,
    pub(crate) local: IpEndpoint,
    pub(crate) remote: IpEndpoint,
    pub(crate) snd_nxt: TcpSeqNumber,
    pub(crate) rcv_nxt: TcpSeqNumber,
    pub(crate) rcv_wnd: u32,
    pub(crate) ts_recent: Option<u32>,
    pub(crate) tsval_generator: Option<TcpTimestampGenerator>,
    pub(crate) hop_limit: u8,
    pub(crate) expires_at: Instant,
    pub(crate) challenge_ack_at: Instant,
}

impl TimeWaitEntry {
    pub(crate) const INITIAL_CHALLENGE_ACK_AT: Instant = Instant::from_micros_const(i64::MIN);

    pub(crate) fn expires_from(now: Instant) -> Instant {
        now.saturating_add(TIME_WAIT_DURATION)
    }

    pub(crate) fn build_ack_with_tsecr(
        &self,
        fallback_tsval: Option<u32>,
    ) -> (IpRepr, TcpRepr<'static>) {
        let timestamp = self.tsval_generator.and_then(|tsgen| {
            let tsecr = self.ts_recent.or(fallback_tsval)?;
            TcpTimestampRepr::generate_reply_with_tsval(Some(tsgen), tsecr)
        });
        let reply_repr = TcpRepr {
            src_port: self.local.port,
            dst_port: self.remote.port,
            control: TcpControl::None,
            seq_number: self.snd_nxt,
            ack_number: Some(self.rcv_nxt),
            window_len: 0,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp,
            payload: &[],
        };
        let ip_reply_repr = IpRepr::new(
            self.local.addr,
            self.remote.addr,
            IpProtocol::Tcp,
            reply_repr.buffer_len(),
            self.hop_limit,
        );
        (ip_reply_repr, reply_repr)
    }

    pub(crate) fn build_ack(&self, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        self.build_ack_with_tsecr(repr.timestamp.map(|ts| ts.tsval))
    }

    fn challenge_ack(
        &mut self,
        now: Instant,
        can_reply: bool,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        if !can_reply || now < self.challenge_ack_at {
            return None;
        }
        self.challenge_ack_at = now.saturating_add(CHALLENGE_ACK_INTERVAL);
        Some(self.build_ack(repr))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingAck {
    None,
    Ready { attempts: u8 },
    Parked { retry_at: Instant, attempts: u8 },
}

impl PendingAck {
    pub(crate) const fn attempts(self) -> u8 {
        match self {
            PendingAck::None => 0,
            PendingAck::Ready { attempts } | PendingAck::Parked { attempts, .. } => attempts,
        }
    }
}

struct Slot {
    entry: TimeWaitEntry,
    prev: u32,
    next: u32,
    pending_ack: PendingAck,
}

/// Temporarily detached `TimeWaitTable` slot ring for single-pass pending-ACK
/// reconciliation against interface address and neighbor state.
#[must_use]
pub(crate) struct PendingAckReconcile {
    slots: Vec<Option<Slot>>,
    head: u32,
    ready_acks: usize,
    ready_cursor: u32,
    parked_acks: usize,
    next_parked_retry_at: Option<Instant>,
}

impl PendingAckReconcile {
    pub(crate) fn reconcile(
        &mut self,
        has_ip_addr: impl Fn(IpAddress) -> bool,
        has_neighbor: impl Fn(IpAddress) -> bool,
    ) {
        let mut min_retry = None;
        let mut cur = self.head;
        while cur != NONE_IDX {
            let slot = self.slots[cur as usize].as_mut().unwrap();
            let next = slot.next;
            match slot.pending_ack {
                PendingAck::None => {}
                PendingAck::Ready { .. } => {
                    if !has_ip_addr(slot.entry.local.addr) {
                        slot.pending_ack = PendingAck::None;
                        self.ready_acks -= 1;
                        if self.ready_acks == 0 {
                            self.ready_cursor = NONE_IDX;
                        } else if self.ready_cursor == cur {
                            self.ready_cursor = if next != NONE_IDX { next } else { self.head };
                        }
                    }
                }
                PendingAck::Parked { retry_at, attempts } => {
                    if !has_ip_addr(slot.entry.local.addr) {
                        slot.pending_ack = PendingAck::None;
                        self.parked_acks -= 1;
                    } else if has_neighbor(slot.entry.remote.addr) {
                        slot.pending_ack = PendingAck::Ready { attempts };
                        self.parked_acks -= 1;
                        if self.ready_acks == 0 {
                            self.ready_cursor = cur;
                        }
                        self.ready_acks += 1;
                    } else {
                        min_retry = earlier_instant(min_retry, Some(retry_at));
                    }
                }
            }
            cur = next;
        }
        self.next_parked_retry_at = min_retry;
    }
}

/// Fixed-capacity pre-allocated FIFO table of TCP connections in `TIME-WAIT`.
///
/// Entries share a fixed 10-second lifetime from insertion under a monotonic
/// clock, so FIFO order (`head` -> `tail`) matches expiry order in O(1).
pub(crate) struct TimeWaitTable {
    capacity: usize,
    slots: Vec<Option<Slot>>,
    free: Vec<u32>,
    by_tuple: HashMap<(IpEndpoint, IpEndpoint), u32>,
    local_ports: HashMap<u16, u32>,
    head: u32,
    tail: u32,
    len: usize,
    ready_acks: usize,
    ready_cursor: u32,
    parked_acks: usize,
    next_parked_retry_at: Option<Instant>,
}

impl TimeWaitTable {
    pub(crate) fn try_new(capacity: usize) -> Option<Self> {
        if capacity > NONE_IDX as usize {
            return None;
        }
        let mut slots = Vec::new();
        slots.try_reserve_exact(capacity).ok()?;
        slots.resize_with(capacity, || None);

        let mut free = Vec::new();
        free.try_reserve_exact(capacity).ok()?;
        free.extend((0..capacity as u32).rev());

        let mut by_tuple = HashMap::new();
        by_tuple.try_reserve(capacity).ok()?;

        let mut local_ports = HashMap::new();
        local_ports.try_reserve(capacity).ok()?;

        Some(Self {
            capacity,
            slots,
            free,
            by_tuple,
            local_ports,
            head: NONE_IDX,
            tail: NONE_IDX,
            len: 0,
            ready_acks: 0,
            ready_cursor: NONE_IDX,
            parked_acks: 0,
            next_parked_retry_at: None,
        })
    }

    #[cfg(debug_assertions)]
    fn assert_pending_acks_coherent(&self) {
        let mut count = 0usize;
        let mut ready = 0usize;
        let mut parked = 0usize;
        let mut min_retry = None;
        let mut cursor_seen = false;
        let mut cur = self.head;
        while cur != NONE_IDX {
            let slot = self.slots[cur as usize]
                .as_ref()
                .expect("TimeWaitTable linked empty slot");
            count += 1;
            if cur == self.ready_cursor {
                cursor_seen = true;
            }
            match slot.pending_ack {
                PendingAck::None => {}
                PendingAck::Ready { .. } => ready += 1,
                PendingAck::Parked { retry_at, .. } => {
                    parked += 1;
                    min_retry = earlier_instant(min_retry, Some(retry_at));
                }
            }
            cur = slot.next;
        }
        debug_assert_eq!(count, self.len);
        debug_assert_eq!(ready, self.ready_acks);
        debug_assert_eq!(parked, self.parked_acks);
        debug_assert_eq!(min_retry, self.next_parked_retry_at);
        if ready == 0 {
            debug_assert_eq!(self.ready_cursor, NONE_IDX);
        } else {
            debug_assert!(cursor_seen, "TimeWaitTable ready_cursor not in live list");
        }
    }

    fn recompute_next_parked_retry_at(&mut self) {
        if self.parked_acks == 0 {
            self.next_parked_retry_at = None;
            return;
        }
        let mut min_retry = None;
        let mut cur = self.head;
        while cur != NONE_IDX {
            let slot = self.slots[cur as usize].as_ref().unwrap();
            if let PendingAck::Parked { retry_at, .. } = slot.pending_ack {
                min_retry = earlier_instant(min_retry, Some(retry_at));
            }
            cur = slot.next;
        }
        self.next_parked_retry_at = min_retry;
    }

    pub(crate) fn pending_ack(&self, idx: u32) -> PendingAck {
        self.slots
            .get(idx as usize)
            .and_then(Option::as_ref)
            .map_or(PendingAck::None, |slot| slot.pending_ack)
    }

    pub(crate) fn set_pending_ack(&mut self, idx: u32, state: PendingAck) {
        let Some(slot) = self.slots.get_mut(idx as usize).and_then(Option::as_mut) else {
            return;
        };
        let prev = slot.pending_ack;
        if prev == state {
            return;
        }
        let next = slot.next;
        slot.pending_ack = state;
        match prev {
            PendingAck::None => {}
            PendingAck::Ready { .. } => {
                self.ready_acks -= 1;
                if self.ready_acks == 0 {
                    self.ready_cursor = NONE_IDX;
                } else if self.ready_cursor == idx {
                    self.ready_cursor = if next != NONE_IDX { next } else { self.head };
                }
            }
            PendingAck::Parked { retry_at, .. } => {
                self.parked_acks -= 1;
                if self.parked_acks == 0 {
                    self.next_parked_retry_at = None;
                } else if self.next_parked_retry_at == Some(retry_at) {
                    self.recompute_next_parked_retry_at();
                }
            }
        }
        match state {
            PendingAck::None => {}
            PendingAck::Ready { .. } => {
                if self.ready_acks == 0 {
                    self.ready_cursor = idx;
                }
                self.ready_acks += 1;
            }
            PendingAck::Parked { retry_at, .. } => {
                self.parked_acks += 1;
                self.next_parked_retry_at =
                    earlier_instant(self.next_parked_retry_at, Some(retry_at));
            }
        }
        #[cfg(debug_assertions)]
        self.assert_pending_acks_coherent();
    }

    pub(crate) fn insert(&mut self, entry: TimeWaitEntry, defer_ack: bool) -> Option<u32> {
        if self.capacity == 0 {
            return None;
        }
        if let Some(&existing) = self.by_tuple.get(&(entry.local, entry.remote)) {
            self.remove_slot(existing);
        } else if self.len == self.capacity && self.head != NONE_IDX {
            self.remove_slot(self.head);
        }

        let idx = self.free.pop().expect("TimeWaitTable free list exhausted");
        let prev = self.tail;
        if prev != NONE_IDX {
            self.slots[prev as usize].as_mut().unwrap().next = idx;
        } else {
            self.head = idx;
        }
        self.tail = idx;
        self.slots[idx as usize] = Some(Slot {
            entry,
            prev,
            next: NONE_IDX,
            pending_ack: PendingAck::None,
        });
        let evicted = self.by_tuple.insert((entry.local, entry.remote), idx);
        debug_assert!(evicted.is_none());
        *self.local_ports.entry(entry.local.port).or_insert(0) += 1;
        self.len += 1;
        if defer_ack {
            self.set_pending_ack(idx, PendingAck::Ready { attempts: 0 });
        }
        Some(idx)
    }

    fn remove_slot(&mut self, idx: u32) {
        self.set_pending_ack(idx, PendingAck::None);
        let slot = self.slots[idx as usize]
            .take()
            .expect("TimeWaitTable removing empty slot");
        let removed = self.by_tuple.remove(&(slot.entry.local, slot.entry.remote));
        debug_assert_eq!(removed, Some(idx));
        match self.local_ports.get_mut(&slot.entry.local.port) {
            Some(count) if *count > 1 => *count -= 1,
            Some(_) => {
                self.local_ports.remove(&slot.entry.local.port);
            }
            None => debug_assert!(false, "TimeWaitTable missing local_ports count"),
        }

        if slot.prev != NONE_IDX {
            self.slots[slot.prev as usize].as_mut().unwrap().next = slot.next;
        } else {
            self.head = slot.next;
        }
        if slot.next != NONE_IDX {
            self.slots[slot.next as usize].as_mut().unwrap().prev = slot.prev;
        } else {
            self.tail = slot.prev;
        }
        self.len -= 1;
        if self.ready_acks == 0 {
            self.ready_cursor = NONE_IDX;
        } else if self.ready_cursor == idx {
            self.ready_cursor = if slot.next != NONE_IDX {
                slot.next
            } else {
                self.head
            };
        }
        self.free.push(idx);
        #[cfg(debug_assertions)]
        self.assert_pending_acks_coherent();
    }

    pub(crate) fn contains(&self, local: IpEndpoint, remote: IpEndpoint) -> bool {
        self.by_tuple.contains_key(&(local, remote))
    }

    pub(crate) fn contains_local_port(&self, port: u16) -> bool {
        self.local_ports.contains_key(&port)
    }

    pub(crate) fn remove_by_id(&mut self, id: u64) -> bool {
        let mut cur = self.head;
        while cur != NONE_IDX {
            let slot = self.slots[cur as usize].as_ref().unwrap();
            let next = slot.next;
            if slot.entry.id == id {
                self.remove_slot(cur);
                return true;
            }
            cur = next;
        }
        false
    }

    pub(crate) fn next_expiry(&self) -> Option<Instant> {
        (self.head != NONE_IDX).then(|| {
            self.slots[self.head as usize]
                .as_ref()
                .unwrap()
                .entry
                .expires_at
        })
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        earlier_instant(self.next_expiry(), self.next_parked_retry_at)
    }

    pub(crate) fn remove_expired(&mut self, now: Instant) {
        while self.head != NONE_IDX {
            if self.slots[self.head as usize]
                .as_ref()
                .unwrap()
                .entry
                .expires_at
                <= now
            {
                self.remove_slot(self.head);
            } else {
                break;
            }
        }
    }

    pub(crate) fn has_ready_ack(&self) -> bool {
        self.ready_acks > 0
    }

    pub(crate) fn has_pending_ack(&self) -> bool {
        self.ready_acks > 0 || self.parked_acks > 0
    }

    pub(crate) fn has_due_ack(&self, now: Instant) -> bool {
        self.ready_acks > 0 || self.next_parked_retry_at.is_some_and(|at| at <= now)
    }

    /// Inspect the next ready FIN-ACK waiting for TX capacity without clearing it.
    pub(crate) fn peek_ready_ack(&mut self) -> Option<(u32, IpAddress, IpRepr, TcpRepr<'static>)> {
        if self.ready_acks == 0 {
            debug_assert_eq!(self.ready_cursor, NONE_IDX);
            return None;
        }
        let start = self.ready_cursor;
        debug_assert_ne!(start, NONE_IDX);
        let mut cur = start;
        loop {
            let slot = self.slots[cur as usize].as_ref().unwrap();
            if matches!(slot.pending_ack, PendingAck::Ready { .. }) {
                self.ready_cursor = cur;
                let (ip_repr, tcp_repr) = slot.entry.build_ack_with_tsecr(None);
                return Some((cur, slot.entry.local.addr, ip_repr, tcp_repr));
            }
            cur = if slot.next != NONE_IDX {
                slot.next
            } else {
                self.head
            };
            if cur == start {
                break;
            }
        }
        debug_assert!(false, "TimeWaitTable ready_acks > 0 without ready slot");
        None
    }

    pub(crate) fn wake_due_parked_acks(&mut self, now: Instant) {
        if !self.next_parked_retry_at.is_some_and(|at| at <= now) {
            return;
        }
        let mut min_retry = None;
        let mut cur = self.head;
        while cur != NONE_IDX {
            let slot = self.slots[cur as usize].as_mut().unwrap();
            let next = slot.next;
            if let PendingAck::Parked { retry_at, attempts } = slot.pending_ack {
                if retry_at <= now {
                    self.parked_acks -= 1;
                    if attempts >= MAX_NEIGHBOR_ATTEMPTS {
                        slot.pending_ack = PendingAck::None;
                    } else {
                        slot.pending_ack = PendingAck::Ready { attempts };
                        if self.ready_acks == 0 {
                            self.ready_cursor = cur;
                        }
                        self.ready_acks += 1;
                    }
                } else {
                    min_retry = earlier_instant(min_retry, Some(retry_at));
                }
            }
            cur = next;
        }
        self.next_parked_retry_at = min_retry;
        #[cfg(debug_assertions)]
        self.assert_pending_acks_coherent();
    }

    pub(crate) fn take_pending_reconcile(&mut self) -> Option<PendingAckReconcile> {
        if !self.has_pending_ack() {
            return None;
        }
        Some(PendingAckReconcile {
            slots: core::mem::take(&mut self.slots),
            head: self.head,
            ready_acks: self.ready_acks,
            ready_cursor: self.ready_cursor,
            parked_acks: self.parked_acks,
            next_parked_retry_at: self.next_parked_retry_at,
        })
    }

    pub(crate) fn restore_pending_reconcile(&mut self, batch: PendingAckReconcile) {
        debug_assert!(self.slots.is_empty());
        debug_assert_eq!(self.head, batch.head);
        self.slots = batch.slots;
        self.ready_acks = batch.ready_acks;
        self.ready_cursor = batch.ready_cursor;
        self.parked_acks = batch.parked_acks;
        self.next_parked_retry_at = batch.next_parked_retry_at;
        #[cfg(debug_assertions)]
        self.assert_pending_acks_coherent();
    }

    pub(crate) fn iter_at(&self, now: Instant) -> impl Iterator<Item = TimeWaitInfo> + '_ {
        let mut cur = self.head;
        core::iter::from_fn(move || {
            while cur != NONE_IDX {
                let slot = self.slots[cur as usize].as_ref().unwrap();
                cur = slot.next;
                if slot.entry.expires_at > now {
                    return Some(TimeWaitInfo {
                        id: slot.entry.id,
                        local: slot.entry.local,
                        remote: slot.entry.remote,
                    });
                }
            }
            None
        })
    }

    /// Process a segment matching `(local, remote)` if held in `TIME-WAIT`.
    ///
    /// Returns `None` when `(local, remote)` is not in the table, or
    /// `Some(outcome)` when handled (`commit_slot` names the slot whose
    /// `pending_ack` clears once `reply` is successfully dispatched).
    pub(crate) fn process(
        &mut self,
        local: IpEndpoint,
        remote: IpEndpoint,
        now: Instant,
        can_reply: bool,
        repr: &TcpRepr,
    ) -> Option<TimeWaitOutcome> {
        let &idx = self.by_tuple.get(&(local, remote))?;
        if self.slots[idx as usize].as_ref().unwrap().entry.expires_at <= now {
            self.remove_slot(idx);
            return None;
        }

        let entry = &mut self.slots[idx as usize].as_mut().unwrap().entry;
        let mut arm_pending_ack = false;

        let reply = if repr.control == TcpControl::Rst {
            // RFC 5961 §3: RST at exact RCV.NXT retires TIME-WAIT; in-window RST
            // gets a rate-limited challenge ACK; out-of-window RST drops silently.
            if repr.seq_number == entry.rcv_nxt {
                self.remove_slot(idx);
                return Some(TimeWaitOutcome {
                    reply: None,
                    commit_slot: None,
                });
            }
            let in_window = entry.rcv_nxt < repr.seq_number
                && repr.seq_number < entry.rcv_nxt + entry.rcv_wnd as usize;
            if in_window {
                entry.challenge_ack(now, can_reply, repr)
            } else {
                None
            }
        } else if repr.control == TcpControl::Syn {
            // RFC 5961 §4.2: SYN matching an active TIME-WAIT tuple draws a
            // rate-limited challenge ACK rather than reaching a listener.
            entry.challenge_ack(now, can_reply, repr)
        } else if let (Some(ts_recent), Some(ts)) = (entry.ts_recent, repr.timestamp)
            && (ts.tsval.wrapping_sub(ts_recent) as i32) < 0
        {
            // RFC 7323 §5.3 R1 (PAWS): drop stale-timestamp segments with a
            // rate-limited challenge ACK.
            entry.challenge_ack(now, can_reply, repr)
        } else {
            let Some(ack_number) = repr.ack_number else {
                return Some(TimeWaitOutcome {
                    reply: None,
                    commit_slot: None,
                });
            };
            if ack_number > entry.snd_nxt {
                // RFC 5961 §5.2: ACK past SND.NXT draws a rate-limited challenge ACK.
                entry.challenge_ack(now, can_reply, repr)
            } else if repr.control == TcpControl::Fin
                && repr.seq_number + repr.segment_len() == entry.rcv_nxt
                && (ack_number == entry.snd_nxt || ack_number + 1 == entry.snd_nxt)
            {
                // Exact retransmitted peer FIN (bare or coalesced with final
                // data, acknowledging our FIN or from CLOSING): re-ACK
                // immediately without extending the fixed 10 s expiry deadline.
                if entry.ts_recent.is_some()
                    && let Some(ts) = repr.timestamp
                {
                    entry.ts_recent = Some(ts.tsval);
                }
                arm_pending_ack = true;
                can_reply.then(|| entry.build_ack(repr))
            } else if repr.payload.is_empty() && repr.seq_number == entry.rcv_nxt {
                // Pure duplicate ACK at RCV.NXT: drop silently to avoid ACK loops.
                None
            } else {
                // Retransmitted old data or out-of-window segment: rate-limited ACK.
                entry.challenge_ack(now, can_reply, repr)
            }
        };

        if arm_pending_ack
            && reply.is_none()
            && self.slots[idx as usize].as_ref().unwrap().pending_ack == PendingAck::None
        {
            self.set_pending_ack(idx, PendingAck::Ready { attempts: 0 });
        }

        let commit_slot = (reply.is_some()
            && (arm_pending_ack
                || self.slots[idx as usize].as_ref().unwrap().pending_ack != PendingAck::None))
            .then_some(idx);
        Some(TimeWaitOutcome { reply, commit_slot })
    }
}
