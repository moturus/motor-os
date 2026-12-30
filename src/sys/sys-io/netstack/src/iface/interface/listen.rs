//! Per-interface TCP listener registry and lightweight `SYN-RECEIVED` request
//! table with seamless hardened SYN-cookie overflow.
//!
//! Incoming `SYN` segments allocate a compact `SynRequest` (~104 bytes) rather
//! than full RX/TX ring buffers; full `tcp::Socket` rings are only allocated
//! fallibly once the 3-way handshake completes on a valid ACK.

use alloc::collections::VecDeque;
use std::collections::HashMap;

use crate::iface::SocketHandle;
use crate::socket::tcp::{
    ACK_DELAY_DEFAULT, AcceptedParams, DEFAULT_MSS, ListenError, MIN_REMOTE_MSS,
    PASSIVE_RING_FLOOR, win_shift_for_capacity,
};
use crate::time::{Duration, Instant, earlier_instant};
use crate::wire::{
    IpAddress, IpEndpoint, IpListenEndpoint, IpProtocol, IpRepr, TCP_HEADER_LEN, TcpControl,
    TcpRepr, TcpSeqNumber, TcpTimestampGenerator, TcpTimestampRepr,
};

use super::syn_cookies::{DRAIN_WINDOW, TcpCookieRestore, TcpSynCookieConfig};

/// Fixed 15-second lifetime for an unanswered `SynRequest`.
const SYN_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// RFC 6298 initial RTO for `SYN|ACK` retransmissions (1s, 2s, 4s, 8s).
const SYN_INITIAL_RTO: Duration = Duration::from_secs(1);

/// RFC 5961 per-request challenge-ACK (and duplicate-SYN reply) rate limit.
const CHALLENGE_ACK_INTERVAL: Duration = Duration::from_secs(1);

/// Sentinel `SynRequest::retransmits` value while the initial `SYN|ACK` is
/// still queued for egress because ingress had no TX token.
const RETRANSMIT_INITIAL_PENDING: u8 = u8::MAX;

/// Socket parameters applied when a listener promotes a completed handshake
/// into an `Established` [`crate::socket::tcp::Socket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpListenConfig {
    pub rx_capacity: usize,
    pub tx_capacity: usize,
    pub hop_limit: u8,
    pub nagle: bool,
    pub ack_delay: Option<Duration>,
    pub keep_alive: Option<Duration>,
    pub timeout: Option<Duration>,
}

impl TcpListenConfig {
    pub fn new(rx_capacity: usize, tx_capacity: usize) -> Self {
        Self {
            rx_capacity,
            tx_capacity,
            hop_limit: 64,
            nagle: true,
            ack_delay: Some(ACK_DELAY_DEFAULT),
            keep_alive: None,
            timeout: None,
        }
    }

    pub(crate) fn syn_window_len(&self) -> u16 {
        u16::try_from(self.rx_capacity.min(PASSIVE_RING_FLOOR)).unwrap_or(u16::MAX)
    }

    pub(crate) fn syn_cookie_config(&self) -> TcpSynCookieConfig {
        TcpSynCookieConfig {
            window_len: self.syn_window_len(),
            wscale: win_shift_for_capacity(self.rx_capacity),
        }
    }
}

/// Read-only view of an active half-open `SYN-RECEIVED` request (for `ss`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SynRequestInfo {
    pub id: u64,
    pub listener_id: u64,
    pub local: IpEndpoint,
    pub remote: IpEndpoint,
}

/// Notification of a passive connection promoted into `SocketSet` on 3WHS completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpAccepted {
    pub listener_id: u64,
    pub handle: SocketHandle,
    pub local: IpEndpoint,
    pub remote: IpEndpoint,
}

struct ListenerEntry {
    listener_id: u64,
    config: TcpListenConfig,
    cookies_valid_until: Option<Instant>,
}

struct ListenerState {
    endpoints: usize,
    half_open: usize,
    queued_accepted: usize,
    waiting_accepts: usize,
    accept_budget: usize,
}

struct SynRequest {
    id: u64,
    listener_id: u64,
    local: IpEndpoint,
    remote: IpEndpoint,
    iss: TcpSeqNumber,
    irs: TcpSeqNumber,
    local_mss: u16,
    remote_mss: u16,
    window_len: u16,
    local_wscale: Option<u8>,
    remote_wscale: Option<u8>,
    ts_recent: Option<u32>,
    first_sent_at: Instant,
    next_retransmit_at: Instant,
    expires_at: Instant,
    challenge_ack_at: Instant,
    hop_limit: u8,
    retransmits: u8,
    sack_permitted: bool,
    listen_wildcard: bool,
}

impl SynRequest {
    fn listen_endpoint(&self) -> IpListenEndpoint {
        IpListenEndpoint {
            addr: (!self.listen_wildcard).then_some(self.local.addr),
            port: self.local.port,
        }
    }

    fn build_syn_ack(
        &self,
        tsval_generator: Option<TcpTimestampGenerator>,
    ) -> (IpRepr, TcpRepr<'static>) {
        let timestamp = self
            .ts_recent
            .and_then(|tsecr| TcpTimestampRepr::generate_reply_with_tsval(tsval_generator, tsecr));
        let reply_repr = TcpRepr {
            src_port: self.local.port,
            dst_port: self.remote.port,
            control: TcpControl::Syn,
            seq_number: self.iss,
            ack_number: Some(self.irs + 1),
            window_len: self.window_len,
            window_scale: self.local_wscale,
            max_seg_size: Some(self.local_mss),
            sack_permitted: self.sack_permitted,
            sack_ranges: [None, None, None],
            timestamp,
            payload: &[],
        };
        let ip_repr = IpRepr::new(
            self.local.addr,
            self.remote.addr,
            IpProtocol::Tcp,
            reply_repr.buffer_len(),
            self.hop_limit,
        );
        (ip_repr, reply_repr)
    }

    fn build_ack(
        &self,
        tsval_generator: Option<TcpTimestampGenerator>,
    ) -> (IpRepr, TcpRepr<'static>) {
        let timestamp = self
            .ts_recent
            .and_then(|tsecr| TcpTimestampRepr::generate_reply_with_tsval(tsval_generator, tsecr));
        let reply_repr = TcpRepr {
            src_port: self.local.port,
            dst_port: self.remote.port,
            control: TcpControl::None,
            seq_number: self.iss + 1,
            ack_number: Some(self.irs + 1),
            // RFC 7323 §2.2: non-SYN segments carry a scaled window.
            window_len: self.window_len >> self.local_wscale.unwrap_or(0),
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp,
            payload: &[],
        };
        let ip_repr = IpRepr::new(
            self.local.addr,
            self.remote.addr,
            IpProtocol::Tcp,
            reply_repr.buffer_len(),
            self.hop_limit,
        );
        (ip_repr, reply_repr)
    }

    fn challenge_ack(
        &mut self,
        now: Instant,
        can_reply: bool,
        tsval_generator: Option<TcpTimestampGenerator>,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        if !can_reply || now < self.challenge_ack_at {
            return None;
        }
        self.challenge_ack_at = now.saturating_add(CHALLENGE_ACK_INTERVAL);
        Some(self.build_ack(tsval_generator))
    }
}

/// Outcome of consulting [`ListenTable`] during TCP ingress.
pub(crate) enum ListenIngress {
    /// No active `SynRequest` or registered listener covers this destination.
    NotMatched,
    /// Segment was handled by the listener or a `SynRequest` (optionally with an
    /// immediate reply to dispatch).
    Handled(Option<(IpRepr, TcpRepr<'static>)>),
    /// Unmatched ACK hit a registered listener whose cookies are inactive or
    /// failed verification; fall through to the rate-limited reflector RST.
    UnmatchedAck,
    /// Valid completing ACK refused because the unpopped accept budget is full;
    /// reset the peer without allocating a `tcp::Socket`.
    AcceptOverflow { hop_limit: u8 },
    /// Valid completing ACK on a `SynRequest` or verified SYN cookie: ready to
    /// fallibly construct an `Established` socket and run `socket.process()`.
    Promote {
        id: u64,
        listener_id: u64,
        from_syn_request: bool,
        params: AcceptedParams,
    },
    /// Listener half-open cap reached on bare SYN: emit a rate-limited SYN
    /// cookie `SYN|ACK` using this listener's configuration.
    SendCookie {
        config: TcpSynCookieConfig,
        hop_limit: u8,
    },
}

/// Outcome of attempting to emit one due `ListenTable` `SYN|ACK`.
pub(crate) enum SynAckTx {
    DropAddressLost,
    Sent,
    AdvanceOnError,
    Exhausted,
}

pub(crate) struct DueSynAck<'a> {
    req: &'a SynRequest,
    tsval_generator: Option<TcpTimestampGenerator>,
}

impl DueSynAck<'_> {
    pub(crate) fn local_addr(&self) -> IpAddress {
        self.req.local.addr
    }

    pub(crate) fn build(self) -> (IpRepr, TcpRepr<'static>) {
        self.req.build_syn_ack(self.tsval_generator)
    }
}

#[must_use]
pub(crate) struct DueRetransmits {
    requests: HashMap<(IpEndpoint, IpEndpoint), SynRequest>,
    listener_state: HashMap<u64, ListenerState>,
    next_expires_at: Option<Instant>,
    next_retransmit_at: Option<Instant>,
}

impl DueRetransmits {
    pub(crate) fn process(
        &mut self,
        now: Instant,
        tsval_generator: Option<TcpTimestampGenerator>,
        mut emit: impl FnMut(DueSynAck<'_>) -> SynAckTx,
    ) -> bool {
        let mut sent_any = false;
        let mut tx_stopped = false;
        let mut next_expires_at = None;
        let mut next_retransmit_at = None;
        let listener_state = &mut self.listener_state;

        self.requests.retain(|_, req| {
            if req.expires_at <= now {
                if let Some(state) = listener_state.get_mut(&req.listener_id) {
                    state.half_open = state.half_open.saturating_sub(1);
                }
                return false;
            }
            if req.next_retransmit_at <= now && !tx_stopped {
                match emit(DueSynAck {
                    req,
                    tsval_generator,
                }) {
                    SynAckTx::DropAddressLost => {
                        if let Some(state) = listener_state.get_mut(&req.listener_id) {
                            state.half_open = state.half_open.saturating_sub(1);
                        }
                        return false;
                    }
                    SynAckTx::Sent => {
                        sent_any = true;
                        ListenTable::advance_req_retransmit(req, now);
                    }
                    SynAckTx::AdvanceOnError => {
                        ListenTable::advance_req_retransmit(req, now);
                    }
                    SynAckTx::Exhausted => {
                        tx_stopped = true;
                    }
                }
            }
            next_expires_at = earlier_instant(next_expires_at, Some(req.expires_at));
            next_retransmit_at =
                earlier_instant(next_retransmit_at, ListenTable::req_retransmit_at(req));
            true
        });

        self.next_expires_at = next_expires_at;
        self.next_retransmit_at = next_retransmit_at;
        sent_any
    }
}

pub(crate) struct ListenTable {
    max_global: usize,
    max_per_listener: usize,
    accept_budget_global: usize,
    default_listener_accept_budget: usize,
    shared_accepted: usize,
    listeners: HashMap<IpListenEndpoint, ListenerEntry>,
    listen_ports: HashMap<u16, u32>,
    listener_state: HashMap<u64, ListenerState>,
    requests: HashMap<(IpEndpoint, IpEndpoint), SynRequest>,
    next_expires_at: Option<Instant>,
    next_retransmit_at: Option<Instant>,
    deadlines_dirty: bool,
    accepted: VecDeque<TcpAccepted>,
}

impl ListenTable {
    pub(crate) fn try_new(
        max_global: usize,
        max_per_listener: usize,
        accept_budget_global: usize,
        default_listener_accept_budget: usize,
    ) -> Option<Self> {
        let mut requests = HashMap::new();
        requests.try_reserve(max_global).ok()?;
        let mut accepted = VecDeque::new();
        accepted.try_reserve(accept_budget_global).ok()?;
        Some(Self {
            max_global,
            max_per_listener,
            accept_budget_global,
            default_listener_accept_budget,
            shared_accepted: 0,
            listeners: HashMap::new(),
            listen_ports: HashMap::new(),
            listener_state: HashMap::new(),
            requests,
            next_expires_at: None,
            next_retransmit_at: None,
            deadlines_dirty: false,
            accepted,
        })
    }

    pub(crate) fn set_accept_budget_global(&mut self, budget: usize) {
        self.accept_budget_global = budget;
    }

    pub(crate) fn set_listener_accept_budgets(
        &mut self,
        listener_id: u64,
        waiting_accepts: usize,
        accept_budget: usize,
    ) {
        if let Some(state) = self.listener_state.get_mut(&listener_id)
            && state.endpoints > 0
        {
            let old_shared = state.queued_accepted.saturating_sub(state.waiting_accepts);
            state.waiting_accepts = waiting_accepts;
            state.accept_budget = accept_budget;
            let new_shared = state.queued_accepted.saturating_sub(state.waiting_accepts);
            self.shared_accepted = (self.shared_accepted - old_shared) + new_shared;
        }
        #[cfg(debug_assertions)]
        self.assert_accepted_coherent();
    }

    pub(crate) fn register(
        &mut self,
        listener_id: u64,
        endpoint: IpListenEndpoint,
        config: TcpListenConfig,
    ) -> Result<(), ListenError> {
        if endpoint.port == 0 {
            return Err(ListenError::Unaddressable);
        }
        #[cfg(not(target_pointer_width = "16"))]
        if config.rx_capacity > (1 << 30) {
            return Err(ListenError::InvalidState);
        }
        if self.listeners.contains_key(&endpoint) {
            return Err(ListenError::InvalidState);
        }
        self.listeners
            .try_reserve(1)
            .map_err(|_| ListenError::OutOfMemory)?;
        if !self.listen_ports.contains_key(&endpoint.port) {
            self.listen_ports
                .try_reserve(1)
                .map_err(|_| ListenError::OutOfMemory)?;
        }
        if !self.listener_state.contains_key(&listener_id) {
            self.listener_state
                .try_reserve(1)
                .map_err(|_| ListenError::OutOfMemory)?;
        }
        self.listeners.insert(
            endpoint,
            ListenerEntry {
                listener_id,
                config,
                cookies_valid_until: None,
            },
        );
        *self.listen_ports.entry(endpoint.port).or_insert(0) += 1;
        let state = self
            .listener_state
            .entry(listener_id)
            .or_insert(ListenerState {
                endpoints: 0,
                half_open: 0,
                queued_accepted: 0,
                waiting_accepts: 0,
                accept_budget: self.default_listener_accept_budget,
            });
        state.endpoints += 1;
        #[cfg(debug_assertions)]
        self.assert_accepted_coherent();
        Ok(())
    }

    pub(crate) fn unregister_endpoint(&mut self, endpoint: IpListenEndpoint) -> bool {
        let Some(entry) = self.listeners.remove(&endpoint) else {
            return false;
        };
        Self::dec_listen_port(&mut self.listen_ports, endpoint.port);
        let mut removed = 0usize;
        if !self.requests.is_empty() {
            self.requests.retain(|_, req| {
                let keep =
                    !(req.listener_id == entry.listener_id && req.listen_endpoint() == endpoint);
                if !keep {
                    removed += 1;
                }
                keep
            });
        }
        if let Some(state) = self.listener_state.get_mut(&entry.listener_id) {
            state.endpoints = state.endpoints.saturating_sub(1);
            state.half_open = state.half_open.saturating_sub(removed);
            if state.endpoints == 0 {
                let old_shared = state.queued_accepted.saturating_sub(state.waiting_accepts);
                state.waiting_accepts = 0;
                self.shared_accepted = (self.shared_accepted - old_shared) + state.queued_accepted;
                if state.queued_accepted == 0 {
                    self.listener_state.remove(&entry.listener_id);
                }
            }
        }
        if removed > 0 {
            self.recompute_deadlines();
        }
        #[cfg(debug_assertions)]
        {
            self.assert_deadlines_coherent();
            self.assert_accepted_coherent();
        }
        true
    }

    pub(crate) fn unregister_listener(&mut self, listener_id: u64) -> bool {
        let mut removed = false;
        let listen_ports = &mut self.listen_ports;
        self.listeners.retain(|endpoint, entry| {
            if entry.listener_id == listener_id {
                Self::dec_listen_port(listen_ports, endpoint.port);
                removed = true;
                false
            } else {
                true
            }
        });
        if !removed {
            return false;
        }
        let before = self.requests.len();
        if before > 0 {
            self.requests
                .retain(|_, req| req.listener_id != listener_id);
            if self.requests.len() != before {
                self.recompute_deadlines();
            }
        }
        if let Some(state) = self.listener_state.get_mut(&listener_id) {
            let old_shared = state.queued_accepted.saturating_sub(state.waiting_accepts);
            state.endpoints = 0;
            state.half_open = 0;
            state.waiting_accepts = 0;
            self.shared_accepted = (self.shared_accepted - old_shared) + state.queued_accepted;
            if state.queued_accepted == 0 {
                self.listener_state.remove(&listener_id);
            }
        }
        #[cfg(debug_assertions)]
        {
            self.assert_deadlines_coherent();
            self.assert_accepted_coherent();
        }
        true
    }

    pub(crate) fn update_config(&mut self, listener_id: u64, config: TcpListenConfig) -> bool {
        #[cfg(not(target_pointer_width = "16"))]
        if config.rx_capacity > (1 << 30) {
            return false;
        }
        let mut updated = false;
        for entry in self.listeners.values_mut() {
            if entry.listener_id == listener_id {
                entry.config = config;
                updated = true;
            }
        }
        updated
    }

    pub(crate) fn has_listen_local_port(&self, port: u16) -> bool {
        self.listen_ports.contains_key(&port)
    }

    pub(crate) fn contains_syn_request(&self, local: IpEndpoint, remote: IpEndpoint) -> bool {
        self.requests.contains_key(&(local, remote))
    }

    pub(crate) fn half_open_len(&self) -> usize {
        self.requests.len()
    }

    pub(crate) fn syn_requests_at(
        &self,
        now: Instant,
    ) -> impl Iterator<Item = SynRequestInfo> + '_ {
        self.requests
            .values()
            .filter(move |req| req.expires_at > now)
            .map(|req| SynRequestInfo {
                id: req.id,
                listener_id: req.listener_id,
                local: req.local,
                remote: req.remote,
            })
    }

    pub(crate) fn try_reserve_accepted(&mut self) -> bool {
        self.accepted.try_reserve(1).is_ok()
    }

    pub(crate) fn push_accepted(&mut self, accepted: TcpAccepted) {
        debug_assert!(self.accepted.len() < self.accepted.capacity());
        if let Some(state) = self.listener_state.get_mut(&accepted.listener_id) {
            state.queued_accepted += 1;
            if state.queued_accepted > state.waiting_accepts {
                self.shared_accepted += 1;
            }
        } else {
            debug_assert!(false, "promoted connection for unknown listener");
        }
        self.accepted.push_back(accepted);
        #[cfg(debug_assertions)]
        self.assert_accepted_coherent();
    }

    pub(crate) fn pop_accepted(&mut self) -> Option<TcpAccepted> {
        let accepted = self.accepted.pop_front()?;
        if let Some(state) = self.listener_state.get_mut(&accepted.listener_id) {
            state.queued_accepted = state.queued_accepted.saturating_sub(1);
            if state.waiting_accepts > 0 {
                state.waiting_accepts -= 1;
            } else {
                self.shared_accepted = self.shared_accepted.saturating_sub(1);
            }
            if state.endpoints == 0 && state.queued_accepted == 0 {
                self.listener_state.remove(&accepted.listener_id);
            }
        }
        #[cfg(debug_assertions)]
        self.assert_accepted_coherent();
        Some(accepted)
    }

    /// Remove an unpopped accepted connection before handoff (peer reset,
    /// timeout, or explicit abort), releasing its queued/shared backlog charge
    /// without consuming a waiting accept.
    pub(crate) fn remove_accepted(&mut self, handle: SocketHandle) -> bool {
        if self.accepted.is_empty() {
            return false;
        }
        let Some(pos) = self.accepted.iter().position(|a| a.handle == handle) else {
            return false;
        };
        let accepted = self.accepted.remove(pos).unwrap();
        if let Some(state) = self.listener_state.get_mut(&accepted.listener_id) {
            let old_shared = state.queued_accepted.saturating_sub(state.waiting_accepts);
            state.queued_accepted = state.queued_accepted.saturating_sub(1);
            let new_shared = state.queued_accepted.saturating_sub(state.waiting_accepts);
            self.shared_accepted = (self.shared_accepted - old_shared) + new_shared;
            if state.endpoints == 0 && state.queued_accepted == 0 {
                self.listener_state.remove(&accepted.listener_id);
            }
        }
        #[cfg(debug_assertions)]
        self.assert_accepted_coherent();
        true
    }

    #[cfg(debug_assertions)]
    fn assert_accepted_coherent(&self) {
        let mut total_queued = 0usize;
        let mut total_shared = 0usize;
        for state in self.listener_state.values() {
            debug_assert!(state.endpoints > 0 || state.queued_accepted > 0);
            if state.endpoints == 0 {
                debug_assert_eq!(state.half_open, 0);
                debug_assert_eq!(state.waiting_accepts, 0);
            }
            total_queued += state.queued_accepted;
            total_shared += state.queued_accepted.saturating_sub(state.waiting_accepts);
        }
        debug_assert_eq!(total_queued, self.accepted.len());
        debug_assert_eq!(total_shared, self.shared_accepted);
    }

    pub(crate) fn has_accepted(&self) -> bool {
        !self.accepted.is_empty()
    }

    fn req_retransmit_at(req: &SynRequest) -> Option<Instant> {
        (req.next_retransmit_at < req.expires_at).then_some(req.next_retransmit_at)
    }

    pub(crate) fn flush_deadlines(&mut self) {
        if self.deadlines_dirty {
            self.recompute_deadlines();
        }
    }

    fn recompute_deadlines(&mut self) {
        self.deadlines_dirty = false;
        if self.requests.is_empty() {
            self.next_expires_at = None;
            self.next_retransmit_at = None;
            return;
        }
        let mut next_expires_at = None;
        let mut next_retransmit_at = None;
        for req in self.requests.values() {
            next_expires_at = earlier_instant(next_expires_at, Some(req.expires_at));
            next_retransmit_at = earlier_instant(next_retransmit_at, Self::req_retransmit_at(req));
        }
        self.next_expires_at = next_expires_at;
        self.next_retransmit_at = next_retransmit_at;
        #[cfg(debug_assertions)]
        self.assert_deadlines_coherent();
    }

    #[cfg(debug_assertions)]
    fn assert_deadlines_coherent(&self) {
        debug_assert_eq!(
            self.listener_state
                .values()
                .map(|s| s.half_open)
                .sum::<usize>(),
            self.requests.len()
        );
        if self.requests.is_empty() {
            debug_assert!(!self.deadlines_dirty);
            debug_assert_eq!(self.next_expires_at, None);
            debug_assert_eq!(self.next_retransmit_at, None);
            return;
        }
        if self.deadlines_dirty {
            return;
        }
        let mut exp = None;
        let mut rt = None;
        for req in self.requests.values() {
            exp = earlier_instant(exp, Some(req.expires_at));
            rt = earlier_instant(rt, Self::req_retransmit_at(req));
        }
        debug_assert_eq!(self.next_expires_at, exp);
        debug_assert_eq!(self.next_retransmit_at, rt);
    }

    pub(crate) fn remove_syn_request(&mut self, local: IpEndpoint, remote: IpEndpoint) {
        if let Some(req) = self.requests.remove(&(local, remote)) {
            self.dec_listener_half_open(req.listener_id, 1);
            if self.requests.is_empty() {
                self.next_expires_at = None;
                self.next_retransmit_at = None;
                self.deadlines_dirty = false;
            } else if !self.deadlines_dirty
                && (self.next_expires_at == Some(req.expires_at)
                    || Self::req_retransmit_at(&req)
                        .is_some_and(|t| self.next_retransmit_at == Some(t)))
            {
                self.deadlines_dirty = true;
            }
        }
        #[cfg(debug_assertions)]
        self.assert_deadlines_coherent();
    }

    pub(crate) fn remove_expired(&mut self, now: Instant) -> bool {
        if !self.next_expires_at.is_some_and(|t| t <= now) {
            self.flush_deadlines();
            return false;
        }
        let mut changed = false;
        let mut next_expires_at = None;
        let mut next_retransmit_at = None;
        let listener_state = &mut self.listener_state;
        self.requests.retain(|_, req| {
            if req.expires_at <= now {
                if let Some(state) = listener_state.get_mut(&req.listener_id) {
                    state.half_open = state.half_open.saturating_sub(1);
                }
                changed = true;
                false
            } else {
                next_expires_at = earlier_instant(next_expires_at, Some(req.expires_at));
                next_retransmit_at =
                    earlier_instant(next_retransmit_at, Self::req_retransmit_at(req));
                true
            }
        });
        self.next_expires_at = next_expires_at;
        self.next_retransmit_at = next_retransmit_at;
        self.deadlines_dirty = false;
        #[cfg(debug_assertions)]
        self.assert_deadlines_coherent();
        changed
    }

    pub(crate) fn has_due_retransmit(&mut self, now: Instant) -> bool {
        if !self.next_retransmit_at.is_some_and(|t| t <= now) {
            return false;
        }
        self.flush_deadlines();
        #[cfg(debug_assertions)]
        self.assert_deadlines_coherent();
        if !self.next_retransmit_at.is_some_and(|t| t <= now) {
            return false;
        }
        if self.next_expires_at.is_none_or(|exp| exp > now) {
            return true;
        }
        self.requests
            .values()
            .any(|req| req.next_retransmit_at <= now && req.expires_at > now)
    }

    pub(crate) fn next_expiry(&self) -> Option<Instant> {
        if self.deadlines_dirty {
            return self.requests.values().map(|req| req.expires_at).min();
        }
        #[cfg(debug_assertions)]
        self.assert_deadlines_coherent();
        self.next_expires_at
    }

    pub(crate) fn next_deadline(&mut self) -> Option<Instant> {
        self.flush_deadlines();
        #[cfg(debug_assertions)]
        self.assert_deadlines_coherent();
        earlier_instant(self.next_retransmit_at, self.next_expires_at)
    }

    fn advance_req_retransmit(req: &mut SynRequest, now: Instant) {
        if req.retransmits == RETRANSMIT_INITIAL_PENDING {
            req.retransmits = 0;
            req.first_sent_at = now;
            req.next_retransmit_at = now.saturating_add(SYN_INITIAL_RTO).min(req.expires_at);
        } else {
            req.retransmits = req
                .retransmits
                .saturating_add(1)
                .min(RETRANSMIT_INITIAL_PENDING - 1);
            let delay = Duration::from_secs(1u64 << req.retransmits.min(4));
            req.next_retransmit_at = now.saturating_add(delay).min(req.expires_at);
        }
    }

    pub(crate) fn take_due_retransmits(&mut self, now: Instant) -> Option<DueRetransmits> {
        if !self.next_retransmit_at.is_some_and(|t| t <= now) {
            self.flush_deadlines();
            return None;
        }
        self.flush_deadlines();
        #[cfg(debug_assertions)]
        self.assert_deadlines_coherent();
        if !self.next_retransmit_at.is_some_and(|t| t <= now) {
            return None;
        }
        self.next_expires_at = None;
        self.next_retransmit_at = None;
        Some(DueRetransmits {
            requests: core::mem::take(&mut self.requests),
            listener_state: core::mem::take(&mut self.listener_state),
            next_expires_at: None,
            next_retransmit_at: None,
        })
    }

    pub(crate) fn restore_due_retransmits(&mut self, batch: DueRetransmits) {
        debug_assert!(self.requests.is_empty() && self.listener_state.is_empty());
        self.requests = batch.requests;
        self.listener_state = batch.listener_state;
        self.next_expires_at = batch.next_expires_at;
        self.next_retransmit_at = batch.next_retransmit_at;
        self.deadlines_dirty = false;
        #[cfg(debug_assertions)]
        {
            self.assert_deadlines_coherent();
            self.assert_accepted_coherent();
        }
    }

    fn dec_listen_port(listen_ports: &mut HashMap<u16, u32>, port: u16) {
        match listen_ports.get_mut(&port) {
            Some(count) if *count > 1 => *count -= 1,
            Some(_) => {
                listen_ports.remove(&port);
            }
            None => debug_assert!(false, "ListenTable missing listen_ports count"),
        }
    }

    fn dec_listener_half_open(&mut self, listener_id: u64, delta: usize) {
        if let Some(state) = self.listener_state.get_mut(&listener_id) {
            state.half_open = state.half_open.saturating_sub(delta);
        }
    }

    fn can_promote(&self, listener_id: u64) -> bool {
        let Some(s) = self.listener_state.get(&listener_id) else {
            return false;
        };
        if s.queued_accepted < s.waiting_accepts {
            return true;
        }
        (s.queued_accepted - s.waiting_accepts) < s.accept_budget
            && self.shared_accepted < self.accept_budget_global
    }

    fn lookup_listener_key(&self, local: IpEndpoint) -> Option<IpListenEndpoint> {
        let exact = IpListenEndpoint {
            addr: Some(local.addr),
            port: local.port,
        };
        if self.listeners.contains_key(&exact) {
            return Some(exact);
        }
        let wild = IpListenEndpoint {
            addr: None,
            port: local.port,
        };
        self.listeners.contains_key(&wild).then_some(wild)
    }

    /// Process a TCP segment against existing `SynRequest`s and registered
    /// listeners. Returns [`ListenIngress::NotMatched`] when neither applies.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn process(
        &mut self,
        local: IpEndpoint,
        remote: IpEndpoint,
        now: Instant,
        can_reply: bool,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
        ip_mtu: usize,
        tsval_generator: Option<TcpTimestampGenerator>,
        iss: impl FnOnce() -> TcpSeqNumber,
        alloc_id: impl FnOnce() -> u64,
        verify_cookie: impl FnOnce() -> Option<TcpCookieRestore>,
        tcp_half_open_total: &mut u64,
        tcp_syn_cookies_rejected: &mut u64,
    ) -> ListenIngress {
        // 1. Existing SynRequest for (local, remote).
        if let Some(expired) = self
            .requests
            .get(&(local, remote))
            .map(|req| req.expires_at <= now)
        {
            if expired {
                self.remove_syn_request(local, remote);
            } else {
                return self.process_syn_request(
                    local,
                    remote,
                    now,
                    can_reply,
                    repr,
                    tsval_generator,
                );
            }
        }

        // 2. Registered listener matching `local` (exact outranks wildcard).
        let Some(listen_key) = self.lookup_listener_key(local) else {
            return ListenIngress::NotMatched;
        };

        // Drop non-unicast source, port 0, or zero MSS silently.
        if !remote.addr.is_unicast() || remote.port == 0 || repr.max_seg_size == Some(0) {
            return ListenIngress::Handled(None);
        }

        // Never reply to RST on a listener.
        if repr.control == TcpControl::Rst {
            return ListenIngress::Handled(None);
        }

        // Bare SYN: admit into SynRequest table if under both caps, else
        // engage SYN cookies on this listener and emit a stateless SYN|ACK.
        if repr.control == TcpControl::Syn && repr.ack_number.is_none() {
            let entry = self.listeners.get_mut(&listen_key).unwrap();
            let listener_id = entry.listener_id;
            let config = entry.config;
            let per_listener = self
                .listener_state
                .get(&listener_id)
                .map_or(0, |s| s.half_open);

            if self.requests.len() < self.max_global
                && per_listener < self.max_per_listener
                && self.requests.try_reserve(1).is_ok()
            {
                let id = alloc_id();
                let local_mss = (ip_mtu.saturating_sub(ip_repr.header_len() + TCP_HEADER_LEN))
                    .min(u16::MAX as usize) as u16;
                let remote_mss = repr
                    .max_seg_size
                    .unwrap_or(DEFAULT_MSS as u16)
                    .max(MIN_REMOTE_MSS);
                let remote_wscale = repr.window_scale.map(|w| w.min(14));
                let local_wscale =
                    remote_wscale.map(|_| win_shift_for_capacity(config.rx_capacity));
                let ts_recent = tsval_generator.and_then(|_| repr.timestamp.map(|ts| ts.tsval));
                let expires_at = now.saturating_add(SYN_REQUEST_TIMEOUT);
                let (retransmits, next_retransmit_at) = if can_reply {
                    (0, now.saturating_add(SYN_INITIAL_RTO).min(expires_at))
                } else {
                    (RETRANSMIT_INITIAL_PENDING, now)
                };
                let req = SynRequest {
                    id,
                    listener_id,
                    local,
                    remote,
                    iss: iss(),
                    irs: repr.seq_number,
                    local_mss,
                    remote_mss,
                    window_len: config.syn_window_len(),
                    local_wscale,
                    remote_wscale,
                    ts_recent,
                    first_sent_at: now,
                    next_retransmit_at,
                    expires_at,
                    challenge_ack_at: Instant::from_micros_const(i64::MIN),
                    hop_limit: config.hop_limit,
                    retransmits,
                    sack_permitted: repr.sack_permitted,
                    listen_wildcard: listen_key.addr.is_none(),
                };
                let reply = can_reply.then(|| req.build_syn_ack(tsval_generator));
                self.next_expires_at = earlier_instant(self.next_expires_at, Some(req.expires_at));
                self.next_retransmit_at =
                    earlier_instant(self.next_retransmit_at, Self::req_retransmit_at(&req));
                let evicted = self.requests.insert((local, remote), req);
                debug_assert!(evicted.is_none());
                if let Some(state) = self.listener_state.get_mut(&listener_id) {
                    state.half_open += 1;
                }
                *tcp_half_open_total = tcp_half_open_total.wrapping_add(1);
                #[cfg(debug_assertions)]
                self.assert_deadlines_coherent();
                return ListenIngress::Handled(reply);
            }

            // Half-open cap reached: engage cookies and emit stateless SYN|ACK.
            entry.cookies_valid_until = Some(now.saturating_add(DRAIN_WINDOW));
            return ListenIngress::SendCookie {
                config: config.syn_cookie_config(),
                hop_limit: config.hop_limit,
            };
        }

        // Unmatched segment carrying ACK: check SYN cookie only when this
        // listener engaged cookies within the drain window (and not on SYN|ACK).
        if repr.ack_number.is_some() {
            if repr.control != TcpControl::Syn {
                let entry = self.listeners.get(&listen_key).unwrap();
                if entry.cookies_valid_until.is_some_and(|until| now <= until) {
                    if let Some(restore) = verify_cookie() {
                        let listener_id = entry.listener_id;
                        let config = entry.config;
                        if !self.can_promote(listener_id) {
                            return ListenIngress::AcceptOverflow {
                                hop_limit: config.hop_limit,
                            };
                        }
                        let id = alloc_id();
                        let local_wscale = restore
                            .peer_wscale
                            .map(|_| win_shift_for_capacity(config.rx_capacity));
                        return ListenIngress::Promote {
                            id,
                            listener_id,
                            from_syn_request: false,
                            params: AcceptedParams {
                                local: restore.local,
                                remote: restore.remote,
                                snd_nxt: restore.snd_nxt,
                                rcv_nxt: restore.rcv_nxt,
                                advertised_win: config.syn_window_len(),
                                local_wscale,
                                remote_mss: restore.remote_mss,
                                remote_window: restore.remote_window,
                                peer_wscale: restore.peer_wscale,
                                peer_sack: restore.peer_sack,
                                peer_tsval: restore.peer_tsval,
                                tsval_generator,
                                initial_rtt_us: None,
                                config,
                            },
                        };
                    }
                    *tcp_syn_cookies_rejected = tcp_syn_cookies_rejected.wrapping_add(1);
                }
            }
            return ListenIngress::UnmatchedAck;
        }

        // Unmatched non-ACK, non-RST, non-SYN (e.g. bare FIN probe) on a
        // listening port: swallow silently (Linux parity).
        ListenIngress::Handled(None)
    }

    fn process_syn_request(
        &mut self,
        local: IpEndpoint,
        remote: IpEndpoint,
        now: Instant,
        can_reply: bool,
        repr: &TcpRepr,
        tsval_generator: Option<TcpTimestampGenerator>,
    ) -> ListenIngress {
        let req = self.requests.get_mut(&(local, remote)).unwrap();
        let rcv_nxt = req.irs + 1;
        let window_end = rcv_nxt + usize::from(req.window_len);

        // RFC 5961 §3: RST at exact RCV.NXT aborts the half-open request;
        // in-window RST draws a rate-limited challenge ACK; out-of-window drops.
        if repr.control == TcpControl::Rst {
            if repr.seq_number == rcv_nxt {
                self.remove_syn_request(local, remote);
                return ListenIngress::Handled(None);
            }
            let in_window = rcv_nxt < repr.seq_number && repr.seq_number < window_end;
            let reply = if in_window {
                req.challenge_ack(now, can_reply, tsval_generator)
            } else {
                None
            };
            return ListenIngress::Handled(reply);
        }

        // Duplicate bare SYN at original IRS: rate-limit SYN|ACK replies to
        // prevent reflection amplification, clear pending initial egress so we
        // do not double-send, and mark retransmitted per Karn's algorithm. Any
        // other SYN draws a rate-limited challenge ACK (RFC 5961 §4).
        if repr.control == TcpControl::Syn {
            if repr.ack_number.is_none() && repr.seq_number == req.irs {
                if !can_reply || now < req.challenge_ack_at {
                    return ListenIngress::Handled(None);
                }
                req.challenge_ack_at = now.saturating_add(CHALLENGE_ACK_INTERVAL);
                let mut recompute = false;
                if req.retransmits == RETRANSMIT_INITIAL_PENDING {
                    req.retransmits = 1;
                    req.next_retransmit_at =
                        now.saturating_add(SYN_INITIAL_RTO).min(req.expires_at);
                    recompute = true;
                } else if req.retransmits == 0 {
                    req.retransmits = 1;
                }
                let reply = req.build_syn_ack(tsval_generator);
                if recompute {
                    self.deadlines_dirty = true;
                }
                return ListenIngress::Handled(Some(reply));
            }
            return ListenIngress::Handled(req.challenge_ack(now, can_reply, tsval_generator));
        }

        let Some(ack_number) = repr.ack_number else {
            return ListenIngress::Handled(None);
        };

        // RFC 9293 §3.10.7.4: unacceptable ACK in SYN-RECEIVED keeps the
        // half-open request alive and routes the RST through tcp_rst_limiter.
        if ack_number != req.iss + 1 {
            return ListenIngress::UnmatchedAck;
        }

        // RFC 7323 §5.3 R1 (PAWS): reject stale timestamps with challenge ACK.
        if let (Some(ts_recent), Some(ts)) = (req.ts_recent, repr.timestamp)
            && (ts.tsval.wrapping_sub(ts_recent) as i32) < 0
        {
            return ListenIngress::Handled(req.challenge_ack(now, can_reply, tsval_generator));
        }

        // Segment sequence acceptability against [rcv_nxt, rcv_nxt + window_len).
        let seg_start = repr.seq_number;
        let seg_end = seg_start + repr.payload.len();
        let acceptable = if seg_start == seg_end {
            if req.window_len == 0 {
                seg_start == rcv_nxt
            } else {
                rcv_nxt <= seg_start && seg_start < window_end
            }
        } else if req.window_len == 0 {
            false
        } else {
            (rcv_nxt <= seg_start && seg_start < window_end)
                || (rcv_nxt < seg_end && seg_end <= window_end)
        };
        if !acceptable {
            let reply = if repr.segment_len() > 0 {
                can_reply.then(|| req.build_ack(tsval_generator))
            } else {
                req.challenge_ack(now, can_reply, tsval_generator)
            };
            return ListenIngress::Handled(reply);
        }

        // Valid completing ACK: enforce unpopped accept budgets before
        // allocating a socket, and otherwise hand promotion parameters back to
        // `process_tcp`. `SynRequest` stays in `self.requests` until floor-ring
        // allocation succeeds so OOM leaves it intact for peer retransmission.
        let listen_ep = req.listen_endpoint();
        let listener_id = req.listener_id;
        let Some(config) = self.listeners.get(&listen_ep).map(|l| l.config) else {
            self.remove_syn_request(local, remote);
            return ListenIngress::Handled(None);
        };
        if !self.can_promote(listener_id) {
            self.remove_syn_request(local, remote);
            return ListenIngress::AcceptOverflow {
                hop_limit: config.hop_limit,
            };
        }
        let req = &self.requests[&(local, remote)];
        let initial_rtt_us = (req.retransmits == 0).then(|| {
            now.total_micros()
                .saturating_sub(req.first_sent_at.total_micros())
                .clamp(0, u32::MAX as i64) as u32
        });
        let params = AcceptedParams {
            local: req.local,
            remote: req.remote,
            snd_nxt: req.iss + 1,
            rcv_nxt,
            advertised_win: req.window_len,
            local_wscale: req.local_wscale,
            remote_mss: req.remote_mss,
            remote_window: repr.window_len,
            peer_wscale: req.remote_wscale,
            peer_sack: req.sack_permitted,
            peer_tsval: req.ts_recent,
            tsval_generator,
            initial_rtt_us,
            config,
        };
        ListenIngress::Promote {
            id: req.id,
            listener_id: req.listener_id,
            from_syn_request: true,
            params,
        }
    }
}
