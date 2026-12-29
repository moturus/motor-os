use super::SocketHandle;
use crate::{
    socket::PollAt,
    time::{Duration, Instant},
    wire::IpAddress,
};

/// Neighbor dependency.
///
/// This enum tracks whether the socket should be polled based on the neighbor
/// it is going to send packets to.
#[derive(Debug, Default)]
enum NeighborState {
    /// Socket can be polled immediately.
    #[default]
    Active,
    /// Socket should not be polled until either `silent_until` passes or
    /// `neighbor` appears in the neighbor cache.
    Waiting {
        neighbor: IpAddress,
        silent_until: Instant,
        attempts: u8,
    },
    Backoff {
        retry_at: Instant,
    },
}

/// Network socket metadata.
///
/// This includes things that only external (to the socket, that is) code
/// is interested in, but which are more conveniently stored inside the socket
/// itself.
#[derive(Debug, Default)]
pub(crate) struct Meta {
    /// Handle of this socket within its enclosing `SocketSet`.
    /// Mainly useful for debug output.
    pub(crate) handle: SocketHandle,
    /// The socket's demux identity as of its last set-visible transition.
    /// Every path that can change the identity re-derives this (the SocketSet
    /// operations, the interface's process/dispatch loops), which is the
    /// invariant the demux maps are maintained from.
    pub(crate) demux_key: Option<crate::socket::DemuxKey>,
    /// See [NeighborState](struct.NeighborState.html).
    neighbor_state: NeighborState,
    /// The socket's [`PollAt`] as of its last refresh, mirrored into the
    /// set's poll index. Every path that can change what the socket would
    /// transmit refreshes it (the interface's process/egress loops) or
    /// marks the socket stale for the next poll entry (the SocketSet's
    /// mutable accessors) -- the same invariant shape `demux_key` has.
    pub(crate) poll_at_cache: PollAt,
    /// Whether this socket is currently queued in `PollIndex::stale`.
    pub(crate) poll_stale: bool,
}

impl Meta {
    pub(crate) fn poll_at<F>(
        &self,
        socket_poll_at: PollAt,
        maintenance_at: Option<Instant>,
        has_neighbor: F,
        timestamp: Instant,
    ) -> PollAt
    where
        F: Fn(IpAddress) -> bool,
    {
        let egress_at = match self.neighbor_state {
            NeighborState::Active => socket_poll_at,
            NeighborState::Waiting { neighbor, .. } if has_neighbor(neighbor) => socket_poll_at,
            NeighborState::Waiting { silent_until, .. } if timestamp >= silent_until => {
                socket_poll_at
            }
            NeighborState::Waiting { silent_until, .. } => PollAt::Time(silent_until),
            NeighborState::Backoff { retry_at } if timestamp >= retry_at => socket_poll_at,
            NeighborState::Backoff { retry_at } => PollAt::Time(retry_at),
        };
        match maintenance_at {
            Some(at) => egress_at.min(PollAt::Time(at)),
            None => egress_at,
        }
    }

    pub(crate) fn egress_permitted<F>(&mut self, timestamp: Instant, has_neighbor: F) -> bool
    where
        F: Fn(IpAddress) -> bool,
    {
        match self.neighbor_state {
            NeighborState::Active => true,
            NeighborState::Waiting {
                neighbor,
                silent_until,
                ..
            } => {
                if has_neighbor(neighbor) {
                    net_trace!(
                        "{}: neighbor {} discovered, unsilencing",
                        self.handle,
                        neighbor
                    );
                    self.neighbor_state = NeighborState::Active;
                    true
                } else if timestamp >= silent_until {
                    net_trace!(
                        "{}: neighbor {} silence timer expired, rediscovering",
                        self.handle,
                        neighbor
                    );
                    true
                } else {
                    false
                }
            }
            NeighborState::Backoff { retry_at } => {
                if timestamp >= retry_at {
                    self.neighbor_state = NeighborState::Active;
                    true
                } else {
                    false
                }
            }
        }
    }

    pub(crate) fn neighbor_resolution_failed<F>(&self, timestamp: Instant, has_neighbor: F) -> bool
    where
        F: Fn(IpAddress) -> bool,
    {
        matches!(
            self.neighbor_state,
            NeighborState::Waiting {
                neighbor,
                silent_until,
                attempts: 3..
            } if timestamp >= silent_until && !has_neighbor(neighbor)
        )
    }

    pub(crate) fn reset_egress(&mut self) {
        self.neighbor_state = NeighborState::Active;
    }

    pub(crate) fn defer(&mut self, timestamp: Instant, delay: Duration) {
        self.neighbor_state = NeighborState::Backoff {
            retry_at: timestamp + delay,
        };
    }

    pub(crate) fn neighbor_deferred(
        &mut self,
        timestamp: Instant,
        neighbor: IpAddress,
        delay: Duration,
    ) {
        let attempts = match self.neighbor_state {
            NeighborState::Waiting {
                neighbor: pending,
                attempts,
                ..
            } if pending == neighbor => attempts,
            _ => 0,
        };
        self.neighbor_state = NeighborState::Waiting {
            neighbor,
            silent_until: timestamp + delay,
            attempts,
        };
    }

    pub(crate) fn neighbor_hold_down(&mut self, timestamp: Instant, delay: Duration) {
        let NeighborState::Waiting { neighbor, .. } = self.neighbor_state else {
            debug_assert!(false, "neighbor hold-down without a pending neighbor");
            return;
        };
        net_trace!(
            "{}: neighbor {} unresolved, holding discovery until t+{}",
            self.handle,
            neighbor,
            delay
        );
        self.neighbor_state = NeighborState::Waiting {
            neighbor,
            silent_until: timestamp + delay,
            attempts: 0,
        };
    }

    pub(crate) fn neighbor_missing(
        &mut self,
        timestamp: Instant,
        neighbor: IpAddress,
        delay: Duration,
    ) {
        let attempts = match self.neighbor_state {
            NeighborState::Waiting {
                neighbor: pending,
                attempts,
                ..
            } if pending == neighbor => attempts.saturating_add(1),
            _ => 1,
        };
        net_trace!(
            "{}: neighbor {} missing after attempt {}, silencing until t+{}",
            self.handle,
            neighbor,
            attempts,
            delay
        );
        self.neighbor_state = NeighborState::Waiting {
            neighbor,
            silent_until: timestamp + delay,
            attempts,
        };
    }
}
