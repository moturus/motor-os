//! A token bucket for the answers this interface sends with no socket behind
//! them -- ICMP errors, the no-listener reset, and the cookie SYN|ACK. Each is
//! one reply per unsolicited packet, so a peer spraying packets with spoofed
//! source addresses would otherwise turn this machine into a reflector aimed
//! at whoever those addresses name. Independent buckets bound each reply
//! kind's reflected rate; what one refuses is simply not answered.

use crate::time::Instant;

/// What one reply costs, in the micro-tokens the bucket holds. One token per
/// microsecond of refill keeps the arithmetic exact: a rate that does not
/// divide the poll cadence loses nothing to rounding, however the polls land.
const COST: u64 = 1_000_000;

/// Refill credited for one gap between replies is capped at one second --
/// the full bucket -- so idle time cannot overbank and the product below
/// cannot overflow.
const MAX_ELAPSED_MICROS: i64 = 1_000_000;

pub(super) struct TokenBucket {
    /// Replies per second; zero means unlimited.
    rate: u32,
    /// Micro-tokens on hand, at most one second's worth (`rate * COST`).
    tokens: u64,
    /// When the tokens were last brought current.
    refilled: Instant,
}

impl TokenBucket {
    /// A bucket allowing `rate` replies per second, with bursts up to one
    /// second's worth, starting full. Zero never limits.
    pub(super) fn new(rate: u32, now: Instant) -> Self {
        Self {
            rate,
            tokens: rate as u64 * COST,
            refilled: now,
        }
    }

    /// Whether a reply may go out at `now`; `true` spends the token.
    pub(super) fn try_take(&mut self, now: Instant) -> bool {
        self.try_take_above_reserve(now, 0)
    }

    /// Spend a token without dipping into `reserve` whole tokens. This lets
    /// trusted work retain a small floor inside one aggregate rate limit.
    pub(super) fn try_take_above_reserve(&mut self, now: Instant, reserve: u32) -> bool {
        if self.rate == 0 {
            return true;
        }

        // A clock that steps backward credits nothing and keeps the refill
        // point where it was, so the retreat cannot bank credit either way.
        let elapsed = now.total_micros() - self.refilled.total_micros();
        if elapsed > 0 {
            let credit = elapsed.min(MAX_ELAPSED_MICROS) as u64 * self.rate as u64;
            let capacity = self.rate as u64 * COST;
            self.tokens = capacity.min(self.tokens + credit);
            self.refilled = now;
        }

        let floor = reserve.min(self.rate) as u64 * COST;
        if self.tokens >= floor + COST {
            self.tokens -= COST;
            true
        } else {
            false
        }
    }
}
