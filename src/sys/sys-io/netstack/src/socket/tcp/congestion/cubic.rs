use crate::time::Instant;

// Constants for the Cubic congestion control algorithm.
// See RFC 8312.
const BETA_CUBIC: f64 = 0.7;
const C: f64 = 0.4;

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(in crate::socket::tcp) struct Cubic {
    cwnd: usize,     // Congestion window
    min_cwnd: usize, // The minimum size of congestion window
    w_max: usize,    // Window size just before congestion
    /// RFC 8312's K: how long the curve takes to climb back to `w_max`. Cached
    /// because only a congestion event moves `w_max`, while `pre_transmit` runs
    /// on every dispatch -- recomputing a Newton-Raphson cube root there is what
    /// made an update floor necessary in the first place.
    k: f64,
    /// RFC 8312 section 4.2's TCP-friendly region: the window Reno would have
    /// reached by now. Cubic must not be slower than Reno, and on a short-RTT
    /// path the curve alone is far slower, so the window is the larger of the
    /// two.
    w_est: usize,
    recovery_start: Option<Instant>,
    rwnd: usize, // Remote window
    ssthresh: usize,
}

impl Cubic {
    pub(in crate::socket::tcp) fn new() -> Cubic {
        Cubic {
            cwnd: 1024 * 2,
            min_cwnd: 1024 * 2,
            w_max: 1024 * 2,
            k: 0.0,
            w_est: 1024 * 2,
            recovery_start: None,
            rwnd: 64 * 1024,
            ssthresh: usize::MAX,
        }
    }

    /// Record the common CUBIC epoch state for either loss signal. The caller
    /// selects fast recovery or an RTO slow-start restart afterward.
    fn on_congestion(&mut self, now: Instant) {
        self.w_max = self.cwnd;
        // RFC 8312 section 4.7: ssthresh = cwnd * beta. Halving (Reno's
        // formula) put the avoidance boundary below the window the epoch
        // restarts from, so every epoch re-entered its curve from a
        // needlessly deep slow-start exit.
        self.ssthresh = ((self.cwnd as f64) * BETA_CUBIC) as usize;
        self.k = cube_root(((self.w_max as f64) * (1.0 - BETA_CUBIC)) / C).unwrap_or(0.0);
        // Fast recovery restarts both regions from the reduced window. An RTO
        // overrides this estimate with one MSS below.
        self.w_est = ((self.w_max as f64) * BETA_CUBIC) as usize;
        self.recovery_start = Some(now);
    }
}

impl Cubic {
    pub(in crate::socket::tcp) fn window(&self) -> usize {
        self.cwnd
    }

    pub(in crate::socket::tcp) fn on_retransmission_timeout(&mut self, now: Instant) {
        self.on_congestion(now);
        // RFC 5681 section 3.1: after an RTO, restart with one segment and
        // slow-start back to the congestion threshold.
        self.cwnd = self.min_cwnd;
        self.w_est = self.min_cwnd;
    }

    pub(in crate::socket::tcp) fn on_duplicate_ack(&mut self, now: Instant) {
        self.on_congestion(now);
    }

    pub(in crate::socket::tcp) fn set_remote_window(&mut self, remote_window: usize) {
        if self.rwnd < remote_window {
            self.rwnd = remote_window;
        }
    }

    pub(in crate::socket::tcp) fn on_ack(
        &mut self,
        _now: Instant,
        len: usize,
        _rtt: &crate::socket::tcp::RttEstimator,
    ) {
        if self.cwnd < self.ssthresh {
            // Slow start; both regions are just the window itself here.
            self.cwnd = self
                .cwnd
                .saturating_add(len)
                .min(self.rwnd)
                .max(self.min_cwnd);
            self.w_est = self.cwnd;
        } else {
            // Congestion avoidance, Reno's half of it: one MSS per window of
            // data acknowledged. `pre_transmit` takes whichever of this and the
            // cubic curve is larger, which is what keeps Cubic from being the
            // slower of the two on a short-RTT path.
            let w_est = self.w_est.max(self.min_cwnd).max(1);
            self.w_est = w_est
                .saturating_add(self.min_cwnd.saturating_mul(len) / w_est)
                .min(self.rwnd);
        }
    }

    pub(in crate::socket::tcp) fn pre_transmit(&mut self, now: Instant) {
        let Some(recovery_start) = self.recovery_start else {
            self.recovery_start = Some(now);
            return;
        };

        // Slow start belongs to `on_ack`; the curve only describes recovery.
        if self.cwnd < self.ssthresh {
            return;
        }

        // Elapsed time since the start of the recovery epoch. Microseconds, not
        // milliseconds: a round trip on this class of link is tens of
        // microseconds, so millisecond time quantises the curve into steps
        // thousands of RTTs wide.
        let t = now
            .total_micros()
            .saturating_sub(recovery_start.total_micros());
        if t < 0 {
            return;
        }

        // w_cubic = C(t - K)^3 + w_max, with t in seconds. K is cached, so this
        // is a handful of multiplies and runs as often as we transmit.
        let s = (t as f64) / 1_000_000.0 - self.k;
        let w_cubic = C * s * s * s + self.w_max as f64;
        // Float-to-int casts saturate, so a negative or enormous curve lands on
        // the bounds below rather than wrapping.
        let w_cubic = w_cubic as usize;

        self.cwnd = w_cubic.max(self.w_est).max(self.min_cwnd).min(self.rwnd);
    }

    pub(in crate::socket::tcp) fn set_mss(&mut self, mss: usize) {
        self.min_cwnd = mss;
        // The peer's MSS becomes known exactly once, in the handshake, which is
        // also the only moment an *initial* window means anything: nothing has
        // been sent or acknowledged yet, so `cwnd` is still the constructor's
        // placeholder and this is not overwriting anything earned. Assigning
        // rather than taking the larger of the two is deliberate: for a small
        // enough MSS the placeholder is the bigger number, and keeping it there
        // would be a window of many segments on a link whose segments are tiny.
        self.cwnd = super::initial_window(mss);
        // The constructor starts all three equal, so keep them that way. Only
        // `w_est` has to be: slow start's `on_ack` holds it equal to `cwnd`, and
        // leaving it behind would put the TCP-friendly floor below the window it
        // is meant to track. `w_max` is a congestion event's memory and is
        // rewritten before it is ever read, so it follows for consistency alone.
        self.w_est = self.cwnd;
        self.w_max = self.cwnd;
    }
}

#[inline]
fn abs(a: f64) -> f64 {
    if a < 0.0 { -a } else { a }
}

/// Calculate cube root by using the Newton-Raphson method.
fn cube_root(a: f64) -> Option<f64> {
    if a <= 0.0 {
        return None;
    }

    let init = if a < 1_000.0 {
        8.879040017426005 // cube_root(700.0)
    } else if a < 1_000_000.0 {
        88.79040017426004 // cube_root(700_000.0)
    } else if a < 1_000_000_000.0 {
        887.9040017426004 // cube_root(700_000_000.0)
    } else if a < 1_000_000_000_000.0 {
        8879.040017426003 // cube_root(700_000_000_000.0)
    } else if a < 1_000_000_000_000_000.0 {
        88790.40017426001 // cube_root(700_000_000_000.0)
    } else {
        887904.0017426 // cube_root(700_000_000_000_000.0)
    };

    // The seed is chosen per magnitude, so this converges in a few steps. The
    // tolerance is relative: the absolute, per-decade one it replaces -- 5.0 on
    // a root near 90 -- left K about 0.16% high, which starts the curve *below*
    // `w_max * beta`, and so below the TCP-friendly window it is supposed to
    // meet exactly at t = 0. K is computed once per congestion epoch rather than
    // once per transmit now, so converging properly is affordable.
    let mut x = init;
    for _ in 0..64 {
        let next_x = (2.0 * x + a / (x * x)) / 3.0;
        if abs(next_x - x) <= 1e-12 * abs(next_x) {
            return Some(next_x);
        }
        x = next_x;
    }
    Some(x)
}
