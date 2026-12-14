/// KVM pvclock conversion shared by the kernel and the runtime.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct TscScale {
    shift: i8,
    mul: u32,
}

impl TscScale {
    pub fn new(mul: u32, shift: i8) -> Option<Self> {
        // A 64-bit input and a 32-bit multiplier leave 32 bits for
        // the left shift in either conversion.
        (mul != 0 && (-32..=32).contains(&shift)).then_some(Self { shift, mul })
    }

    pub fn components(self) -> (u32, i8) {
        (self.mul, self.shift)
    }

    #[inline]
    pub fn ticks_to_nanos(self, ticks: u64) -> u128 {
        // KVM discards low ticks before multiplying for negative shifts.
        // A positive shift can instead reduce the final right shift.
        let (ticks, shift) = if self.shift < 0 {
            (ticks >> -self.shift, 32)
        } else {
            (ticks, 32 - self.shift)
        };
        (ticks as u128 * self.mul as u128) >> shift
    }

    #[inline]
    pub fn nanos_to_ticks(self, nanos: u64) -> u64 {
        if nanos == 0 {
            return 0;
        }
        // Subsecond deadlines fit in a single hardware division.
        let unscaled = if nanos <= u32::MAX as u64 {
            ((nanos << 32) / self.mul as u64) as u128
        } else {
            ((nanos as u128) << 32) / self.mul as u128
        };
        let ticks = if self.shift < 0 {
            unscaled << -self.shift
        } else {
            unscaled >> self.shift
        };
        u64::try_from(ticks).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversion_bounds() {
        assert!(TscScale::new(0, 0).is_none());
        for shift in [i8::MIN, -33, 33, i8::MAX] {
            assert!(TscScale::new(1, shift).is_none());
        }
        let fast = TscScale::new(1, -32).unwrap();
        assert_eq!(fast.nanos_to_ticks(u64::MAX), u64::MAX);
        let slow = TscScale::new(u32::MAX, 32).unwrap();
        assert_eq!(
            slow.ticks_to_nanos(u64::MAX),
            u64::MAX as u128 * u32::MAX as u128
        );

        let half_ghz = TscScale::new(1 << 31, 2).unwrap();
        assert_eq!(half_ghz.nanos_to_ticks(u64::MAX), u64::MAX / 2);
        assert_eq!(half_ghz.ticks_to_nanos(u64::MAX), 2 * u64::MAX as u128);
        let two_ghz = TscScale::new(1 << 31, 0).unwrap();
        assert_eq!(two_ghz.nanos_to_ticks(u64::MAX / 2), u64::MAX - 1);
        assert_eq!(two_ghz.nanos_to_ticks(u64::MAX / 2 + 1), u64::MAX);
    }

    #[test]
    fn conversion_precision() {
        // A 90 MHz pvclock can lose more than 5 ns in a round trip.
        let slow = TscScale::new(2_982_616_178, 4).unwrap();
        assert_eq!(slow.nanos_to_ticks(60_000_000_000), 5_399_999_999);
        assert_eq!(slow.ticks_to_nanos(5_399_999_999), 59_999_999_993);

        for (mul, shift) in [
            (4_100_000_000, -1),
            (2_863_311_531, -1),
            (1 << 31, 0),
            (1_500_000_000, 1),
        ] {
            let scale = TscScale::new(mul, shift).unwrap();
            for ns in [
                0,
                1,
                (1 << 32) - 1,
                1 << 32,
                (1 << 32) + 1,
                60_000_000_000,
                100_000_000_000_000,
            ] {
                let ticks = scale.nanos_to_ticks(ns);
                let back = scale.ticks_to_nanos(ticks);
                assert!(
                    back <= ns as u128 && ns as u128 - back <= 1,
                    "{scale:?} {ns} {back}"
                );
            }
        }
    }
}
