//! SipHash-2-4, from Aumasson and Bernstein's "SipHash: a fast short-input
//! PRF" (2012).
//!
//! Used to derive TCP initial sequence numbers from the connection's 4-tuple
//! (RFC 6528), which needs a function a peer cannot invert or extrapolate from
//! the outputs it is allowed to see. [`crate::rand::Rand`] is the opposite: a
//! small linear generator whose whole state follows from a couple of outputs.
//!
//! Specified down to the byte, so the published test vectors below are what
//! makes this implementation checkable rather than merely plausible.

/// SipHash-2-4 under one 128-bit key.
///
/// No `Debug`: the key is a secret whose disclosure hands over every sequence
/// number derived from it, and a derived `Debug` is how secrets reach logs.
pub(crate) struct SipHasher24 {
    k0: u64,
    k1: u64,
}

impl SipHasher24 {
    /// `key` is the reference implementation's sixteen key bytes in its order,
    /// so the published vectors apply to this constructor unchanged.
    pub(crate) const fn new(key: [u8; 16]) -> Self {
        Self {
            k0: key_word(&key, 0),
            k1: key_word(&key, 8),
        }
    }

    /// The 64-bit tag of `msg`.
    pub(crate) fn hash(&self, msg: &[u8]) -> u64 {
        let mut state = State {
            v0: self.k0 ^ 0x736f_6d65_7073_6575,
            v1: self.k1 ^ 0x646f_7261_6e64_6f6d,
            v2: self.k0 ^ 0x6c79_6765_6e65_7261,
            v3: self.k1 ^ 0x7465_6462_7974_6573,
        };

        let (blocks, remainder) = msg.as_chunks::<8>();
        for block in blocks {
            state.absorb(u64::from_le_bytes(*block));
        }

        // The last block is the leftover bytes with the message length in the
        // top one. That length byte is why messages that differ only in
        // trailing zeros -- or in how many bytes an address contributed --
        // cannot collide here.
        state.absorb(word(remainder) | ((msg.len() as u64 & 0xff) << 56));
        state.finish()
    }
}

/// The four words SipRound mixes. The name's "2-4" is the two rounds every
/// message block gets and the four the tag gets.
struct State {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
}

impl State {
    fn round(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13);
        self.v1 ^= self.v0;
        self.v0 = self.v0.rotate_left(32);

        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16);
        self.v3 ^= self.v2;

        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21);
        self.v3 ^= self.v0;

        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17);
        self.v1 ^= self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    fn absorb(&mut self, word: u64) {
        self.v3 ^= word;
        self.round();
        self.round();
        self.v0 ^= word;
    }

    fn finish(mut self) -> u64 {
        self.v2 ^= 0xff;
        for _ in 0..4 {
            self.round();
        }
        self.v0 ^ self.v1 ^ self.v2 ^ self.v3
    }
}

/// The little-endian word eight of `key`'s bytes stand for, from `at`.
const fn key_word(key: &[u8; 16], at: usize) -> u64 {
    u64::from_le_bytes([
        key[at],
        key[at + 1],
        key[at + 2],
        key[at + 3],
        key[at + 4],
        key[at + 5],
        key[at + 6],
        key[at + 7],
    ])
}

/// The little-endian word up to eight bytes stand for. Fewer than eight leaves
/// the high bytes zero, which is what the final block wants.
fn word(bytes: &[u8]) -> u64 {
    let mut word = 0;
    for (i, byte) in bytes.iter().enumerate() {
        word |= (*byte as u64) << (8 * i);
    }
    word
}
