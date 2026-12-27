//! Per-boot wire IDs. Internal filesystem users keep canonical, unencoded IDs.

use core::arch::x86_64::*;

pub(crate) struct EntryIds {
    pub(crate) keys: Option<AesKeys>,
    // AES_K(0) in AES mode; the nonzero random seed in XOR mode.
    pub(crate) mask: u128,
}

pub(crate) fn aes_available() -> bool {
    // CPUID is available on every x86-64 CPU.
    unsafe { __cpuid(1).ecx & (1 << 25) != 0 }
}

impl EntryIds {
    pub(crate) fn new() -> Self {
        let mut seed = [0; 16];
        moto_rt::fill_random_bytes(&mut seed);
        if aes_available() {
            // This is the only production constructor of AES keys. All later
            // AES calls rely on this check; no AES instructions run otherwise.
            let keys = unsafe { AesKeys::new(seed) };
            let mask = unsafe { keys.encrypt(0) };
            Self {
                keys: Some(keys),
                mask,
            }
        } else {
            while seed == [0; 16] {
                moto_rt::fill_random_bytes(&mut seed);
            }
            log::warn!(
                "AES-NI unavailable: entry IDs use weak XOR obfuscation; hidden IDs can be guessed"
            );
            Self {
                keys: None,
                mask: u128::from_le_bytes(seed),
            }
        }
    }

    pub(crate) fn encode(&self, id: u128) -> u128 {
        match &self.keys {
            // `keys` exists only after checking CPUID.
            Some(keys) => unsafe { keys.encrypt(id) ^ self.mask },
            None => self.xor(id),
        }
    }

    pub(crate) fn decode(&self, id: u128) -> u128 {
        match &self.keys {
            // `keys` exists only after checking CPUID.
            Some(keys) => unsafe { keys.decrypt(id ^ self.mask) },
            None => self.xor(id),
        }
    }

    fn xor(&self, id: u128) -> u128 {
        // Plain XOR swaps 0 and the seed. Fix both to preserve the root ID
        // without making any other ID map to zero.
        if id == 0 || id == self.mask {
            id
        } else {
            id ^ self.mask
        }
    }
}

pub(crate) struct AesKeys {
    enc: [__m128i; 11],
    dec: [__m128i; 11],
}

#[target_feature(enable = "aes")]
fn next_key<const RCON: i32>(mut key: __m128i) -> __m128i {
    let assist = _mm_shuffle_epi32::<0xff>(_mm_aeskeygenassist_si128::<RCON>(key));
    let mut shifted = key;
    for _ in 0..3 {
        shifted = _mm_slli_si128::<4>(shifted);
        key = _mm_xor_si128(key, shifted);
    }
    _mm_xor_si128(key, assist)
}

impl AesKeys {
    #[target_feature(enable = "aes")]
    pub(crate) unsafe fn new(key: [u8; 16]) -> Self {
        // Both types are exactly 16 bytes and accept every bit pattern.
        let mut enc = [unsafe { core::mem::transmute::<[u8; 16], __m128i>(key) }; 11];
        enc[1] = next_key::<0x01>(enc[0]);
        enc[2] = next_key::<0x02>(enc[1]);
        enc[3] = next_key::<0x04>(enc[2]);
        enc[4] = next_key::<0x08>(enc[3]);
        enc[5] = next_key::<0x10>(enc[4]);
        enc[6] = next_key::<0x20>(enc[5]);
        enc[7] = next_key::<0x40>(enc[6]);
        enc[8] = next_key::<0x80>(enc[7]);
        enc[9] = next_key::<0x1b>(enc[8]);
        enc[10] = next_key::<0x36>(enc[9]);
        let mut dec = enc;
        dec.reverse();
        for key in &mut dec[1..10] {
            *key = _mm_aesimc_si128(*key);
        }
        Self { enc, dec }
    }

    #[target_feature(enable = "aes")]
    pub(crate) unsafe fn encrypt(&self, id: u128) -> u128 {
        // AES blocks use the ID's little-endian bytes, including at the output.
        let block = unsafe { core::mem::transmute::<[u8; 16], __m128i>(id.to_le_bytes()) };
        let mut block = _mm_xor_si128(block, self.enc[0]);
        for key in &self.enc[1..10] {
            block = _mm_aesenc_si128(block, *key);
        }
        let block = _mm_aesenclast_si128(block, self.enc[10]);
        u128::from_le_bytes(unsafe { core::mem::transmute::<__m128i, [u8; 16]>(block) })
    }

    #[target_feature(enable = "aes")]
    pub(crate) unsafe fn decrypt(&self, id: u128) -> u128 {
        let block = unsafe { core::mem::transmute::<[u8; 16], __m128i>(id.to_le_bytes()) };
        let mut block = _mm_xor_si128(block, self.dec[0]);
        for key in &self.dec[1..10] {
            block = _mm_aesdec_si128(block, *key);
        }
        let block = _mm_aesdeclast_si128(block, self.dec[10]);
        u128::from_le_bytes(unsafe { core::mem::transmute::<__m128i, [u8; 16]>(block) })
    }
}
