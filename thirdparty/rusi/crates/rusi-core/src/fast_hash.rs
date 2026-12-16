//! A small non-cryptographic hasher for internal lookup tables.
//!
//! Report identifiers stay SHA-256 hashes from `stable_id`; this hasher is
//! only for maps and sets whose keys never leave the run. It mixes whole
//! words with a multiply-rotate step similar to rustc's FxHash, seeded once
//! per process so crafted identifiers cannot force a collision pattern while
//! every map in one process still agrees on order.

use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

const MULTIPLIER: u64 = 0x517cc1b727220a95;

#[derive(Clone, Copy)]
pub(crate) struct FastBuildHasher {
    seed: u64,
}

impl Default for FastBuildHasher {
    fn default() -> Self {
        static SEED: OnceLock<u64> = OnceLock::new();
        let seed = *SEED.get_or_init(|| {
            let mut state = std::collections::hash_map::RandomState::new().build_hasher();
            state.write_u64(0x9e37_79b9_7f4a_7c15);
            state.finish()
        });
        Self { seed }
    }
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    fn build_hasher(&self) -> FastHasher {
        FastHasher { hash: self.seed }
    }
}

#[derive(Clone)]
pub(crate) struct FastHasher {
    hash: u64,
}

impl FastHasher {
    #[inline]
    fn mix(&mut self, value: u64) {
        self.hash = (self.hash.rotate_left(5) ^ value).wrapping_mul(MULTIPLIER);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, remainder) = bytes.as_chunks::<8>();
        for chunk in chunks {
            self.mix(u64::from_le_bytes(*chunk));
        }
        if !remainder.is_empty() {
            let mut tail = [0u8; 8];
            tail[..remainder.len()].copy_from_slice(remainder);
            self.mix(u64::from_le_bytes(tail));
            self.mix(remainder.len() as u64);
        }
        self.mix(bytes.len() as u64);
    }

    #[inline]
    fn write_u8(&mut self, value: u8) {
        self.mix(u64::from(value));
    }

    #[inline]
    fn write_u16(&mut self, value: u16) {
        self.mix(u64::from(value));
    }

    #[inline]
    fn write_u32(&mut self, value: u32) {
        self.mix(u64::from(value));
    }

    #[inline]
    fn write_u64(&mut self, value: u64) {
        self.mix(value);
    }

    #[inline]
    fn write_usize(&mut self, value: usize) {
        self.mix(value as u64);
    }

    #[inline]
    fn write_i32(&mut self, value: i32) {
        self.mix(value as u64);
    }

    #[inline]
    fn write_i64(&mut self, value: i64) {
        self.mix(value as u64);
    }

    #[inline]
    fn write_isize(&mut self, value: isize) {
        self.mix(value as u64);
    }
}

#[cfg(test)]
mod tests {
    use std::hash::{BuildHasher, Hasher};

    use super::FastBuildHasher;

    #[test]
    fn a_hasher_keeps_its_state_across_writes() {
        let build = FastBuildHasher { seed: 7 };
        let mut split = build.build_hasher();
        split.write(b"hello");
        split.write(b" world");
        let mut whole = build.build_hasher();
        whole.write(b"hello world");
        assert_ne!(split.finish(), whole.finish());

        let mut zeroed = build.build_hasher();
        zeroed.write_u64(0);
        let after_zero = zeroed.finish();
        zeroed.write_u64(1);
        assert_ne!(zeroed.finish(), after_zero);
    }
}
