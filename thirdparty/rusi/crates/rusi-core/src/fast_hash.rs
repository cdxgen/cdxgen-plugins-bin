//! A small non-cryptographic hasher for internal lookup tables.
//!
//! Report identifiers stay SHA-256 hashes from `stable_id`; this hasher is
//! only for maps and sets whose keys never leave the run. It mixes whole
//! words with a multiply-rotate step similar to rustc's FxHash so string and
//! integer keys cost a few instructions per word.

use std::hash::Hasher;

#[derive(Default, Clone)]
pub(crate) struct FastHasher {
    hash: u64,
}

const SEED: u64 = 0xcbf29ce484222325;
const MULTIPLIER: u64 = 0x517cc1b727220a95;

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

    #[allow(clippy::chunks_exact_to_as_chunks)]
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if self.hash == 0 {
            self.hash = SEED;
        }
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let word = u64::from_ne_bytes(chunk.try_into().expect("chunk has eight bytes"));
            self.mix(word);
        }
        let remainder = chunks.remainder();
        if !remainder.is_empty() {
            let mut tail = [0u8; 8];
            tail[..remainder.len()].copy_from_slice(remainder);
            self.mix(u64::from_ne_bytes(tail) ^ ((remainder.len() as u64) << 56));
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
