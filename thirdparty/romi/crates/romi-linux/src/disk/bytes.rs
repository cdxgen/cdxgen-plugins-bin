//! Little-endian integers at a fixed offset of a structure.

use romi_core::{Reader, Result};

pub(super) fn u16_at(data: &[u8], offset: usize) -> Result<u16> {
    Reader::at(data, offset)?.u16_le()
}

pub(super) fn u32_at(data: &[u8], offset: usize) -> Result<u32> {
    Reader::at(data, offset)?.u32_le()
}

pub(super) fn u64_at(data: &[u8], offset: usize) -> Result<u64> {
    Reader::at(data, offset)?.u64_le()
}

/// Two 16-bit fields that together hold a 32-bit value.
pub(super) fn split32(high: u16, low: u16) -> u32 {
    u32::from(high) << 16 | u32::from(low)
}
