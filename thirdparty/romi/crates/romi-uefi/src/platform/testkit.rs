//! Helpers for the tests of this module.

use romi_core::testing;
pub(super) use romi_core::testing::Scanned;

pub(super) fn scan(data: impl Into<Vec<u8>>) -> Scanned {
    testing::scan(super::register, data)
}

pub(super) fn torture(image: &[u8]) {
    testing::torture(super::register, image);
}

/// Writes `bytes` at `at`, growing the image when needed.
pub(super) fn put(image: &mut Vec<u8>, at: usize, bytes: &[u8]) {
    if image.len() < at + bytes.len() {
        image.resize(at + bytes.len(), 0);
    }
    image[at..at + bytes.len()].copy_from_slice(bytes);
}

pub(super) fn le16(image: &mut Vec<u8>, at: usize, value: u16) {
    put(image, at, &value.to_le_bytes());
}

pub(super) fn le32(image: &mut Vec<u8>, at: usize, value: u32) {
    put(image, at, &value.to_le_bytes());
}

pub(super) fn le64(image: &mut Vec<u8>, at: usize, value: u64) {
    put(image, at, &value.to_le_bytes());
}
