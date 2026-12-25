//! The two CRC-32 variants that flash formats use. Both use the reflected
//! polynomial 0xEDB88320 and neither inverts the result.

/// The variant of UBI and UBIFS, which starts from all ones.
pub(super) fn crc32_from_ones(data: &[u8]) -> u32 {
    !crc32fast::hash(data)
}

/// The variant of JFFS2, which starts from zero.
pub(super) fn crc32_from_zero(data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new_with_initial(u32::MAX);
    hasher.update(data);
    !hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_crc_of_the_standard_check_string() {
        // CRC-32 of "123456789" is 0xCBF43926 with both inversions.
        assert_eq!(crc32_from_ones(b"123456789"), !0xcbf4_3926);
        // The bytes of a cleanmarker header written by mkfs.jffs2, and its CRC.
        let header = [0x85, 0x19, 0x03, 0x20, 0x0c, 0x00, 0x00, 0x00];
        assert_eq!(crc32_from_zero(&header), 0xe41e_b0b1);
    }
}
