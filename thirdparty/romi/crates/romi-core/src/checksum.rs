//! CRC-32 in the forms that firmware formats use.

/// The CRC-32 of ISO 3309, as in zlib, UEFI and GPT.
pub fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// One step of CRC-32 without the initial and final inversions. Formats differ
/// in the value they start from.
pub fn crc32_raw(seed: u32, data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new_with_initial(!seed);
    hasher.update(data);
    !hasher.finalize()
}

/// One step of CRC-32C without the initial and final inversions.
pub fn crc32c_raw(seed: u32, data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut index = 0;
        while index < 256 {
            let mut value = index as u32;
            let mut bit = 0;
            while bit < 8 {
                value = value >> 1 ^ (0x82f6_3b78 & (value & 1).wrapping_neg());
                bit += 1;
            }
            table[index] = value;
            index += 1;
        }
        table
    };
    data.iter().fold(seed, |crc, byte| {
        crc >> 8 ^ TABLE[usize::from(crc as u8 ^ byte)]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The check values for "123456789" from the CRC catalogue.
    #[test]
    fn check_values() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(!crc32_raw(!0, b"123456789"), 0xcbf4_3926);
        assert_eq!(!crc32c_raw(!0, b"123456789"), 0xe306_9283);
        // The first bytes of a clean marker written by mkfs.jffs2, whose CRC
        // starts from zero.
        let header = [0x85, 0x19, 0x03, 0x20, 0x0c, 0x00, 0x00, 0x00];
        assert_eq!(crc32_raw(0, &header), 0xe41e_b0b1);
    }
}
