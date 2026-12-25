//! CRC-32 as used by GPT (UEFI specification, "CRC32 calculation") and CRC-32C
//! as used by the ext4 metadata checksums.

const fn table(polynomial: u32) -> [u32; 256] {
    let mut table = [0; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 == 1 {
                value >> 1 ^ polynomial
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

const IEEE: [u32; 256] = table(0xedb8_8320);
const CASTAGNOLI: [u32; 256] = table(0x82f6_3b78);

fn update(table: &[u32; 256], seed: u32, data: &[u8]) -> u32 {
    data.iter().fold(seed, |crc, byte| {
        crc >> 8 ^ table[usize::from(crc as u8 ^ byte)]
    })
}

/// The CRC-32 of GPT, with the usual initial value and final inversion.
pub(super) fn crc32(data: &[u8]) -> u32 {
    !update(&IEEE, !0, data)
}

/// The CRC-32C step of ext4, which has no final inversion. Start with `!0`.
pub(super) fn crc32c(seed: u32, data: &[u8]) -> u32 {
    update(&CASTAGNOLI, seed, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The check values for "123456789" from the CRC catalogue.
    #[test]
    fn check_values() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(!crc32c(!0, b"123456789"), 0xe306_9283);
    }
}
