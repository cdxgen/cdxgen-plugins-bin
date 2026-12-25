//! Bit fields that C compilers pack into words, and the checksums of images.

/// Splits a word of `total` bits into its first field of `first` bits and the
/// rest. The first field is in the low bits of a little-endian word and in the
/// high bits of a big-endian one.
pub(super) fn split(word: u64, total: u32, first: u32, big: bool) -> (u64, u64) {
    let second = total - first;
    let mask = |bits: u32| (1u64 << bits) - 1;
    if big {
        (word >> second, word & mask(second))
    } else {
        (word & mask(first), (word >> first) & mask(second))
    }
}

/// A reflected CRC32 over `parts`, starting from all ones, without the final
/// inversion. `polynomial` is in its reversed form.
pub(super) fn crc32(polynomial: u32, parts: &[&[u8]]) -> u32 {
    let mut table = [0u32; 256];
    for (value, slot) in (0u32..).zip(table.iter_mut()) {
        *slot = (0..8).fold(value, |crc, _| {
            (crc >> 1) ^ (polynomial & 0u32.wrapping_sub(crc & 1))
        });
    }
    parts
        .iter()
        .flat_map(|part| part.iter())
        .fold(u32::MAX, |crc, byte| {
            let index = usize::from(crc as u8 ^ byte);
            (crc >> 8) ^ table[index]
        })
}

/// The CRC32 polynomial of zlib.
pub(super) const CRC32: u32 = 0xedb8_8320;
/// The Castagnoli polynomial.
pub(super) const CRC32C: u32 = 0x82f6_3b78;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        // The standard check values of both polynomials, which include the
        // final inversion.
        assert_eq!(!crc32(CRC32, &[b"123456789"]), 0xcbf4_3926);
        assert_eq!(!crc32(CRC32C, &[b"1234", b"56789"]), 0xe306_9283);
    }

    #[test]
    fn fields_in_both_orders() {
        assert_eq!(split(0xa123, 16, 4, false), (0x3, 0xa12));
        assert_eq!(split(0xa123, 16, 4, true), (0xa, 0x123));
    }
}
