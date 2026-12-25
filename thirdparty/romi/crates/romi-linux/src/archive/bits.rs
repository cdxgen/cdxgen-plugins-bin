//! Bit fields that C compilers pack into words.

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_in_both_orders() {
        assert_eq!(split(0xa123, 16, 4, false), (0x3, 0xa12));
        assert_eq!(split(0xa123, 16, 4, true), (0xa, 0x123));
    }
}
