//! Small decoders that several formats of this module share.

/// Formats a GUID stored in the mixed-endian layout of the UEFI specification.
pub(super) fn guid(bytes: &[u8; 16]) -> String {
    let [a0, a1, a2, a3, b0, b1, c0, c1, d @ ..] = *bytes;
    let data1 = u32::from_le_bytes([a0, a1, a2, a3]);
    let data2 = u16::from_le_bytes([b0, b1]);
    let data3 = u16::from_le_bytes([c0, c1]);
    let [d0, d1, rest @ ..] = d;
    let tail: String = rest.iter().map(|byte| format!("{byte:02X}")).collect();
    format!("{data1:08X}-{data2:04X}-{data3:04X}-{d0:02X}{d1:02X}-{tail}")
}

/// Lower case hex digits of `bytes`.
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The value of a binary coded decimal byte, or nothing when a digit is not one.
pub(super) fn bcd(byte: u8) -> Option<u32> {
    let (high, low) = (byte >> 4, byte & 0x0f);
    (high <= 9 && low <= 9).then(|| u32::from(high) * 10 + u32::from(low))
}

/// An ISO 8601 date from binary coded decimal parts, when they name a real day.
pub(super) fn bcd_date(year: u16, month: u8, day: u8) -> Option<String> {
    let [low, high] = year.to_le_bytes();
    let year = bcd(high)? * 100 + bcd(low)?;
    let month = bcd(month)?;
    let day = bcd(day)?;
    let valid =
        (1990..=2099).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day);
    valid.then(|| format!("{year:04}-{month:02}-{day:02}"))
}

/// The sum of the little-endian 32-bit words of `bytes`, with wrap around.
/// Trailing bytes that do not fill a word are left out.
pub(super) fn word_sum(bytes: &[u8]) -> u32 {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .fold(0, |sum, word| sum.wrapping_add(u32::from_le_bytes(*word)))
}

/// Text with the NUL padding and surrounding spaces removed, when every byte
/// before the padding is printable ASCII.
pub(super) fn ascii(bytes: &[u8]) -> Option<&str> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    let text = bytes.get(..end)?;
    if !text.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return None;
    }
    std::str::from_utf8(text).ok().map(str::trim)
}

/// The byte that makes up all of `data`, if it is one that erased flash reads
/// as.
pub(super) fn erased(data: &[u8]) -> Option<u8> {
    let first = *data.first()?;
    (matches!(first, 0 | 0xff) && data.iter().all(|byte| *byte == first)).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_follow_the_mixed_endian_layout() {
        // gEfiFmpCapsuleGuid as written in MdePkg/Include/Guid/FmpCapsule.h.
        let bytes = [
            0xed, 0xd5, 0xcb, 0x6d, 0x2d, 0xe8, 0x44, 0x4c, 0xbd, 0xa1, 0x71, 0x94, 0x19, 0x9a,
            0xd9, 0x2a,
        ];
        assert_eq!(guid(&bytes), "6DCBD5ED-E82D-4C44-BDA1-7194199AD92A");
    }

    #[test]
    fn dates_reject_digits_above_nine() {
        assert_eq!(bcd_date(0x2024, 0x03, 0x15).as_deref(), Some("2024-03-15"));
        assert_eq!(bcd_date(0x202a, 0x03, 0x15), None);
        assert_eq!(bcd_date(0x2024, 0x13, 0x15), None);
    }
}
