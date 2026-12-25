//! Text forms of the values in reports.

use crate::{Reader, Result};
use std::fmt;

/// Longest text in a report.
pub(crate) const MAX_TEXT: usize = 4096;

/// Shortens text that is longer than a report should repeat.
pub(crate) fn clip(mut text: String) -> String {
    if text.len() > MAX_TEXT {
        text.truncate(text.floor_char_boundary(MAX_TEXT));
        text.push('…');
        text.shrink_to_fit();
    }
    text
}

/// Text up to the first NUL. Bytes that are not UTF-8 become U+FFFD. Very long
/// text is cut.
pub fn lossy(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let end = end.min(MAX_TEXT + 1);
    clip(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

/// UTF-16LE text up to the first NUL. Very long text is cut.
pub fn utf16le(bytes: &[u8]) -> String {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .take(MAX_TEXT + 1);
    let text = char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    clip(text)
}

/// Lower case hexadecimal digits.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A UUID whose fields are big-endian (RFC 9562), as Linux filesystems and
/// Trusted Firmware store them. In lower case, as their tools print them.
pub fn uuid(bytes: &[u8; 16]) -> String {
    let text = hex(bytes);
    [
        &text[..8],
        &text[8..12],
        &text[12..16],
        &text[16..20],
        &text[20..],
    ]
    .join("-")
}

/// A GUID as UEFI stores it: the first three fields are little-endian. In upper
/// case, as the UEFI specification prints them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    pub fn read(reader: &mut Reader<'_>) -> Result<Self> {
        reader.array().map(Guid)
    }

    /// From the fields of the usual notation.
    pub const fn new(a: u32, b: u16, c: u16, d: [u8; 8]) -> Self {
        let a = a.to_le_bytes();
        let b = b.to_le_bytes();
        let c = c.to_le_bytes();
        Guid([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5],
            d[6], d[7],
        ])
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a0, a1, a2, a3, b0, b1, c0, c1, d @ ..] = self.0;
        write!(
            f,
            "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-",
            u32::from_le_bytes([a0, a1, a2, a3]),
            u16::from_le_bytes([b0, b1]),
            u16::from_le_bytes([c0, c1]),
            d[0],
            d[1],
        )?;
        d[2..].iter().try_for_each(|byte| write!(f, "{byte:02X}"))
    }
}

/// Seconds since 1970 as RFC 3339 text in UTC, for years from 0 to 9999.
pub fn rfc3339(seconds: i64) -> Option<String> {
    // Howard Hinnant's algorithm for a date from a day number.
    let day = seconds.div_euclid(86_400);
    let time = seconds.rem_euclid(86_400);
    if !(-719_528..=2_932_896).contains(&day) {
        return None;
    }
    let day = day + 719_468;
    let era = day.div_euclid(146_097);
    let of_era = day.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * of_year + 2) / 153;
    let date = of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    Some(format!(
        "{year:04}-{month:02}-{date:02}T{:02}:{:02}:{:02}Z",
        time / 3600,
        time / 60 % 60,
        time % 60
    ))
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
        assert_eq!(
            Guid(bytes).to_string(),
            "6DCBD5ED-E82D-4C44-BDA1-7194199AD92A"
        );
        assert_eq!(uuid(&bytes), "edd5cb6d-2de8-444c-bda1-7194199ad92a");
    }

    #[test]
    fn times() {
        assert_eq!(rfc3339(0).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(
            rfc3339(951_782_400).as_deref(),
            Some("2000-02-29T00:00:00Z")
        );
        assert_eq!(rfc3339(i64::MAX), None);
    }
}
