//! Times as RFC 3339 text.

use crate::trust::der::{GENERALIZED_TIME, UTC_TIME, Value, malformed};
use romi_core::{Reader, Result};

/// A `Time` of a certificate (RFC 5280 section 4.1.2.5).
pub(crate) fn asn1(value: Value<'_>) -> Result<String> {
    let text = value.content;
    let (year, rest) = match value.tag {
        UTC_TIME => {
            let (year, rest) = digits(text, 2)?;
            (if year < 50 { 2000 + year } else { 1900 + year }, rest)
        }
        GENERALIZED_TIME => digits(text, 4)?,
        _ => return Err(malformed("a time was expected")),
    };
    let (month, rest) = digits(rest, 2)?;
    let (day, rest) = digits(rest, 2)?;
    let (hour, rest) = digits(rest, 2)?;
    let (minute, rest) = digits(rest, 2)?;
    let (second, rest) = digits(rest, 2)?;
    if rest != b"Z" {
        return Err(malformed("a time is not given in UTC"));
    }
    format(year, month, day, hour, minute, second)
        .map(|time| format!("{time}Z"))
        .ok_or_else(|| malformed("a time is out of range"))
}

/// An `EFI_TIME` (UEFI specification section 8.3). The result has no zone when
/// the time does not state one. A time of zero means none.
pub(crate) fn efi(data: &[u8; 16]) -> Result<Option<String>> {
    let mut reader = Reader::new(data);
    let year = reader.u16_le()?;
    let [month, day, hour, minute, second] = reader.array()?;
    reader.skip(5_u32)?;
    let zone = i16::from_le_bytes(reader.array()?);
    if data.iter().all(|byte| *byte == 0) {
        return Ok(None);
    }
    let time = format(
        u32::from(year),
        u32::from(month),
        u32::from(day),
        u32::from(hour),
        u32::from(minute),
        u32::from(second),
    );
    Ok(time.and_then(|time| match zone {
        0x07ff => Some(time),
        0 => Some(format!("{time}Z")),
        -1440..=1440 => {
            // The specification defines local time as UTC minus the zone.
            let sign = if zone > 0 { '-' } else { '+' };
            let minutes = zone.unsigned_abs();
            Some(format!(
                "{time}{sign}{:02}:{:02}",
                minutes / 60,
                minutes % 60
            ))
        }
        _ => None,
    }))
}

fn digits(text: &[u8], count: usize) -> Result<(u32, &[u8])> {
    let (head, rest) = text
        .split_at_checked(count)
        .filter(|(head, _)| head.iter().all(u8::is_ascii_digit))
        .ok_or_else(|| malformed("a time is not made of digits"))?;
    let value = head
        .iter()
        .fold(0_u32, |value, byte| value * 10 + u32::from(byte - b'0'));
    Ok((value, rest))
}

fn format(year: u32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Option<String> {
    let valid = (1..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second <= 60;
    valid.then(|| format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"))
}
