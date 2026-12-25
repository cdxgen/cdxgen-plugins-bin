//! The header block of 512 bytes, whose numbers are text or, for large
//! values, binary.

use romi_core::{Error, Result};

pub(super) const BLOCK: usize = 512;

pub(super) struct Header<'a> {
    block: &'a [u8],
}

/// A number: octal text, or binary in big-endian order when the top bit of
/// the first byte is set.
pub(super) fn number(field: &[u8]) -> Result<u64> {
    let invalid = || Error::malformed("a header field is not a number");
    match field.first() {
        Some(&first) if first & 0x80 != 0 => {
            if first != 0x80 && first & 0x40 != 0 {
                return Err(invalid()); // A negative value.
            }
            field
                .iter()
                .skip(1)
                .try_fold(u64::from(first & 0x3f), |value, byte| {
                    value
                        .checked_mul(256)
                        .map(|value| value + u64::from(*byte))
                        .ok_or_else(invalid)
                })
        }
        _ => {
            let digits = field
                .iter()
                .skip_while(|b| **b == b' ')
                .take_while(|b| **b != 0 && **b != b' ');
            digits.into_iter().try_fold(0u64, |value, digit| {
                let digit = char::from(*digit).to_digit(8).ok_or_else(invalid)?;
                value
                    .checked_mul(8)
                    .map(|value| value + u64::from(digit))
                    .ok_or_else(invalid)
            })
        }
    }
}

/// Text up to the first NUL.
pub(super) fn text(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    field.get(..end).unwrap_or(field)
}

impl<'a> Header<'a> {
    pub fn read(block: &'a [u8]) -> Result<Self> {
        if block.len() < BLOCK {
            return Err(Error::truncated("a tar header is cut short"));
        }
        Ok(Self { block })
    }

    pub fn field(&self, start: usize, length: usize) -> &'a [u8] {
        self.block.get(start..start + length).unwrap_or_default()
    }

    pub fn number(&self, start: usize, length: usize) -> Result<u64> {
        number(self.field(start, length))
    }

    /// The stored sum of all bytes, with the field itself counted as spaces.
    /// Some old archivers summed the bytes as signed values.
    pub fn checksum_matches(&self) -> bool {
        let Ok(stored) = self.number(148, 8) else {
            return false;
        };
        let bytes = self.block.iter().take(BLOCK).enumerate().map(|(at, byte)| {
            if (148..156).contains(&at) {
                b' '
            } else {
                *byte
            }
        });
        let (unsigned, signed) = bytes.fold((0u64, 0i64), |(unsigned, signed), byte| {
            (unsigned + u64::from(byte), signed + i64::from(byte as i8))
        });
        stored == unsigned || i64::try_from(stored) == Ok(signed)
    }

    pub fn kind(&self) -> u8 {
        self.block.get(156).copied().unwrap_or(0)
    }

    /// The POSIX magic, whose `prefix` field continues the name.
    pub fn posix(&self) -> bool {
        self.field(257, 6) == b"ustar\0"
    }

    pub fn format(&self) -> &'static str {
        match self.field(257, 8) {
            b"ustar  \0" => "gnu",
            magic if magic.starts_with(b"ustar") => "ustar",
            _ => "v7",
        }
    }

    pub fn name(&self) -> Vec<u8> {
        let name = text(self.field(0, 100));
        let prefix = text(self.field(345, 155));
        if self.posix() && !prefix.is_empty() {
            [prefix, b"/", name].concat()
        } else {
            name.to_vec()
        }
    }

    pub fn link_name(&self) -> &'a [u8] {
        text(self.field(157, 100))
    }
}
