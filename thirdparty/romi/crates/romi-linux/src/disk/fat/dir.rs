//! Directory entries, and the long names that precede them.

use crate::disk::bytes::{u16_at, u32_at};
use romi_core::Result;

const SIZE: usize = 32;
const END: u8 = 0;
const DELETED: u8 = 0xe5;
/// Stored in place of a first byte that is really 0xE5.
const ESCAPED: u8 = 0x05;
const LONG_NAME: u8 = 0x0f;
/// The ordinal of the last piece of a long name has this bit.
const LAST_PIECE: u8 = 0x40;
/// A long name has at most 255 characters, in pieces of 13.
const MAX_PIECES: u8 = 20;
const LOWER_BASE: u8 = 0x08;
const LOWER_EXTENSION: u8 = 0x10;

pub(super) mod attribute {
    pub const READ_ONLY: u8 = 0x01;
    pub const HIDDEN: u8 = 0x02;
    pub const SYSTEM: u8 = 0x04;
    pub const VOLUME_LABEL: u8 = 0x08;
    pub const DIRECTORY: u8 = 0x10;
    pub const ARCHIVE: u8 = 0x20;
}

#[derive(Debug, Clone)]
pub(super) struct Record {
    pub name: String,
    pub attributes: u8,
    pub cluster: u32,
    pub size: u32,
}

/// Collects the pieces of a long name, which come last first.
#[derive(Default)]
struct LongName {
    units: Vec<[u16; 13]>,
    next: u8,
    checksum: u8,
    /// A piece did not follow the one before it.
    broken: bool,
}

impl LongName {
    fn push(&mut self, raw: &[u8]) -> Result<()> {
        let ordinal = raw.first().copied().unwrap_or_default();
        let number = ordinal & !LAST_PIECE;
        let checksum = raw.get(13).copied().unwrap_or_default();
        if ordinal & LAST_PIECE != 0 && (1..=MAX_PIECES).contains(&number) {
            self.units.clear();
            self.broken = false;
            self.checksum = checksum;
        } else if number != self.next || number == 0 || checksum != self.checksum {
            self.units.clear();
            self.broken = true;
            return Ok(());
        }
        self.next = number - 1;
        let mut units = [0; 13];
        let offsets = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (unit, offset) in units.iter_mut().zip(offsets) {
            *unit = u16_at(raw, offset)?;
        }
        self.units.push(units);
        Ok(())
    }

    /// The name, if the pieces are complete and belong to `short`.
    fn take(&mut self, short: &[u8]) -> (Option<String>, bool) {
        let pieces = std::mem::take(self);
        if pieces.units.is_empty() {
            return (None, pieces.broken);
        }
        let sum = short
            .iter()
            .fold(0_u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte));
        if pieces.next != 0 || sum != pieces.checksum {
            return (None, true);
        }
        let units = pieces.units.iter().rev().flatten().copied();
        let name = char::decode_utf16(units.take_while(|unit| *unit != 0))
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect::<String>();
        (Some(name).filter(|name| !name.is_empty()), false)
    }
}

/// What a directory holds besides the entries that are listed.
#[derive(Debug, Default)]
pub(super) struct Contents {
    pub records: Vec<Record>,
    pub label: Option<String>,
    /// Long names whose checksum or order did not fit their entry.
    pub broken_names: u64,
    /// Whether the end marker was found.
    pub ended: bool,
}

/// Reads the entries of a part of a directory. `state` carries a long name
/// over to the next part.
pub(super) struct Decoder {
    /// Whether cluster numbers have a high word, which only FAT32 gives them.
    wide: bool,
    long: LongName,
    pub contents: Contents,
}

impl Decoder {
    pub fn new(wide: bool) -> Self {
        Self {
            wide,
            long: LongName::default(),
            contents: Contents::default(),
        }
    }

    pub fn read(&mut self, part: &[u8]) -> Result<()> {
        for raw in part.as_chunks::<SIZE>().0 {
            if self.contents.ended {
                return Ok(());
            }
            self.entry(raw)?;
        }
        Ok(())
    }

    fn entry(&mut self, raw: &[u8; SIZE]) -> Result<()> {
        let attributes = raw[11];
        match raw[0] {
            END => {
                self.contents.ended = true;
                return Ok(());
            }
            DELETED => {
                self.long = LongName::default();
                return Ok(());
            }
            _ => {}
        }
        if attributes & 0x3f == LONG_NAME {
            return self.long.push(raw);
        }
        let (long, broken) = self.long.take(&raw[..11]);
        self.contents.broken_names += u64::from(broken);
        if attributes & attribute::VOLUME_LABEL != 0 {
            let label = ascii(&raw[..11]);
            let label = label.trim_end();
            if !label.is_empty() {
                self.contents.label = Some(label.to_owned());
            }
            return Ok(());
        }
        let name = long.unwrap_or_else(|| short_name(raw));
        if name == "." || name == ".." {
            return Ok(());
        }
        let high = if self.wide { u16_at(raw, 20)? } else { 0 };
        let cluster = u32::from(high) << 16 | u32::from(u16_at(raw, 26)?);
        self.contents.records.push(Record {
            name,
            attributes,
            cluster,
            size: u32_at(raw, 28)?,
        });
        Ok(())
    }
}

/// Text in an unknown code page, of which only ASCII is certain.
fn ascii(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| match byte {
            0x20..=0x7e => char::from(*byte),
            _ => char::REPLACEMENT_CHARACTER,
        })
        .collect()
}

/// The 8.3 name, with the case flags that Windows keeps in byte 12.
fn short_name(raw: &[u8; SIZE]) -> String {
    let mut base = [0; 8];
    base.copy_from_slice(&raw[..8]);
    if base[0] == ESCAPED {
        base[0] = DELETED;
    }
    let case = raw[12];
    let part = |bytes: &[u8], lower: bool| {
        let text = ascii(bytes);
        let text = text.trim_end_matches(' ');
        if lower {
            text.to_ascii_lowercase()
        } else {
            text.to_owned()
        }
    };
    let mut name = part(&base, case & LOWER_BASE != 0);
    let extension = part(&raw[8..11], case & LOWER_EXTENSION != 0);
    if !extension.is_empty() {
        name.push('.');
        name.push_str(&extension);
    }
    name
}
