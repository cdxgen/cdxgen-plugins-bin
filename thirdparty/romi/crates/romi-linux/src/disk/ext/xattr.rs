//! Extended attributes, in the inode body and in their own block ("Extended
//! Attributes" in the documentation).

use crate::disk::bytes::{u16_at, u32_at};
use romi_core::{Error, Result};

const MAGIC: u32 = 0xea02_0000;
/// The header of an attribute block.
const BLOCK_HEADER: usize = 32;

pub(super) const SECURITY: u8 = 6;
pub(super) const SYSTEM: u8 = 7;

#[derive(Debug, Clone, Copy)]
pub(super) struct Attribute<'a> {
    index: u8,
    name: &'a [u8],
    pub value: &'a [u8],
}

impl Attribute<'_> {
    pub fn is(&self, index: u8, name: &[u8]) -> bool {
        self.index == index && self.name == name
    }
}

pub(super) fn in_body(body: &[u8]) -> Result<Vec<Attribute<'_>>> {
    match u32_at(body, 0) {
        // Values are counted from the first entry.
        Ok(MAGIC) => entries(body.get(4..).unwrap_or_default(), 0),
        _ => Ok(Vec::new()),
    }
}

pub(super) fn in_block(block: &[u8]) -> Result<Vec<Attribute<'_>>> {
    if u32_at(block, 0)? != MAGIC {
        return Err(Error::malformed("an attribute block has no header"));
    }
    entries(block, BLOCK_HEADER)
}

/// The entries from `start` of `area`, whose value offsets count from the start
/// of `area`.
fn entries(area: &[u8], start: usize) -> Result<Vec<Attribute<'_>>> {
    let mut out = Vec::new();
    let mut at = start;
    loop {
        let Some(head) = area.get(at..at + 4) else {
            return Ok(out);
        };
        if head.iter().all(|byte| *byte == 0) {
            return Ok(out);
        }
        let entry = area
            .get(at..at + 16)
            .ok_or_else(|| Error::malformed("an attribute entry is cut short"))?;
        let name_length = usize::from(entry.first().copied().unwrap_or_default());
        let index = entry.get(1).copied().unwrap_or_default();
        let value_offset = usize::from(u16_at(entry, 2)?);
        let value_size = u32_at(entry, 8)? as usize;
        let name = area
            .get(at + 16..at + 16 + name_length)
            .ok_or_else(|| Error::malformed("an attribute name is cut short"))?;
        // A value kept in an inode of its own has no offset here.
        let value = if u32_at(entry, 4)? == 0 {
            value_offset
                .checked_add(value_size)
                .and_then(|end| area.get(value_offset..end))
                .ok_or_else(|| Error::malformed("an attribute value is out of place"))?
        } else {
            &[]
        };
        out.push(Attribute { index, name, value });
        at += (16 + name_length).next_multiple_of(4);
    }
}
