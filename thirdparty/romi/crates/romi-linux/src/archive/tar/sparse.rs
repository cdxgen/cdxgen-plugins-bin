//! Sparse files: the archive stores the parts with data and a map of where
//! they belong.

use super::header::{BLOCK, Header, number};
use crate::archive::output::Output;
use romi_core::Bytes;
use romi_core::{Code, Cx, Error, Result, slice};
use std::rc::Rc;

/// Most parts of one file.
const MAX_PARTS: usize = 1 << 16;

/// The data of a file in the archive.
#[derive(Debug, Clone, Default)]
pub(super) struct Content {
    /// Position of the stored data.
    pub offset: u64,
    /// The size of the file.
    pub size: u64,
    /// Bytes of the archive that hold the data of the file.
    pub stored: u64,
    /// Offset and length of each part, for sparse files only.
    /// Shared, because every hard link to a sparse file has the same map.
    pub map: Option<Rc<[(u64, u64)]>>,
}

impl Content {
    pub fn plain(offset: u64, size: u64) -> Self {
        Self {
            offset,
            size,
            stored: size,
            map: None,
        }
    }

    pub fn write(&self, data: &Bytes, out: &mut dyn Output) -> Result<()> {
        let Some(map) = &self.map else {
            return out.write(&slice(data, self.offset, self.size)?);
        };
        let mut position = self.offset;
        let end = self.offset.saturating_add(self.stored);
        let mut written = 0;
        for &(start, length) in map.iter() {
            let (hole, stop) = start
                .checked_sub(written)
                .zip(start.checked_add(length))
                .filter(|(_, stop)| *stop <= self.size)
                .ok_or_else(|| Error::malformed("the sparse map is not in order"))?;
            if length > end.saturating_sub(position) {
                return Err(Error::malformed(
                    "the sparse map names more data than the entry holds",
                ));
            }
            out.zeros(hole)?;
            out.write(&slice(data, position, length)?)?;
            position = position.saturating_add(length);
            written = stop;
        }
        out.zeros(self.size.saturating_sub(written))
    }
}

fn too_many() -> Error {
    Error::new(Code::ItemLimit, "a sparse file has too many parts")
}

fn pair(bytes: &[u8]) -> Result<(u64, u64)> {
    let offset = number(bytes.get(..12).unwrap_or_default())?;
    let length = number(bytes.get(12..24).unwrap_or_default())?;
    Ok((offset, length))
}

/// Adds up to `count` pairs of 24 bytes, which end at the first empty one.
fn pairs(map: &mut Vec<(u64, u64)>, bytes: &[u8], count: usize) -> Result<()> {
    for entry in bytes.as_chunks::<24>().0.iter().take(count) {
        if entry.first() == Some(&0) {
            break;
        }
        map.push(pair(entry)?);
    }
    if map.len() > MAX_PARTS {
        return Err(too_many());
    }
    Ok(())
}

/// The map of the old GNU form: four parts in the header and more in blocks
/// that follow it. Returns the map and the number of those blocks.
pub(super) fn old_gnu(
    cx: &mut Cx<'_>,
    header: &Header<'_>,
    after: &[u8],
) -> Result<(Vec<(u64, u64)>, usize)> {
    let mut map = Vec::new();
    pairs(&mut map, header.field(386, 96), 4)?;
    let mut extended = header.field(482, 1) == [1];
    let mut blocks = 0;
    while extended {
        cx.tick()?;
        let start = blocks * BLOCK;
        let block = after
            .get(start..start + BLOCK)
            .ok_or_else(|| Error::truncated("a sparse map is cut short"))?;
        pairs(&mut map, block.get(..504).unwrap_or_default(), 21)?;
        extended = block.get(504) == Some(&1);
        blocks += 1;
    }
    Ok((map, blocks))
}

/// A decimal number followed by a newline.
fn line(data: &[u8], position: &mut usize) -> Result<u64> {
    let bad = || Error::malformed("a sparse map is damaged");
    let rest = data.get(*position..).ok_or_else(bad)?;
    let end = rest
        .iter()
        .take(32)
        .position(|b| *b == b'\n')
        .ok_or_else(bad)?;
    *position += end + 1;
    std::str::from_utf8(rest.get(..end).ok_or_else(bad)?)
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or_else(bad)
}

/// The map of PAX 1.0, which starts the data and is padded to a block.
/// Returns the map and its length with the padding.
pub(super) fn pax_1_0(cx: &mut Cx<'_>, data: &[u8]) -> Result<(Vec<(u64, u64)>, usize)> {
    let mut position = 0;
    let count = line(data, &mut position)?;
    if count > MAX_PARTS as u64 {
        return Err(too_many());
    }
    let mut map = Vec::new();
    for _ in 0..count {
        cx.tick()?;
        let offset = line(data, &mut position)?;
        map.push((offset, line(data, &mut position)?));
    }
    Ok((map, position.next_multiple_of(BLOCK)))
}
