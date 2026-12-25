//! The content of a file: the ranges that its inode nodes wrote, in the order
//! of their versions, and their decompression.

use super::node::{self, Endian, Inode};
use crate::holes::Holes;
use romi_core::{Algo, Code, EntryWriter, Error, Result};
use std::collections::BTreeMap;

/// Largest range that one node may hold uncompressed: the largest page size.
const MAX_RANGE: u32 = 64 << 10;

const NONE: u8 = 0;
const ZERO: u8 = 1;
const RTIME: u8 = 2;
const RUBIN_MIPS: u8 = 3;
const COPY: u8 = 4;
const DYNAMIC_RUBIN: u8 = 5;
const ZLIB: u8 = 6;
const LZO: u8 = 7;
/// The method that OpenWrt added.
const LZMA: u8 = 8;
/// OpenWrt's LZMA stores no stream header. Its literal context and position
/// bits are all zero.
const LZMA_PROPERTIES: u8 = 0;
const LZMA_DICTIONARY: u32 = 0x2000;

/// A range of the file that one node holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Fragment {
    pub end: u64,
    /// Offset of the node in the image.
    pub node: usize,
}

/// The ranges of a file, which do not overlap, by their start.
#[derive(Debug, Default)]
pub(super) struct Fragments(BTreeMap<u64, Fragment>);

impl Fragments {
    /// Removes everything at or after `size`.
    pub fn truncate(&mut self, size: u64) {
        self.0.split_off(&size);
        if let Some(mut last) = self.0.last_entry() {
            let fragment = last.get_mut();
            fragment.end = fragment.end.min(size);
        }
    }

    /// Records that `node` holds `start..end`, over anything written before.
    pub fn write(&mut self, start: u64, end: u64, node: usize) {
        if start >= end {
            return;
        }
        if let Some((&from, &before)) = self.0.range(..start).next_back()
            && before.end > start
        {
            self.0.insert(
                from,
                Fragment {
                    end: start,
                    ..before
                },
            );
            if before.end > end {
                self.0.insert(end, before);
            }
        }
        while let Some((&from, &covered)) = self.0.range(start..end).next() {
            self.0.remove(&from);
            if covered.end > end {
                self.0.insert(end, covered);
            }
        }
        self.0.insert(start, Fragment { end, node });
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, Fragment)> {
        self.0.iter().map(|(start, fragment)| (*start, *fragment))
    }
}

fn expand(node: &Inode<'_>, out: &mut EntryWriter<'_>) -> Result<Vec<u8>> {
    if node.size > MAX_RANGE {
        return Err(Error::malformed("a node holds more than a memory page"));
    }
    let size = u64::from(node.size);
    let content = match node.compression {
        NONE => node.data.to_vec(),
        RTIME => out.decode(Algo::Rtime, node.data, size)?,
        ZLIB => out.decode(Algo::Zlib, node.data, size)?,
        LZO => out.decode(Algo::Lzo, node.data, size)?,
        LZMA => {
            let mut stream = vec![LZMA_PROPERTIES];
            stream.extend(LZMA_DICTIONARY.to_le_bytes());
            stream.extend(size.to_le_bytes());
            stream.extend_from_slice(node.data);
            out.decode(Algo::Lzma, &stream, size)?
        }
        RUBIN_MIPS | COPY | DYNAMIC_RUBIN => {
            return Err(Error::new(
                Code::CompressionUnsupported,
                format!("compression type {} of JFFS2", node.compression),
            ));
        }
        other => {
            return Err(Error::new(
                Code::CompressionUnsupported,
                format!("unknown compression type {other}"),
            ));
        }
    };
    if content.len() != node.size as usize {
        return Err(Error::malformed(
            "a node does not decompress to its stated size",
        ));
    }
    Ok(content)
}

/// Writes a file of `size` bytes from its fragments. Ranges that no node holds
/// are zero.
pub(super) fn write(
    image: &[u8],
    endian: Endian,
    fragments: &Fragments,
    size: u64,
    holes: &mut Holes,
    out: &mut EntryWriter<'_>,
) -> Result<()> {
    // The node last decompressed, with its offset in the file. A node of
    // zeros has no content.
    let mut cached: Option<(usize, u64, Option<Vec<u8>>)> = None;
    for (start, fragment) in fragments.iter() {
        if start >= size {
            break;
        }
        holes.zeros(out, start.saturating_sub(out.size()))?;
        if cached.as_ref().is_none_or(|(at, ..)| *at != fragment.node) {
            let bytes = image
                .get(fragment.node..)
                .ok_or_else(|| Error::truncated("a node is past the end"))?;
            let node = node::inode(bytes, endian)?;
            // A hole may be far longer than a page, and is not expanded.
            let content = match node.compression {
                ZERO => None,
                _ => Some(expand(&node, out)?),
            };
            cached = Some((fragment.node, node.offset.into(), content));
        }
        let Some((_, offset, content)) = &cached else {
            continue;
        };
        let Some(content) = content else {
            holes.zeros(out, fragment.end.min(size).saturating_sub(start))?;
            continue;
        };
        let from = start.saturating_sub(*offset);
        let to = fragment.end.min(size).saturating_sub(*offset);
        let part = usize::try_from(from)
            .ok()
            .zip(usize::try_from(to).ok())
            .and_then(|(from, to)| content.get(from..to))
            .ok_or_else(|| Error::malformed("a range is larger than its node"))?;
        out.write(part)?;
    }
    holes.zeros(out, size.saturating_sub(out.size()))
}
