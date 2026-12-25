//! Reads the entries of an archive one after the other.

use super::header::{BLOCK, Header, text};
use super::pax::{MAX_EXTENSION, MAX_GLOBAL_TEXT, Records};
use super::sparse::{self, Content};
use crate::archive::tree::{Item, Listing, capability, device};
use romi_core::{Code, Cx, EntryKind, Error, Result, lossy};
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct Walk {
    pub listing: Listing<Content>,
    pub format: Option<&'static str>,
    /// Where data after the archive begins.
    pub tail: Option<usize>,
    /// Files by name, which hard links refer to.
    files: HashMap<Vec<u8>, Content>,
    global: Records,
}

/// What the entries before the next one say about it.
#[derive(Default)]
struct Pending {
    records: Records,
    name: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
}

/// A name without the trailing slash of a directory and a leading `./`.
fn plain(mut name: &[u8]) -> &[u8] {
    while let Some(rest) = name.strip_prefix(b"./") {
        name = rest;
    }
    while let Some(rest) = name.strip_suffix(b"/") {
        name = rest;
    }
    name
}

impl Walk {
    pub fn run(&mut self, cx: &mut Cx<'_>, data: &[u8]) -> Result<()> {
        let mut position = 0usize;
        let mut pending = None;
        loop {
            cx.tick()?;
            let Some(block) = data.get(position..position.saturating_add(BLOCK)) else {
                return match data.get(position..) {
                    Some([]) | None => Err(Error::truncated("the archive has no end marker")),
                    Some(_) => Err(Error::truncated("a tar header is cut short")),
                };
            };
            if block.iter().all(|b| *b == 0) {
                // The end is two zero blocks, then padding.
                let rest = data.get(position..).unwrap_or_default();
                if let Some(zeros) = rest.iter().position(|b| *b != 0) {
                    self.tail = Some(position + zeros);
                }
                return Ok(());
            }
            let header = Header::read(block)?;
            if !header.checksum_matches() {
                return Err(Error::new(
                    Code::ChecksumMismatch,
                    "a header does not match its checksum",
                ));
            }
            self.format.get_or_insert(header.format());
            position += BLOCK;
            position = self.entry(cx, data, &header, position, &mut pending)?;
        }
    }

    /// Reads one header and its data, and returns the position after them.
    fn entry(
        &mut self,
        cx: &mut Cx<'_>,
        data: &[u8],
        header: &Header<'_>,
        mut position: usize,
        pending: &mut Option<Pending>,
    ) -> Result<usize> {
        let kind = header.kind();
        let extension = matches!(kind, b'x' | b'g' | b'L' | b'K');
        let records = pending.as_ref().map_or(&self.global, |p| &p.records);
        let declared = match records.size {
            Some(size) if !extension => size,
            _ => header.number(124, 12)?,
        };
        // Links and special files have no data, whatever their size says.
        let stored = if matches!(kind, b'1'..=b'6') {
            0
        } else {
            declared
        };
        // A size larger than the archive is cut to it, so that the arithmetic
        // below stays in range and the entry reports that it is cut short.
        let length = usize::try_from(stored)
            .unwrap_or(usize::MAX)
            .min(data.len().saturating_add(1));
        let payload = data
            .get(position..position.saturating_add(length))
            .ok_or_else(|| Error::truncated("an entry extends past the archive"));
        let after = position.saturating_add(length.next_multiple_of(BLOCK));
        if extension {
            if stored > MAX_EXTENSION {
                return Err(Error::new(
                    Code::ItemLimit,
                    "an extended header is too large",
                ));
            }
            let payload = payload?;
            if kind == b'g' {
                self.global.read(payload)?;
                if self.global.text_length() > MAX_GLOBAL_TEXT {
                    return Err(Error::new(
                        Code::ItemLimit,
                        "the global records are too large",
                    ));
                }
                return Ok(after);
            }
            let next = pending.get_or_insert_with(|| Pending {
                records: self.global.clone(),
                ..Pending::default()
            });
            match kind {
                b'x' => next.records.read(payload)?,
                b'L' => next.name = Some(text(payload).to_vec()),
                _ => next.link = Some(text(payload).to_vec()),
            }
            return Ok(after);
        }
        let next = pending.take().unwrap_or_else(|| Pending {
            records: self.global.clone(),
            ..Pending::default()
        });
        let records = next.records;
        let name = records
            .sparse_name
            .clone()
            .or_else(|| records.path.clone())
            .or(next.name)
            .unwrap_or_else(|| header.name());
        let link = records
            .link
            .clone()
            .or(next.link)
            .unwrap_or_else(|| header.link_name().to_vec());
        let mut content = Content::plain(position as u64, stored);
        let mut skip = after;
        let mut unreadable = None;
        if kind == b'S' {
            let after_header = data.get(position..).unwrap_or_default();
            let (map, blocks) = sparse::old_gnu(cx, header, after_header)?;
            position = position.saturating_add(blocks * BLOCK);
            let size = header.number(483, 12)?;
            content = sparse_content(cx, position as u64, size, stored, map);
            skip = position.saturating_add(length.next_multiple_of(BLOCK));
        } else if records.sparse_major == Some(1) && records.sparse_minor == Some(0) {
            let (map, used) = sparse::pax_1_0(cx, payload.clone()?)?;
            let offset = position.saturating_add(used) as u64;
            let left = stored.saturating_sub(used as u64);
            let size = records.sparse_size.unwrap_or(0);
            content = sparse_content(cx, offset, size, left, map);
        } else if records.sparse_major.is_some() || records.sparse_old {
            unreadable = Some("this form of sparse file is not read");
        }
        let entry_kind = match kind {
            0 | b'0' | b'7' | b'S' | b'1' => EntryKind::File,
            b'2' => EntryKind::Symlink,
            b'3' => EntryKind::CharDevice,
            b'4' => EntryKind::BlockDevice,
            b'5' => EntryKind::Directory,
            b'6' => EntryKind::Fifo,
            other => {
                cx.diag(Error::new(
                    Code::SectionUnsupported,
                    format!(
                        "{} has the unknown entry type {other:#04x}",
                        String::from_utf8_lossy(&name)
                    ),
                ));
                return Ok(skip);
            }
        };
        // Old archives mark a directory only by the slash at the end.
        let entry_kind = if entry_kind == EntryKind::File && name.ends_with(b"/") {
            EntryKind::Directory
        } else {
            entry_kind
        };
        let mut item = Item::new(name.clone(), entry_kind);
        item.mode = Some(header.number(100, 8)? as u32);
        let uid = records.uid.map_or_else(|| header.number(108, 8), Ok)?;
        let gid = records.gid.map_or_else(|| header.number(116, 8), Ok)?;
        item.uid = u32::try_from(uid).ok();
        item.gid = u32::try_from(gid).ok();
        match entry_kind {
            EntryKind::File if kind == b'1' => {
                item.attributes.push(("hardLinkTo", lossy(&link).into()));
                match self.files.get(plain(&link)) {
                    Some(target) => {
                        item.size = target.size;
                        item.content = Some(target.clone());
                    }
                    None => {
                        item.missing = Some(Error::malformed(
                            "the link names no file that is earlier in the archive",
                        ));
                    }
                }
            }
            EntryKind::File => {
                if let Some(message) = unreadable {
                    item.missing = Some(Error::new(Code::SectionUnsupported, message));
                } else {
                    item.size = content.size;
                    item.content = Some(content);
                }
            }
            EntryKind::Symlink => {
                item.size = link.len() as u64;
                item.target = Some(link);
            }
            EntryKind::CharDevice | EntryKind::BlockDevice => {
                let major = header.number(329, 8)? as u32;
                let minor = header.number(337, 8)? as u32;
                item.attributes = device(major, minor);
            }
            _ => {}
        }
        if let Some(value) = &records.capability {
            item.attributes.push(capability(value));
        }
        // A hard link names what the last entry of that name holds.
        match &item.content {
            Some(content) => self.files.insert(plain(&name).to_vec(), content.clone()),
            None => self.files.remove(plain(&name)),
        };
        self.listing.push(cx, item)?;
        Ok(skip)
    }
}

/// The content of a sparse file, whose `stored` bytes should all be named by
/// the map.
fn sparse_content(
    cx: &mut Cx<'_>,
    offset: u64,
    size: u64,
    stored: u64,
    map: Vec<(u64, u64)>,
) -> Content {
    let named = map
        .iter()
        .fold(0u64, |sum, (_, length)| sum.saturating_add(*length));
    if named < stored {
        cx.diag(Error::malformed(
            "a sparse file holds data that its map does not name",
        ));
    }
    Content {
        offset,
        size,
        stored,
        map: Some(map.into()),
    }
}
