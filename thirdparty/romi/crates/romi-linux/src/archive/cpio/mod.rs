//! CPIO archives in the `newc` (`070701`), `crc` (`070702`) and `odc`
//! (`070707`) formats, as described in the Linux kernel documentation
//! (`Documentation/driver-api/early-userspace/buffer-format.rst`) and the
//! `cpio(5)` manual page. Linux initial ramdisks are these archives, often an
//! uncompressed one with microcode followed by a compressed one.
//!
//! Archives that follow each other are listed as one filesystem. Hard links
//! share one file, whose data `newc` stores with the last link only: every
//! link is listed with that data, and the ones that had none name the entry
//! that held it in `contentFrom`. Data after the archives, other than zero
//! padding, becomes a child node that is searched.

mod header;

#[cfg(test)]
mod tests;

use crate::archive::tree::{Item, Listing, describe_tail, device};
use header::{Header, Variant};
use romi_core::Bytes;
use romi_core::{
    Code, Confidence, Cx, EntryKind, Error, Format, Kind, Magic, Match, Origin, Parser, Result,
    slice,
};
use std::collections::HashMap;

/// The name of the entry that ends an archive.
const TRAILER: &[u8] = b"TRAILER!!!";

pub(super) struct Cpio;

const MAGICS: &[Magic] = &[magic(b"070701"), magic(b"070702"), magic(b"070707")];

const fn magic(bytes: &'static [u8]) -> Magic {
    Magic {
        bytes,
        offset: 0,
        align: 4,
    }
}

/// Where the data of a file lies.
#[derive(Debug, Clone, Copy, Default)]
struct Span {
    offset: u64,
    size: u64,
}

/// The files of one archive that share an inode number.
type Inode = (u64, u64, u64);

#[derive(Default)]
struct Links {
    /// The item and the name of the entry that has the data.
    holder: Option<(Span, Vec<u8>)>,
    /// Items that had no data.
    waiting: Vec<usize>,
}

impl Parser for Cpio {
    fn format(&self) -> Format {
        Format {
            id: "cpio",
            kind: Kind::Filesystem,
            version: 1,
            description: "CPIO archive (newc, crc and odc), such as a Linux initial ramdisk",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let header = Header::read(data, 0).ok()?;
        header.name_is_terminated(data)?;
        // The archive owns everything that follows it, so that no name inside
        // it is taken for a second archive. The rest is described as a child.
        Some(Match::new(Confidence::High, Some(data.len() as u64)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let mut walk = Walk::default();
        let walked = walk.run(cx, &data);
        let tail = walk.tail;
        cx.attr("format", walk.variant.map_or("newc", Variant::name));
        cx.attr("archiveCount", walk.archives.max(1));
        walk.resolve_links();
        let listed = walk.listing.emit(cx, |span, out| {
            out.write(&slice(&data, span.offset, span.size)?)
        });
        listed?;
        walked?;
        match tail {
            Some(offset) => describe_tail(cx, offset),
            None => Ok(()),
        }
    }
}

#[derive(Default)]
struct Walk {
    listing: Listing<Span>,
    variant: Option<Variant>,
    archives: u32,
    links: HashMap<Inode, Links>,
    /// Items that take the data of another one: item, data and its name.
    borrowed: Vec<(usize, Span, Vec<u8>)>,
    items: usize,
    /// Where data that is not an archive begins.
    tail: Option<usize>,
}

impl Walk {
    fn run(&mut self, cx: &mut Cx<'_>, data: &Bytes) -> Result<()> {
        let mut position = 0;
        loop {
            cx.tick()?;
            let header = Header::read(data, position)?;
            self.variant.get_or_insert(header.variant);
            let name = header.name(data)?;
            let span = header.data_span();
            if span.0 > data.len() as u64 {
                return Err(Error::truncated("a file name extends past the archive"));
            }
            let next = header.next(data.len() as u64);
            if name == TRAILER {
                self.archives += 1;
                self.links.clear();
                position = next;
                // Zero padding, then perhaps another archive.
                let rest = data.get(position..).unwrap_or_default();
                let Some(zeros) = rest.iter().position(|byte| *byte != 0) else {
                    return Ok(());
                };
                position += zeros;
                if Header::read(data, position).is_err() {
                    self.tail = Some(position);
                    return Ok(());
                }
                continue;
            }
            self.add(cx, data, &header, name)?;
            position = next;
            if position >= data.len() {
                return Err(Error::truncated("the archive has no trailer"));
            }
        }
    }

    fn add(&mut self, cx: &mut Cx<'_>, data: &Bytes, header: &Header, name: &[u8]) -> Result<()> {
        let Some(kind) = EntryKind::from_mode(header.mode) else {
            cx.diag(Error::malformed(format!(
                "an entry has the unknown file type {:o}",
                header.mode & 0o170_000
            )));
            return Ok(());
        };
        let (offset, size) = header.data_span();
        let mut item = Item::new(name.to_vec(), kind);
        item.mode = Some(header.mode);
        item.uid = Some(header.uid);
        item.gid = Some(header.gid);
        match kind {
            EntryKind::File => {
                item.size = size;
                item.content = Some(Span { offset, size });
                if header.variant == Variant::Crc {
                    check(cx, data, name, header, offset, size)?;
                }
            }
            EntryKind::Symlink => {
                let target = slice(data, offset, size)?;
                item.size = size;
                item.target = Some(target.to_vec());
            }
            EntryKind::CharDevice | EntryKind::BlockDevice => {
                item.attributes = device(header.device.0, header.device.1);
            }
            _ => {}
        }
        if header.links > 1 && kind != EntryKind::Directory {
            item.attributes.push(("linkCount", header.links.into()));
        }
        let index = self.items;
        let linked = kind == EntryKind::File && header.links > 1;
        self.listing.push(cx, item)?;
        self.items += 1;
        if linked {
            let links = self.links.entry(header.inode).or_default();
            if size > 0 {
                links.holder = Some((Span { offset, size }, name.to_vec()));
                for waiting in links.waiting.drain(..) {
                    self.borrowed
                        .push((waiting, Span { offset, size }, name.to_vec()));
                }
            } else if let Some((span, holder)) = &links.holder {
                self.borrowed.push((index, *span, holder.clone()));
            } else {
                links.waiting.push(index);
            }
        }
        Ok(())
    }

    fn resolve_links(&mut self) {
        for (index, span, holder) in std::mem::take(&mut self.borrowed) {
            if let Some(item) = self.listing.item_mut(index) {
                item.size = span.size;
                item.content = Some(span);
                let holder = String::from_utf8_lossy(&holder).into_owned();
                item.attributes.push(("contentFrom", holder.into()));
            }
        }
    }
}

/// Compares the sum of the bytes of a file with the one that `crc` stores.
fn check(
    cx: &mut Cx<'_>,
    data: &Bytes,
    name: &[u8],
    header: &Header,
    offset: u64,
    size: u64,
) -> Result<()> {
    let Ok(bytes) = slice(data, offset, size) else {
        return Ok(()); // The entry reports that it is cut short.
    };
    cx.tick()?;
    let sum = bytes
        .iter()
        .fold(0u32, |sum, byte| sum.wrapping_add(u32::from(*byte)));
    if sum != header.check {
        cx.diag(Error::new(
            Code::ChecksumMismatch,
            format!(
                "the checksum of {} does not match",
                String::from_utf8_lossy(name)
            ),
        ));
    }
    Ok(())
}
