//! CPIO archives in the `newc` (`070701`), `crc` (`070702`) and `odc`
//! (`070707`) formats, as described in the Linux kernel documentation
//! (`Documentation/driver-api/early-userspace/buffer-format.rst`) and the
//! `cpio(5)` manual page. Linux initial ramdisks are these archives, often an
//! uncompressed one with microcode followed by a compressed one.
//!
//! Archives that follow each other are listed as one filesystem. Hard links
//! share one file, whose data `newc` stores with the last link only. As in
//! Linux, the last link with data gives the content of all of them, and a
//! link whose own data was missing or different names that entry in
//! `contentFrom`. Data after the archives, other than zero
//! padding, becomes a child node that is searched.

mod header;

#[cfg(test)]
mod tests;

use crate::archive::tree::{Item, Listing, describe_tail, device, target_fits};
use header::{Header, Variant};
use romi_core::Bytes;
use romi_core::{
    Code, Confidence, Cx, EntryKind, Error, Format, Kind, Magic, Match, Origin, Parser, Result,
    lossy, slice,
};
use std::collections::BTreeMap;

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
    /// The last entry that has data: its item, its data and its name.
    holder: Option<(usize, Span, Vec<u8>)>,
    /// Every item of the file, with its own data.
    items: Vec<(usize, Span)>,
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
        walk.resolve_links(cx, &data);
        cx.attr("variant", walk.variant.map_or("newc", Variant::name));
        cx.attr("archiveCount", walk.archives.max(1));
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
    /// The hard links of the archive that is being read.
    links: BTreeMap<Inode, Links>,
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
            let mut name = header.name(data)?;
            // Linux reads a name up to its first NUL.
            if let Some(end) = name.iter().position(|byte| *byte == 0) {
                let (start, rest) = name.split_at(end);
                if rest.iter().any(|byte| *byte != 0) {
                    cx.diag(Error::malformed("a file name holds data after its end"));
                }
                name = start;
            }
            let span = header.data_span();
            if span.0 > data.len() as u64 {
                return Err(Error::truncated("a file name extends past the archive"));
            }
            let next = header.next(data.len() as u64);
            if name == TRAILER {
                self.archives += 1;
                self.resolve_links(cx, data);
                if header.data_span().1 > 0 {
                    cx.diag(Error::malformed("the end of an archive holds data"));
                }
                position = next;
                // Zero padding, then perhaps another archive.
                let rest = data.get(position..).unwrap_or_default();
                let Some(zeros) = rest.iter().position(|byte| *byte != 0) else {
                    return Ok(());
                };
                position += zeros;
                // Linux reads another archive only at a multiple of 4, which
                // `odc` does not ask for. Elsewhere it starts a payload of its
                // own.
                let follows = Header::read(data, position)
                    .is_ok_and(|next| next.variant == Variant::Odc || position.is_multiple_of(4));
                if !follows {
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
                item.size = size;
                if target_fits(cx, size) {
                    item.target = Some(slice(data, offset, size)?.to_vec());
                }
            }
            EntryKind::CharDevice | EntryKind::BlockDevice => {
                item.attributes = device(header.device.0, header.device.1);
            }
            _ => {}
        }
        item.attributes.push(("inode", header.inode.2.into()));
        if header.links > 1 && kind != EntryKind::Directory {
            item.attributes.push(("links", header.links.into()));
        }
        let index = self.items;
        let linked = kind == EntryKind::File && header.links > 1;
        self.listing.push(cx, item)?;
        self.items += 1;
        if linked {
            let links = self.links.entry(header.inode).or_default();
            let span = Span { offset, size };
            links.items.push((index, span));
            if size > 0 {
                links.holder = Some((index, span, name.to_vec()));
            }
        }
        Ok(())
    }

    /// Gives every hard link of one archive the content of its file.
    fn resolve_links(&mut self, cx: &mut Cx<'_>, data: &Bytes) {
        let bytes = |span: Span| slice(data, span.offset, span.size).ok();
        for links in std::mem::take(&mut self.links).into_values() {
            let Some((holder, span, name)) = links.holder else {
                continue;
            };
            let name = lossy(&name);
            for (index, own) in links.items {
                // Each entry's own data is compared once, and only with data
                // of the same size.
                let same = own.size == span.size && bytes(own) == bytes(span);
                if index == holder || same {
                    continue;
                }
                let fits = self.listing.charge(name.len());
                if let Some(item) = self.listing.item_mut(index) {
                    item.size = span.size;
                    item.content = Some(span);
                    if fits {
                        item.attributes.push(("contentFrom", name.as_str().into()));
                    }
                }
                if !fits {
                    cx.diag(Error::new(
                        Code::ItemLimit,
                        "the hard links repeat too much text",
                    ));
                }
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
