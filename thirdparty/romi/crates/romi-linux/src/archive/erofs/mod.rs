//! EROFS, the read-only filesystem of Android and of newer Yocto images. The
//! core format and the chunk and extended attribute features follow the
//! on-disk documentation at <https://erofs.docs.kernel.org>. The names and
//! values of compressed inodes follow `erofs_fs.h` of erofs-utils (MIT) and
//! the decoder of the `erofs-rs` crate (MIT or Apache-2.0).
//!
//! Devices other than the image itself, the 48-bit layout and the metabox
//! are not read. A file that cannot be read gets a diagnostic of its own.

mod compressed;
mod data;
mod directory;
mod index;
mod inode;
mod superblock;
mod walk;
mod xattr;

#[cfg(test)]
mod tests;

use crate::archive::output::File;
use crate::archive::tree::Listing;
use crate::holes::Holes;
use romi_core::{Confidence, Cx, Format, Kind, Magic, Match, Origin, Parser, Result};
use superblock::{MAGIC, SUPER_OFFSET, Superblock};

pub(super) struct Erofs;

const MAGICS: &[Magic] = &[Magic {
    bytes: &MAGIC,
    offset: SUPER_OFFSET,
    align: 512,
}];

impl Parser for Erofs {
    fn format(&self) -> Format {
        Format {
            id: "erofs",
            kind: Kind::Filesystem,
            version: 1,
            description: "EROFS read-only filesystem",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let superblock = Superblock::read(data).ok()?;
        let confidence = match superblock.checksum_matches(data) {
            Some(true) => Confidence::High,
            Some(false) => Confidence::Low,
            None => Confidence::Medium,
        };
        let size = superblock.size();
        Some(Match::new(confidence, (size > 0).then_some(size)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let superblock = Superblock::read(&data)?;
        superblock.describe(cx);
        superblock.check(cx, &data)?;
        let mut listing = Listing::default();
        let walked = walk::walk(cx, &data, &superblock, &mut listing);
        let mut reader = data::Reader::new(&data, superblock);
        let mut holes = Holes::new(data.len());
        listing.emit(cx, |inode, out| {
            holes.check_size(inode.size)?;
            let mut out = File {
                out,
                holes: &mut holes,
            };
            reader.write(inode, &mut out)
        })?;
        walked
    }
}
