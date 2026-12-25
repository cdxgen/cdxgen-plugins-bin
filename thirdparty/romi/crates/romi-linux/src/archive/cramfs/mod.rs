//! CramFS, the compressed ROM filesystem of small Linux devices, in both byte
//! orders, as described in the Linux kernel documentation
//! (`Documentation/filesystems/cramfs.rst`) and made by `mkfs.cramfs`. Blocks
//! are zlib streams of 4 KiB. Images of version 2 carry a CRC32 of the whole
//! filesystem, which is checked.

mod inode;
mod superblock;
mod walk;

#[cfg(test)]
mod tests;

use crate::archive::tree::Listing;
use romi_core::{Confidence, Cx, Format, Kind, Magic, Match, Origin, Parser, Result};
use superblock::Superblock;

pub(super) struct Cramfs;

/// The magic in both byte orders, at the start or after a boot block of 512
/// bytes.
const MAGICS: &[Magic] = &[
    magic(b"\x45\x3d\xcd\x28", 0),
    magic(b"\x28\xcd\x3d\x45", 0),
    magic(b"\x45\x3d\xcd\x28", 512),
    magic(b"\x28\xcd\x3d\x45", 512),
];

const fn magic(bytes: &'static [u8], offset: usize) -> Magic {
    Magic {
        bytes,
        offset,
        align: 4,
    }
}

impl Parser for Cramfs {
    fn format(&self) -> Format {
        Format {
            id: "cramfs",
            kind: Kind::Filesystem,
            version: 1,
            description: "CramFS compressed ROM filesystem",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let superblock = Superblock::read(data).ok()?;
        Some(Match::new(Confidence::High, Some(superblock.size())))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let superblock = Superblock::read(&data)?;
        superblock.describe(cx);
        superblock.check(cx, &data);
        let mut listing = Listing::default();
        let walked = walk::walk(cx, &data, &superblock, &mut listing);
        listing.emit(cx, |inode, out| inode.write(&data, superblock.big, out))?;
        walked
    }
}
