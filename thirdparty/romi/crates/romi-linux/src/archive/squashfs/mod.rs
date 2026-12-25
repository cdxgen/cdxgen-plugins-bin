//! SquashFS 4.0 (little endian) and 3.x (both byte orders). The layout of 4.0
//! follows <https://dr-emann.github.io/squashfs/squashfs.html>. The 3.x
//! layout, which packs some fields into bits, follows the reader of the
//! `backhand` crate (MIT or Apache-2.0) and images made with squashfs-tools
//! 3.3. Vendor magics, 4.0 in big endian and versions before 3 are recognized
//! and reported, but their files are not listed.

mod blocks;
mod content;
mod inode;
mod superblock;
mod tables;
mod walk;

#[cfg(test)]
mod tests;

use crate::archive::output::File;
use crate::archive::tree::Listing;
use crate::holes::Holes;
use romi_core::{Code, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Result};
use superblock::Superblock;

pub(super) struct Squashfs;

const MAGICS: &[Magic] = &[
    magic(b"hsqs"),
    magic(b"sqsh"),
    magic(b"shsq"),
    magic(b"qshs"),
    magic(b"tqsh"),
    magic(b"hsqt"),
    magic(b"sqlz"),
];

const fn magic(bytes: &'static [u8]) -> Magic {
    // Vendor images put the filesystem at any offset after a kernel.
    Magic {
        bytes,
        offset: 0,
        align: 1,
    }
}

impl Parser for Squashfs {
    fn format(&self) -> Format {
        Format {
            id: "squashfs",
            kind: Kind::Filesystem,
            version: 1,
            description: "SquashFS compressed read-only filesystem",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        superblock::probe(data)
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let superblock = Superblock::read(&data)?;
        superblock.describe(cx);
        superblock.check_supported()?;
        if superblock.bytes_used > data.len() as u64 {
            cx.diag(Error::new(
                Code::Truncated,
                "the filesystem is larger than the data that holds it",
            ));
        }
        let mut listing = Listing::default();
        let walked = walk::walk(cx, &data, &superblock, &mut listing);
        let mut reader = content::Reader::new(&data, &superblock);
        let mut holes = Holes::new(data.len());
        listing.emit(cx, |file, out| {
            holes.check_size(file.size)?;
            let mut out = File {
                out,
                holes: &mut holes,
            };
            reader.write(file, &mut out)
        })?;
        walked
    }
}
