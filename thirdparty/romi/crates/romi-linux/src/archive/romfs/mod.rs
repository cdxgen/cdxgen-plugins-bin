//! RomFS, the minimal read-only filesystem of the Linux kernel, as described
//! in the kernel documentation (`Documentation/filesystems/romfs.rst`). All
//! numbers are big endian and everything is aligned to 16 bytes.
//!
//! RomFS stores no owners and no permissions, only whether a file is
//! executable, so entries have neither `mode` nor `uid`.

mod header;
mod walk;

#[cfg(test)]
mod tests;

use crate::archive::tree::Listing;
use header::Volume;
use romi_core::{Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Result, slice};

pub(super) struct Romfs;

const MAGICS: &[Magic] = &[Magic {
    bytes: header::MAGIC,
    offset: 0,
    align: 16,
}];

impl Parser for Romfs {
    fn format(&self) -> Format {
        Format {
            id: "romfs",
            kind: Kind::Filesystem,
            version: 1,
            description: "RomFS read-only filesystem",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let volume = Volume::read(data).ok()?;
        volume
            .checksum_matches
            .then(|| Match::new(Confidence::High, Some(volume.size)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let volume = Volume::read(&data)?;
        cx.attr_opt(
            "label",
            Some(volume.name.clone()).filter(|name| !name.is_empty()),
        );
        if !volume.checksum_matches {
            cx.diag(Error::new(
                romi_core::Code::ChecksumMismatch,
                "the volume checksum does not match",
            ));
        }
        if volume.size > data.len() as u64 {
            cx.diag(Error::truncated("the filesystem is larger than its data"));
        }
        let mut listing = Listing::default();
        let walked = walk::walk(cx, &data, &volume, &mut listing);
        listing.emit(cx, |span, out| {
            out.write(&slice(&data, span.offset, span.size)?)
        })?;
        walked
    }
}
