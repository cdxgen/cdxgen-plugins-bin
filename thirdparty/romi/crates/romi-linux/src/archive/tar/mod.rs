//! Tar archives in the `ustar`, GNU and PAX forms, following the `tar(5)`
//! manual page and the POSIX description of `pax`. OpenWrt sysupgrade files,
//! OCI layers and Yocto images use them.
//!
//! Inside a filesystem a file is only taken as an archive when its name ends
//! in `.tar`, so that a source tree does not list what its archives hold.
//! Sparse files are read in the old GNU form and in PAX 1.0. Data after the
//! end of the archive, other than zero padding, becomes a child node that is
//! searched.

mod header;
mod pax;
mod sparse;
mod walk;

#[cfg(test)]
mod tests;

use crate::archive::output::File;
use crate::archive::tree::describe_tail;
use crate::holes::Holes;
use header::{BLOCK, Header};
use romi_core::{Confidence, Cx, Format, Kind, Magic, Match, Origin, Parser, Result};

pub(super) struct Tar;

const MAGICS: &[Magic] = &[Magic {
    bytes: b"ustar",
    offset: 257,
    // An archive is only recognized at the start of a payload, because its own
    // members would match anywhere else.
    align: 0,
}];

impl Parser for Tar {
    fn format(&self) -> Format {
        Format {
            id: "tar",
            kind: Kind::Filesystem,
            version: 1,
            description: "tar archive (ustar, GNU and PAX)",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        if let Some(path) = origin.path
            && !path.to_ascii_lowercase().ends_with(".tar")
        {
            return None;
        }
        let header = Header::read(data.get(..BLOCK)?).ok()?;
        header
            .checksum_matches()
            .then(|| Match::new(Confidence::High, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let mut walk = walk::Walk::default();
        let walked = walk.run(cx, &data);
        cx.attr_opt("variant", walk.format);
        let tail = walk.tail;
        let mut holes = Holes::new(data.len());
        walk.listing.emit(cx, |content, out| {
            // Only a sparse file can be larger than the archive.
            holes.check_size(content.size)?;
            let mut out = File {
                out,
                holes: &mut holes,
            };
            content.write(&data, &mut out)
        })?;
        walked?;
        match tail {
            Some(offset) => describe_tail(cx, offset),
            None => Ok(()),
        }
    }
}
