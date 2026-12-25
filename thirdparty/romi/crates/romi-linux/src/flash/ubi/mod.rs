//! UBI, the volume layer for raw flash, following the UBI design document and
//! documentation at linux-mtd.infradead.org.

mod geometry;
mod layout;
mod scan;
mod volume;

#[cfg(test)]
mod tests;

use layout::{EC_MAGIC, FASTMAP_DATA, FASTMAP_SUPERBLOCK, INTERNAL, LAYOUT_VOLUME};
use romi_core::{Confidence, Cx, Format, Kind, Magic, Match, Origin, Parser, Result};

pub(super) struct Ubi;

const MAGICS: &[Magic] = &[Magic {
    bytes: EC_MAGIC,
    offset: 0,
    align: 4,
}];

impl Parser for Ubi {
    fn format(&self) -> Format {
        Format {
            id: "ubi",
            kind: Kind::Image,
            version: 1,
            description: "UBI volumes on raw flash",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let geometry = geometry::geometry(data)?;
        let size = geometry::extent(data, geometry);
        Some(Match::new(Confidence::High, Some(size as u64)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let geometry = geometry::geometry(&data)
            .ok_or_else(|| romi_core::Error::malformed("no usable erase counter header"))?;
        let blocks = scan::scan(cx, &data, geometry)?;
        cx.attr("eraseBlockSize", geometry.block);
        cx.attr("vidHeaderOffset", geometry.first.vid_offset);
        cx.attr("dataOffset", geometry.first.data_offset);
        cx.attr("imageSequence", geometry.first.image_seq);
        cx.attr("formatVersion", geometry.first.version);
        cx.attr("eraseBlocks", blocks.total);
        cx.attr("maxEraseCount", blocks.erase_count_max);
        for (name, count) in [
            ("erasedBlocks", blocks.erased),
            ("freeBlocks", blocks.free),
            ("badBlocks", blocks.bad),
            ("supersededBlocks", blocks.superseded),
        ] {
            if count > 0 {
                cx.attr(name, count);
            }
        }
        if [FASTMAP_SUPERBLOCK, FASTMAP_DATA]
            .iter()
            .any(|id| blocks.volumes.contains_key(id))
        {
            cx.attr("fastmap", true);
        }
        let others = blocks
            .volumes
            .keys()
            .filter(|id| **id >= INTERNAL)
            .filter(|id| ![LAYOUT_VOLUME, FASTMAP_SUPERBLOCK, FASTMAP_DATA].contains(id))
            .count();
        if others > 0 {
            cx.attr("otherInternalVolumes", others);
        }
        volume::report(cx, &data, geometry, &blocks)
    }
}
