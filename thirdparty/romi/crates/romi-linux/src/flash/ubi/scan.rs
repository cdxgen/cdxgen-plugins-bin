//! Reading the headers of every erase block and choosing, for each logical
//! block, the physical block that holds it.

use super::geometry::{Geometry, same_image};
use super::layout::{Header, VolumeId, erase_counter, volume_id};
use crate::flash::crc::crc32_from_ones;
use romi_core::{Code, Cx, Error, Result};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

/// The physical block that holds one logical block.
#[derive(Debug, Clone, Copy)]
pub(super) struct Mapped {
    pub header: VolumeId,
    /// Offset of the block's data area in the image.
    pub data: usize,
    /// Size of the block's data area.
    pub capacity: usize,
}

/// What the blocks of an image hold.
#[derive(Debug, Default)]
pub(super) struct Blocks {
    /// For each volume, its logical blocks.
    pub volumes: BTreeMap<u32, BTreeMap<u32, Mapped>>,
    pub total: u64,
    pub erased: u64,
    /// Blocks with an erase counter but no volume identifier.
    pub free: u64,
    pub bad: u64,
    pub superseded: u64,
    pub erase_count_max: u64,
}

/// The data of a mapped block that is covered by its data size and CRC.
pub(super) fn covered<'a>(data: &'a [u8], block: &Mapped) -> Option<&'a [u8]> {
    let size = usize::try_from(block.header.data_size).ok()?;
    if size > block.capacity {
        return None;
    }
    data.get(block.data..block.data.checked_add(size)?)
}

pub(super) fn crc_matches(data: &[u8], block: &Mapped) -> bool {
    covered(data, block).is_some_and(|data| crc32_from_ones(data) == block.header.data_crc)
}

pub(super) fn scan(cx: &mut Cx<'_>, data: &[u8], geometry: Geometry) -> Result<Blocks> {
    let mut blocks = Blocks::default();
    let vid_offset = geometry.first.vid_offset as usize;
    let data_offset = geometry.first.data_offset as usize;
    for (index, block) in data.chunks(geometry.block).enumerate() {
        cx.tick()?;
        blocks.total += 1;
        let header = match erase_counter(block) {
            Header::Valid(header) => header,
            Header::Erased => {
                blocks.erased += 1;
                continue;
            }
            Header::Damaged => {
                blocks.bad += 1;
                cx.diag(Error::new(
                    Code::ChecksumMismatch,
                    format!("erase block {index} has no valid erase counter header"),
                ));
                continue;
            }
        };
        if !same_image(&header, &geometry.first) {
            blocks.bad += 1;
            cx.diag(Error::malformed(format!(
                "erase block {index} belongs to another UBI image"
            )));
            continue;
        }
        blocks.erase_count_max = blocks.erase_count_max.max(header.erase_count);
        let Some(vid_area) = block.get(vid_offset..) else {
            cx.diag(Error::truncated(format!(
                "erase block {index} is cut short"
            )));
            continue;
        };
        let header = match volume_id(vid_area) {
            Header::Valid(header) => header,
            Header::Erased => {
                blocks.free += 1;
                continue;
            }
            Header::Damaged => {
                blocks.bad += 1;
                cx.diag(Error::new(
                    Code::ChecksumMismatch,
                    format!("erase block {index} has a damaged volume identifier header"),
                ));
                continue;
            }
        };
        let offset = index * geometry.block + data_offset;
        let capacity = (geometry.block - data_offset).saturating_sub(header.data_pad as usize);
        if block.len() < geometry.block {
            cx.diag(Error::truncated(format!(
                "erase block {index} is cut short"
            )));
        }
        let mapped = Mapped {
            header,
            data: offset,
            capacity,
        };
        match blocks
            .volumes
            .entry(header.volume)
            .or_default()
            .entry(header.block)
        {
            Entry::Vacant(entry) => {
                entry.insert(mapped);
            }
            Entry::Occupied(mut entry) => {
                blocks.superseded += 1;
                if newer(data, &mapped, entry.get()) {
                    entry.insert(mapped);
                }
            }
        }
    }
    Ok(blocks)
}

/// Whether `new` replaces `old`. The higher sequence number wins, unless that
/// block was being copied and the copy is incomplete.
fn newer(data: &[u8], new: &Mapped, old: &Mapped) -> bool {
    let (latest, other) = if new.header.sequence > old.header.sequence {
        (new, old)
    } else {
        (old, new)
    };
    let interrupted = latest.header.copy_flag != 0 && !crc_matches(data, latest);
    let winner = if interrupted { other } else { latest };
    std::ptr::eq(winner, new)
}
