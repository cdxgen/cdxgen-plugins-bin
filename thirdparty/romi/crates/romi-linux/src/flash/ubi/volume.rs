//! The volume table and the content of each volume.

use super::geometry::Geometry;
use super::layout::{INTERNAL, LAYOUT_VOLUME, MAX_VOLUMES, RECORD, Record, record};
use super::scan::{Blocks, Mapped, covered, crc_matches};
use romi_core::{Child, Code, Cx, Error, Kind, Mode, Result};
use std::collections::{BTreeMap, BTreeSet};

const DYNAMIC: u8 = 1;
const STATIC: u8 = 2;
/// The volume grows to fill the free blocks when it is first attached.
const AUTORESIZE: u8 = 1;

/// Reads the volume table from its two copies. A record that is damaged in one
/// copy is taken from the other.
fn table(cx: &mut Cx<'_>, data: &[u8], blocks: &Blocks) -> Result<BTreeMap<u32, Record>> {
    let mut volumes = BTreeMap::new();
    let Some(layout) = blocks.volumes.get(&LAYOUT_VOLUME) else {
        cx.diag(Error::malformed("the volume table is missing"));
        return Ok(volumes);
    };
    let copies: Vec<&[u8]> = (0..2)
        .filter_map(|block| layout.get(&block))
        .filter_map(|block: &Mapped| data.get(block.data..block.data.checked_add(block.capacity)?))
        .collect();
    let mut differ = false;
    for index in 0..MAX_VOLUMES {
        cx.tick()?;
        let records: Vec<Option<Record>> = copies
            .iter()
            .filter_map(|copy| copy.get(index * RECORD..))
            .filter(|rest| rest.len() >= RECORD)
            .map(record)
            .collect();
        if records.is_empty() {
            break;
        }
        differ |= records.windows(2).any(|pair| pair[0] != pair[1]);
        let Some(found) = records.into_iter().flatten().next() else {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                format!("volume table record {index} is damaged in every copy"),
            ));
            continue;
        };
        if found.reserved_blocks > 0 {
            volumes.insert(index as u32, found);
        }
    }
    if differ {
        cx.diag(Error::new(
            Code::ChecksumMismatch,
            "the two copies of the volume table differ",
        ));
    } else if copies.len() < 2 {
        cx.diag(Error::malformed("a copy of the volume table is missing"));
    }
    Ok(volumes)
}

pub(super) fn report(
    cx: &mut Cx<'_>,
    data: &[u8],
    geometry: Geometry,
    blocks: &Blocks,
) -> Result<()> {
    let table = table(cx, data, blocks)?;
    let ids: BTreeSet<u32> = table
        .keys()
        .chain(blocks.volumes.keys())
        .copied()
        .filter(|id| *id < INTERNAL)
        .collect();
    let usable = geometry.block - geometry.first.data_offset as usize;
    let empty = BTreeMap::new();
    for id in ids {
        cx.tick()?;
        let record = table.get(&id);
        if record.is_none() {
            cx.diag(Error::malformed(format!(
                "volume {id} has blocks but no entry in the volume table"
            )));
        }
        let mapped = blocks.volumes.get(&id).unwrap_or(&empty);
        let volume = Volume {
            id,
            record,
            mapped,
            usable,
            blocks: blocks.total,
        };
        let result = volume.open(cx, data);
        cx.keep(result)?;
    }
    Ok(())
}

struct Volume<'a> {
    id: u32,
    record: Option<&'a Record>,
    mapped: &'a BTreeMap<u32, Mapped>,
    /// Size of a block's data area before alignment padding.
    usable: usize,
    /// Erase blocks of the whole image.
    blocks: u64,
}

impl Volume<'_> {
    fn volume_type(&self) -> u8 {
        self.record
            .map(|record| record.volume_type)
            .unwrap_or_else(|| {
                self.mapped
                    .values()
                    .next()
                    .map_or(0, |block| block.header.volume_type)
            })
    }

    fn block_size(&self) -> usize {
        let pad = self
            .record
            .map(|record| record.data_pad)
            .unwrap_or_else(|| {
                self.mapped
                    .values()
                    .next()
                    .map_or(0, |block| block.header.data_pad)
            });
        self.usable.saturating_sub(pad as usize)
    }

    /// Puts the logical blocks in order. Blocks of a dynamic volume that are not
    /// mapped read as erased flash.
    fn content(&self, cx: &mut Cx<'_>, data: &[u8]) -> Result<Vec<u8>> {
        let block_size = self.block_size();
        let is_static = self.volume_type() == STATIC;
        let mapped_end = self
            .mapped
            .keys()
            .next_back()
            .map_or(0, |last| u64::from(*last) + 1);
        // A static volume states how many blocks its data takes.
        let used = self
            .mapped
            .values()
            .next()
            .map_or(0, |block| u64::from(block.header.used_blocks));
        // Without a record nothing is reserved, and a volume is at most as
        // long as the flash has blocks.
        let limit = self
            .record
            .map_or(self.blocks, |record| u64::from(record.reserved_blocks));
        let count = if is_static { used } else { mapped_end }.min(limit);
        if mapped_end > limit {
            cx.diag(Error::malformed(format!(
                "volume {} has blocks beyond the size it can have",
                self.id
            )));
        }
        // Static volumes hold exactly the data of their blocks.
        let size = if is_static {
            self.static_size(cx, count, block_size)?
        } else {
            count.saturating_mul(block_size as u64)
        };
        let stored = (self.mapped.len() as u64).saturating_mul(self.usable as u64);
        let mut out = cx.assemble(size, stored)?;
        if !is_static {
            out.fill(0xff);
        }
        let mut position = 0usize;
        for (number, block) in self.mapped.range(..) {
            cx.tick()?;
            if u64::from(*number) >= count {
                break;
            }
            let content = if is_static {
                if !crc_matches(data, block) {
                    cx.diag(Error::new(
                        Code::ChecksumMismatch,
                        format!("block {number} of volume {} is damaged", self.id),
                    ));
                }
                covered(data, block)
            } else {
                position = (*number as usize).saturating_mul(block_size);
                let end = block.data.saturating_add(block.capacity).min(data.len());
                data.get(block.data..end)
            };
            let Some(content) = content else {
                cx.diag(Error::truncated(format!(
                    "block {number} of volume {} is cut short",
                    self.id
                )));
                continue;
            };
            let target = out
                .get_mut(position..)
                .and_then(|rest| rest.get_mut(..content.len()));
            if let Some(target) = target {
                target.copy_from_slice(content);
            }
            position += content.len();
        }
        Ok(out)
    }

    fn static_size(&self, cx: &mut Cx<'_>, count: u64, block_size: usize) -> Result<u64> {
        let present = self
            .mapped
            .range(..)
            .take_while(|(n, _)| u64::from(**n) < count);
        let (mut blocks, mut size) = (0u64, 0u64);
        for (_, block) in present {
            cx.tick()?;
            blocks += 1;
            size += u64::from(block.header.data_size).min(block_size as u64);
        }
        if blocks < count {
            cx.diag(Error::truncated(format!(
                "static volume {} is missing {} of {count} blocks",
                self.id,
                count - blocks
            )));
        }
        Ok(size)
    }

    fn open(&self, cx: &mut Cx<'_>, data: &[u8]) -> Result<()> {
        let content = self.content(cx, data)?;
        let mut child = Child::new(Kind::Volume, "ubi-volume");
        if let Some(record) = self.record {
            child = child.name(record.name.clone());
        }
        let size = content.len();
        cx.derived(child, content, |cx| {
            cx.attr("volumeId", self.id);
            match self.volume_type() {
                DYNAMIC => cx.attr("volumeType", "dynamic"),
                STATIC => cx.attr("volumeType", "static"),
                other => cx.attr("volumeType", other),
            }
            cx.attr("lebSize", self.block_size());
            cx.attr("mappedBlocks", self.mapped.len());
            if let Some(record) = self.record {
                cx.attr("reservedBlocks", record.reserved_blocks);
                cx.attr("alignment", record.alignment);
                if record.flags & AUTORESIZE != 0 {
                    cx.attr("autoresize", true);
                }
                if record.update_marker != 0 {
                    cx.attr("updateMarker", true);
                    cx.diag(Error::malformed("an update of the volume was not finished"));
                }
            }
            if size == 0 {
                return Ok(());
            }
            // The volume keeps its own format, so its content is a child.
            cx.child(Child::default(), 0u64, size as u64, |cx| {
                cx.descend(Mode::Search)
            })
        })
    }
}
