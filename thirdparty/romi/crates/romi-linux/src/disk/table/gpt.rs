//! The GUID Partition Table of the UEFI specification, chapter 5. The header
//! and the entry array are protected by CRC-32. The copy at the end of the
//! disk is used when the primary one is damaged.

use super::mbr;
use super::names;
use super::parts::{self, MAX_PARTITIONS, Partition};
use crate::disk::bytes::{u32_at, u64_at};
use romi_core::checksum::crc32;
use romi_core::{
    Code, Confidence, Cx, Error, Format, Guid, Kind, Magic, Match, Origin, Parser, Reader, Result,
    utf16le,
};
use serde_json::{Value, json};
use std::ops::Range;

const SIGNATURE: &[u8] = b"EFI PART";
const SECTOR_SIZES: [usize; 2] = [512, 4096];
/// The size of the header fields that the specification defines.
const HEADER: usize = 92;
/// Smallest and usual size of a partition entry.
const ENTRY: u64 = 128;
/// The largest entry array that is taken to be part of the table.
const MAX_ARRAY: u64 = MAX_PARTITIONS as u64 * ENTRY;

const MAGICS: &[Magic] = &[
    Magic {
        bytes: SIGNATURE,
        offset: 512,
        align: 512,
    },
    Magic {
        bytes: SIGNATURE,
        offset: 4096,
        align: 512,
    },
    // A disk whose primary header is damaged still has its protective record.
    Magic {
        bytes: &[0x55, 0xaa],
        offset: 510,
        align: 0,
    },
];

pub(in crate::disk) struct Gpt;

#[derive(Debug, Clone, Copy)]
struct Header {
    revision: u32,
    alternate: u64,
    disk_guid: [u8; 16],
    entries: u64,
    count: u32,
    entry_size: u32,
    entries_crc: u32,
}

/// The header at `lba`, if it is one and its checksum matches.
fn header(data: &[u8], sector: usize, lba: u64) -> Option<Header> {
    let start = usize::try_from(lba).ok()?.checked_mul(sector)?;
    let block = data.get(start..start.checked_add(sector)?)?;
    if !block.starts_with(SIGNATURE) || u64_at(block, 24).ok()? != lba {
        return None;
    }
    let size = usize::try_from(u32_at(block, 12).ok()?).ok()?;
    if !(HEADER..=sector).contains(&size) {
        return None;
    }
    let mut checked = block.get(..size)?.to_vec();
    checked.get_mut(16..20)?.fill(0);
    if crc32(&checked) != u32_at(block, 16).ok()? {
        return None;
    }
    let found = Header {
        revision: u32_at(block, 8).ok()?,
        alternate: u64_at(block, 32).ok()?,
        disk_guid: block.get(56..72)?.try_into().ok()?,
        entries: u64_at(block, 72).ok()?,
        count: u32_at(block, 80).ok()?,
        entry_size: u32_at(block, 84).ok()?,
        entries_crc: u32_at(block, 88).ok()?,
    };
    let entry_size = u64::from(found.entry_size);
    (entry_size >= ENTRY && entry_size.is_power_of_two()).then_some(found)
}

/// The sector size and header of a disk, from the primary copy or else the
/// backup in the last sector.
fn locate(data: &[u8]) -> Option<(usize, Header, bool)> {
    let primary = SECTOR_SIZES
        .iter()
        .find_map(|sector| Some((*sector, header(data, *sector, 1)?, false)));
    primary.or_else(|| {
        if !mbr::is_protective(data) {
            return None;
        }
        SECTOR_SIZES.iter().find_map(|sector| {
            let last = (data.len() / sector).checked_sub(1)?;
            Some((*sector, header(data, *sector, last as u64)?, true))
        })
    })
}

/// The entry array of a header, and whether its checksum matches. Only the
/// first `MAX_PARTITIONS` entries are returned.
fn entries<'a>(data: &'a [u8], sector: usize, head: &Header) -> Option<(&'a [u8], bool)> {
    let start = head.entries.checked_mul(sector as u64)?;
    let size = u64::from(head.count).checked_mul(head.entry_size.into())?;
    let range = usize::try_from(start).ok()?..usize::try_from(start.checked_add(size)?).ok()?;
    let array = data.get(range)?;
    let valid = crc32(array) == head.entries_crc;
    let listed = MAX_PARTITIONS.saturating_mul(head.entry_size as usize);
    Some((array.get(..listed).unwrap_or(array), valid))
}

/// The disk ranges of the header at `lba` and of its entry array. The array
/// counts only when its checksum matches, it is of a plausible size and it lies
/// where that header keeps it: after the primary header, or just before the
/// backup. The values of a header are otherwise free to cover any part of the
/// disk, which would then not be described.
fn structures(data: &[u8], sector: usize, lba: u64, head: &Header) -> Vec<Range<u64>> {
    let width = sector as u64;
    let header = lba.saturating_mul(width);
    let own = header..header.saturating_add(width);
    let size = u64::from(head.count).saturating_mul(head.entry_size.into());
    if size > MAX_ARRAY || !matches!(entries(data, sector, head), Some((_, true))) {
        return vec![own];
    }
    let size = size.next_multiple_of(width);
    let start = head.entries.saturating_mul(width);
    let end = start.saturating_add(size);
    let placed = if lba == 1 {
        head.entries > 1
    } else {
        end <= header && header - start <= MAX_ARRAY
    };
    if placed {
        vec![own, start..end]
    } else {
        vec![own]
    }
}

impl Parser for Gpt {
    fn format(&self) -> Format {
        Format {
            id: "gpt",
            kind: Kind::Image,
            version: 1,
            description: "GUID Partition Table (UEFI specification, chapter 5)",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        let (sector, head, _) = locate(data)?;
        // Searched data may go on after the disk, which the backup header marks.
        let size = origin
            .carved
            .then(|| head.alternate.saturating_add(1))
            .and_then(|sectors| sectors.checked_mul(sector as u64));
        Some(Match::new(Confidence::High, size))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let Some((sector, mut head, from_backup)) = locate(&data) else {
            return Err(Error::new(
                Code::ChecksumMismatch,
                "neither GPT header is valid",
            ));
        };
        let len = (data.len() / sector) as u64;
        let mut lba = if from_backup { len - 1 } else { 1 };
        if from_backup {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "the primary GPT header is damaged, so the backup is used",
            ));
        }
        let other = if from_backup { 1 } else { head.alternate };
        let other_head = header(&data, sector, other);
        if !from_backup {
            let state = match &other_head {
                Some(_) => "valid",
                None if head.alternate >= len => "missing",
                None => "damaged",
            };
            cx.attr("backupHeader", state);
        }

        let mut table = entries(&data, sector, &head);
        if !matches!(table, Some((_, true)))
            && let Some(backup) = other_head
            && let Some((array, true)) = entries(&data, sector, &backup)
        {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "the partition entry array is damaged, so the other copy is used",
            ));
            head = backup;
            lba = other;
            table = Some((array, true));
        }
        let Some((array, valid)) = table else {
            return Err(Error::truncated(
                "the partition entry array is outside the data",
            ));
        };
        if !valid {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "the checksum of the partition entry array does not match",
            ));
        }
        if head.count as usize > MAX_PARTITIONS {
            cx.diag(Error::new(
                Code::ItemLimit,
                format!(
                    "the table states {} entries, and the first {MAX_PARTITIONS} are read",
                    head.count
                ),
            ));
        }

        cx.attr("diskGuid", Guid(head.disk_guid).to_string());
        cx.attr("sectorSize", sector);
        cx.attr("revision", format!("0x{:08x}", head.revision));
        if mbr::is_hybrid(&data) {
            cx.attr("hybridMbr", true);
        }

        let mut partitions = Vec::new();
        let chunks = array.chunks_exact(head.entry_size as usize);
        for (index, entry) in chunks.enumerate() {
            cx.tick()?;
            if let Some(partition) = partition(cx, entry, index + 1, sector as u64)? {
                partitions.push(partition);
            }
        }

        // The protective record keeps its boot code area open to the search.
        let boot_record = 440..sector as u64;
        let mut covered = vec![boot_record];
        covered.extend(structures(&data, sector, lba, &head));
        if let Some(backup) = header(&data, sector, other) {
            covered.extend(structures(&data, sector, other, &backup));
        }
        if from_backup {
            covered.push(sector as u64..2 * sector as u64);
        }
        parts::open(cx, &partitions, &covered)
    }
}

/// One entry, or `None` for an unused one.
fn partition(
    cx: &mut Cx<'_>,
    entry: &[u8],
    number: usize,
    sector: u64,
) -> Result<Option<Partition>> {
    let mut reader = Reader::new(entry);
    let kind = Guid::read(&mut reader)?;
    let unique = Guid::read(&mut reader)?;
    if kind.0.iter().all(|byte| *byte == 0) {
        return Ok(None);
    }
    let first = u64_at(entry, 32)?;
    let last = u64_at(entry, 40)?;
    let flags = u64_at(entry, 48)?;
    if last < first {
        cx.diag(Error::malformed(format!(
            "partition {number} ends before it starts"
        )));
        return Ok(None);
    }
    let type_guid = kind.to_string();
    let label = utf16le(entry.get(56..128).unwrap_or_default());
    let mut attributes: Vec<(&'static str, Value)> = vec![
        ("partitionNumber", json!(number)),
        ("typeGuid", json!(type_guid)),
        ("uniqueGuid", json!(unique.to_string())),
        ("firstLba", json!(first)),
        ("lastLba", json!(last)),
    ];
    if let Some(name) = names::guid_type(&type_guid) {
        attributes.push(("typeName", json!(name)));
    }
    if flags != 0 {
        attributes.push(("partitionFlags", json!(format!("0x{flags:016x}"))));
    }
    let name = if label.is_empty() {
        format!("partition {number}")
    } else {
        label
    };
    Ok(Some(Partition {
        start: first.saturating_mul(sector),
        size: (last - first).saturating_add(1).saturating_mul(sector),
        name,
        attributes,
    }))
}
