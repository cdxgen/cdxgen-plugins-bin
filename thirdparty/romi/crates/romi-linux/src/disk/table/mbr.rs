//! The master boot record, with its extended partitions. The layout is the one
//! of the UEFI specification, section 5.2 "Legacy Master Boot Record". Sectors
//! are taken to be 512 bytes, which is what every extended boot record uses.

use super::names;
use super::parts::{self, MAX_PARTITIONS, Partition};
use crate::disk::bytes::u32_at;
use crate::disk::fat;
use romi_core::{Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Result};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::ops::Range;

const SECTOR: u64 = 512;
/// Where the disk signature starts, after the boot code.
const BOOT_CODE_END: u64 = 440;
const PROTECTIVE: u8 = 0xee;

const MAGICS: &[Magic] = &[Magic {
    bytes: &[0x55, 0xaa],
    offset: 510,
    align: 0,
}];

pub(in crate::disk) struct Mbr;

#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    status: u8,
    kind: u8,
    start: u32,
    sectors: u32,
}

impl Entry {
    fn used(&self) -> bool {
        self.kind != 0 && self.sectors != 0
    }

    fn extended(&self) -> bool {
        matches!(self.kind, 0x05 | 0x0f | 0x85)
    }
}

/// The four entries of a boot record, if `sector` ends with the signature.
fn entries(sector: &[u8]) -> Option<[Entry; 4]> {
    if sector.get(510..512)? != [0x55, 0xaa] {
        return None;
    }
    let mut out = [Entry::default(); 4];
    for (entry, raw) in out
        .iter_mut()
        .zip(sector.get(446..510)?.as_chunks::<16>().0)
    {
        *entry = Entry {
            status: *raw.first()?,
            kind: *raw.get(4)?,
            start: u32_at(raw, 8).ok()?,
            sectors: u32_at(raw, 12).ok()?,
        };
    }
    Some(out)
}

/// Whether the record at the start of `data` protects a GPT disk.
pub(super) fn is_protective(data: &[u8]) -> bool {
    entries(data).is_some_and(|entries| entries.iter().any(|e| e.kind == PROTECTIVE))
}

/// Whether the record also describes partitions of its own next to the
/// protective one.
pub(super) fn is_hybrid(data: &[u8]) -> bool {
    is_protective(data)
        && entries(data)
            .is_some_and(|entries| entries.iter().any(|e| e.used() && e.kind != PROTECTIVE))
}

/// Whether the four entries are plausible. The signature alone also ends FAT
/// boot sectors and option ROMs.
fn plausible(entries: &[Entry; 4], disk_sectors: u64) -> bool {
    let statuses = entries.iter().all(|e| matches!(e.status, 0 | 0x80));
    let unused_are_empty = entries
        .iter()
        .all(|e| e.kind != 0 || (e.start == 0 && e.sectors == 0));
    let used = entries.iter().filter(|e| e.used());
    let one_starts_on_disk = used.clone().any(|e| u64::from(e.start) < disk_sectors);
    statuses && unused_are_empty && one_starts_on_disk && used.clone().all(|e| e.sectors > 0)
}

impl Parser for Mbr {
    fn format(&self) -> Format {
        Format {
            id: "mbr",
            kind: Kind::Image,
            version: 1,
            description: "Master boot record with extended partitions",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        let entries = entries(data)?;
        let sectors = data.len() as u64 / SECTOR;
        let found = !origin.carved && plausible(&entries, sectors) && !fat::is_boot_sector(data);
        found.then(|| Match::new(Confidence::Medium, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let Some(primary) = entries(&data) else {
            return Err(Error::malformed("there is no boot record signature"));
        };
        let signature = u32_at(&data, 440)?;
        cx.attr("diskSignature", format!("0x{signature:08x}"));
        if primary.iter().any(|e| e.kind == PROTECTIVE) {
            cx.diag(Error::malformed(
                "the record protects a GUID partition table that cannot be read",
            ));
        }
        let mut partitions = Vec::new();
        let table = BOOT_CODE_END..SECTOR;
        let mut covered: Vec<Range<u64>> = vec![table];
        // Logical partitions are numbered from 5.
        let mut number = 5;
        let extended: Vec<Value> = primary
            .iter()
            .filter(|e| e.used() && e.extended())
            .map(|e| json!({"firstLba": e.start, "sectors": e.sectors}))
            .collect();
        if !extended.is_empty() {
            cx.attr("extendedPartitions", extended);
        }
        for (index, entry) in primary.iter().enumerate() {
            if !entry.used() {
                continue;
            }
            if entry.extended() {
                logical(cx, &data, entry, &mut number, &mut partitions, &mut covered)?;
            } else {
                partitions.push(partition(entry, u64::from(entry.start), index + 1));
            }
        }
        parts::open(cx, &partitions, &covered)
    }
}

fn partition(entry: &Entry, start: u64, number: usize) -> Partition {
    let mut attributes: Vec<(&'static str, Value)> = vec![
        ("partitionNumber", json!(number)),
        ("partitionType", json!(format!("0x{:02x}", entry.kind))),
        ("firstLba", json!(start)),
        ("sectors", json!(entry.sectors)),
    ];
    if let Some(name) = names::mbr_type(entry.kind) {
        attributes.push(("typeName", json!(name)));
    }
    if entry.status == 0x80 {
        attributes.push(("bootable", json!(true)));
    }
    Partition {
        start: start * SECTOR,
        size: u64::from(entry.sectors) * SECTOR,
        name: format!("partition {number}"),
        attributes,
    }
}

/// Follows the chain of extended boot records. Each holds logical partitions,
/// relative to itself, and a link to the next record, relative to the start of
/// the extended partition. Any of the four entries can be either, as Linux
/// reads them.
fn logical(
    cx: &mut Cx<'_>,
    data: &[u8],
    extended: &Entry,
    number: &mut usize,
    partitions: &mut Vec<Partition>,
    covered: &mut Vec<Range<u64>>,
) -> Result<()> {
    let base = u64::from(extended.start);
    let limit = base + u64::from(extended.sectors);
    let mut record = base;
    // Sectors of the extended partition that the link to this record gives it.
    let mut length = u64::from(extended.sectors);
    let mut seen = BTreeSet::new();
    loop {
        cx.tick()?;
        if !seen.insert(record) {
            cx.diag(Error::new(
                Code::Cycle,
                "the extended partition records form a loop",
            ));
            return Ok(());
        }
        if seen.len() > MAX_PARTITIONS {
            cx.diag(Error::new(
                Code::ItemLimit,
                "there are too many logical partitions",
            ));
            return Ok(());
        }
        let start = record * SECTOR;
        let Some(table) = usize::try_from(start)
            .ok()
            .and_then(|start| data.get(start..))
            .and_then(entries)
        else {
            cx.diag(Error::truncated("an extended boot record cannot be read"));
            return Ok(());
        };
        covered.push(start..start + SECTOR);
        for (slot, entry) in table.iter().enumerate() {
            if !entry.used() || entry.extended() {
                continue;
            }
            let at = record + u64::from(entry.start);
            let end = at + u64::from(entry.sectors);
            // The last two entries are often left over from other layouts, so
            // they count only inside their record and the extended partition.
            let inside = u64::from(entry.start) + u64::from(entry.sectors) <= length;
            if slot >= 2 && !(inside && end <= limit) {
                continue;
            }
            partitions.push(partition(entry, at, *number));
            *number += 1;
        }
        let Some(next) = table.iter().find(|e| e.used() && e.extended()) else {
            return Ok(());
        };
        record = base + u64::from(next.start);
        length = u64::from(next.sectors);
    }
}
