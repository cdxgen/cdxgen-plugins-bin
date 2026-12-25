//! Intel ME, TXE and CSME firmware: the `$FPT` partition table of the ME
//! region, `$CPD` code partitions and their `$MN2` manifests. Intel publishes
//! no specification; the layouts are those of UEFITool's BSD licensed headers.

mod cpd;
mod manifest;
#[cfg(test)]
mod tests;

use super::layout::{Gaps, Part, cover};
use super::util::erased;
use manifest::Manifest;
use romi_core::*;

const TABLE_SIGNATURE: &[u8] = b"$FPT";
/// A table may follow the ROM bypass vector.
const TABLE_OFFSETS: [usize; 2] = [0, 0x10];
const TABLE_HEADER: u8 = 0x20;
const ENTRY_SIZE: usize = 32;
const MAX_ENTRIES: u32 = 0x100;
const NOT_VALID: u8 = 0xff;
/// The partitions whose manifest states the firmware version.
const VERSION_PARTITIONS: [&str; 2] = ["FTPR", "RBEP"];

struct Table {
    offset: usize,
    version: u8,
    entries: u32,
}

fn table(data: &[u8]) -> Option<Table> {
    TABLE_OFFSETS.iter().find_map(|&offset| {
        let header = data.get(offset..offset + usize::from(TABLE_HEADER))?;
        if header.get(..4)? != TABLE_SIGNATURE {
            return None;
        }
        let entries = Reader::at(header, 4).ok()?.u32_le().ok()?;
        let version = *header.get(8)?;
        let length = *header.get(10)?;
        (entries < MAX_ENTRIES && matches!(version, 0x10 | 0x20 | 0x21) && length == TABLE_HEADER)
            .then_some(Table {
                offset,
                version,
                entries,
            })
    })
}

/// True when the data of an ME region starts with a structure this parser
/// reads.
pub(super) fn recognizes(data: &[u8]) -> bool {
    table(data).is_some() || data.get(..4) == Some(cpd::SIGNATURE)
}

pub(super) struct Csme;

const MAGICS: &[Magic] = &[
    Magic {
        bytes: TABLE_SIGNATURE,
        offset: 0,
        align: 0x1000,
    },
    Magic {
        bytes: TABLE_SIGNATURE,
        offset: 0x10,
        align: 0x1000,
    },
    Magic {
        bytes: cpd::SIGNATURE,
        offset: 0,
        align: 0,
    },
];

impl Parser for Csme {
    fn format(&self) -> Format {
        Format {
            id: "intel-csme",
            kind: Kind::Region,
            version: 1,
            description: "Intel ME, TXE and CSME partition tables and manifests",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        if table(data).is_some() {
            return Some(Match::new(Confidence::High, None));
        }
        cpd::read(data).ok()?;
        Some(Match::new(Confidence::Medium, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        match table(&data) {
            Some(table) => partitions(cx, &data, &table),
            None if data.get(..4) == Some(cpd::SIGNATURE) => {
                let directory = cpd::read(&data)?;
                directory.describe(cx);
                if let Some(manifest) = &directory.manifest {
                    describe_manifest(cx, manifest);
                    // The manifests of other partitions have the versions of
                    // their own firmware.
                    let name = directory.short_name.as_deref();
                    if name.is_some_and(|name| VERSION_PARTITIONS.contains(&name)) {
                        identify(cx, manifest);
                    }
                }
                Ok(())
            }
            None => Err(Error::new(
                Code::FormatUnsupported,
                "no partition table that is understood",
            )),
        }
    }
}

fn describe_manifest(cx: &mut Cx<'_>, manifest: &Manifest) {
    cx.attr("version", manifest.version.clone());
    cx.attr(
        "manifestVersion",
        format!("0x{:x}", manifest.header_version),
    );
    cx.attr("vendor", format!("0x{:04x}", manifest.vendor));
    cx.attr_opt("date", manifest.date.clone());
    cx.attr("securityVersion", manifest.security_version);
}

fn identify(cx: &mut Cx<'_>, manifest: &Manifest) {
    let mut identity = Identity::new(Subject::Firmware, "Intel CSME", 0.85);
    identity.version = Some(manifest.version.clone());
    identity.evidence.push(Evidence {
        source: "manifest",
        technique: "binary-analysis",
        confidence: 0.85,
        value: format!("$MN2 version {}", manifest.version),
        offset: None,
    });
    cx.identity(identity);
}

struct Partition {
    name: String,
    owner: Option<String>,
    offset: u32,
    size: u32,
    flags: [u8; 4],
}

fn partitions(cx: &mut Cx<'_>, data: &Bytes, table: &Table) -> Result<()> {
    let header_end = table.offset + usize::from(TABLE_HEADER);
    let mut reader = Reader::at(data, header_end)?;
    let header = data.get(table.offset..header_end).unwrap_or_default();
    cx.attr("tableOffset", table.offset);
    cx.attr("tableVersion", format!("0x{:02x}", table.version));
    cx.attr("entryCount", table.entries);
    let fitc: Vec<u16> = header
        .get(24..32)
        .unwrap_or_default()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|word| u16::from_le_bytes(*word))
        .collect();
    if let [major, minor, hotfix, build] = fitc[..]
        && major != u16::MAX
    {
        cx.attr("toolVersion", format!("{major}.{minor}.{hotfix}.{build}"));
    }
    if table.version != 0x21 {
        // In versions 1 and 2.0 the header, with any bypass vector before it,
        // sums to zero.
        let sum = data
            .get(..header_end)
            .unwrap_or_default()
            .iter()
            .fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        cx.attr("checksumValid", sum == 0);
    }

    let mut list = Vec::new();
    let mut skipped = Vec::new();
    for _ in 0..table.entries {
        cx.tick()?;
        let mut entry = Reader::new(reader.take(ENTRY_SIZE)?);
        let name = manifest::name(entry.take(4)?).unwrap_or_default();
        let owner = manifest::name(entry.take(4)?);
        let offset = entry.u32_le()?;
        let size = entry.u32_le()?;
        entry.skip(12)?;
        let flags = entry.array()?;
        let valid = offset != 0 && offset != u32::MAX && size != 0 && flags[3] != NOT_VALID;
        if valid {
            list.push(Partition {
                name,
                owner,
                offset,
                size,
                flags,
            });
        } else {
            skipped.push(name);
        }
    }
    if !skipped.is_empty() {
        cx.attr("emptyPartitions", skipped);
    }

    // Partitions that lie in another one, such as a copy, are listed once.
    list.sort_by_key(|partition| (partition.offset, std::cmp::Reverse(partition.size)));
    let mut parts: Vec<Part<'_>> = Vec::new();
    let mut aliases: Vec<String> = Vec::new();
    let mut end = 0u64;
    for partition in list {
        cx.tick()?;
        if u64::from(partition.offset) < end {
            aliases.push(format!(
                "{}@0x{:x}+0x{:x}",
                partition.name, partition.offset, partition.size
            ));
            continue;
        }
        end = u64::from(partition.offset) + u64::from(partition.size);
        let child = Child::new(Kind::Region, "csme-partition").name(partition.name.clone());
        parts.push(Part::new(
            u64::from(partition.offset),
            u64::from(partition.size),
            child,
            move |cx| describe_partition(cx, &partition),
        ));
    }
    if !aliases.is_empty() {
        cx.attr("overlappingPartitions", aliases);
    }
    let table_end = header_end + table.entries as usize * ENTRY_SIZE;
    parts.push(Part::new(
        0,
        table_end as u64,
        Child::new(Kind::Section, "csme-partition-table"),
        |_| Ok(()),
    ));
    cover(cx, parts, Gaps::Report)
}

fn describe_partition(cx: &mut Cx<'_>, partition: &Partition) -> Result<()> {
    cx.attr_opt("owner", partition.owner.clone());
    cx.attr("csmePartitionType", partition.flags[0] & 0x7f);
    let data = cx.data().clone();
    if erased(&data).is_some() {
        cx.attr("empty", true);
        return Ok(());
    }
    let manifest = if data.get(..4) == Some(cpd::SIGNATURE) {
        let directory = cpd::read(&data)?;
        directory.describe(cx);
        directory.manifest
    } else {
        manifest::read(&data)
    };
    if let Some(manifest) = manifest {
        describe_manifest(cx, &manifest);
        if VERSION_PARTITIONS.contains(&partition.name.as_str()) {
            identify(cx, &manifest);
        }
    }
    Ok(())
}
