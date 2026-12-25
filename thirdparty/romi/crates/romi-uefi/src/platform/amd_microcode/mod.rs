//! AMD processor microcode: the container of `linux-firmware`'s `amd-ucode`
//! files (an equivalence table followed by patches), and a single patch as the
//! BIOS directory of AMD firmware holds it. AMD publishes no specification;
//! the patch header is laid out as in UEFITool's `amd_microcode.h`.

#[cfg(test)]
mod tests;

use super::util::bcd_date;
use romi_core::*;
use std::collections::BTreeMap;

/// `"DMA\0"`, the magic of a container.
const MAGIC: &[u8] = b"DMA\0";
const SECTION_EQUIVALENCE: u32 = 0;
const SECTION_PATCH: u32 = 1;
const EQUIVALENCE_ENTRY: usize = 16;
const PATCH_HEADER: usize = 32;
/// Most sections read, and most processors listed for one patch.
const MAX_SECTIONS: usize = 4096;
const MAX_PROCESSORS: usize = 64;
const LOADER_ID_HIGH_BYTE: u8 = 0x80;

struct Patch {
    /// Missing when the header holds digits that name no day, as some old
    /// updates do.
    date: Option<String>,
    raw_date: u32,
    level: u32,
    loader: u16,
    processor: u16,
}

fn patch(data: &[u8]) -> Option<Patch> {
    let mut reader = Reader::new(data.get(..PATCH_HEADER)?);
    let raw_date = Reader::new(data).u32_le().ok()?;
    let year = reader.u16_le().ok()?;
    let day = reader.u8().ok()?;
    let month = reader.u8().ok()?;
    let date = bcd_date(year, month, day);
    let level = reader.u32_le().ok()?;
    let loader = reader.u16_le().ok()?;
    reader.seek(24).ok()?;
    let processor = reader.u16_le().ok()?;
    (loader.to_le_bytes()[1] == LOADER_ID_HIGH_BYTE).then_some(Patch {
        date,
        raw_date,
        level,
        loader,
        processor,
    })
}

/// The CPUID signature that the short processor revision of a patch stands
/// for: the high byte is the extended family and model, the low byte the model
/// and stepping.
fn cpuid(processor: u16) -> u32 {
    let [low, high] = processor.to_le_bytes();
    (u32::from(high) << 16) | 0x0f00 | u32::from(low)
}

/// One section of a container, after its type and size.
struct Section {
    kind: u32,
    offset: usize,
    size: usize,
}

fn section(data: &[u8], at: usize) -> Option<Section> {
    let mut reader = Reader::at(data, at).ok()?;
    let kind = reader.u32_le().ok()?;
    let size = reader.u32_le().ok()? as usize;
    (matches!(kind, SECTION_EQUIVALENCE | SECTION_PATCH) && size <= reader.remaining()).then_some(
        Section {
            kind,
            offset: at + 8,
            size,
        },
    )
}

/// True when the data starts with a patch header, as a bare patch does.
pub(super) fn is_patch(data: &[u8]) -> bool {
    patch(data).is_some_and(|patch| patch.date.is_some())
}

pub(super) struct AmdMicrocode;

const MAGICS: &[Magic] = &[Magic {
    bytes: MAGIC,
    offset: 0,
    align: 4,
}];

impl Parser for AmdMicrocode {
    fn format(&self) -> Format {
        Format {
            id: "amd-microcode",
            kind: Kind::Blob,
            version: 1,
            description: "AMD processor microcode",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        if data.get(..4)? != MAGIC {
            return None;
        }
        let first = section(data, 4)?;
        (first.kind == SECTION_EQUIVALENCE).then(|| Match::new(Confidence::High, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        if data.get(..4) == Some(MAGIC) {
            container(cx, &data)
        } else {
            single(cx, &BTreeMap::new())
        }
    }
}

/// The CPUIDs that each processor revision stands for.
type Equivalence = BTreeMap<u16, Vec<u32>>;

fn equivalence(cx: &mut Cx<'_>, table: &[u8]) -> Result<Equivalence> {
    let mut found = Equivalence::new();
    for entry in table.as_chunks::<EQUIVALENCE_ENTRY>().0 {
        cx.tick()?;
        let mut reader = Reader::new(entry);
        let installed = reader.u32_le()?;
        reader.skip(8)?;
        let equivalent = reader.u16_le()?;
        if installed == 0 {
            break;
        }
        let processors = found.entry(equivalent).or_default();
        if processors.len() < MAX_PROCESSORS {
            processors.push(installed);
        }
    }
    Ok(found)
}

fn container(cx: &mut Cx<'_>, data: &Bytes) -> Result<()> {
    let mut at = 4;
    let mut processors = Equivalence::new();
    let mut patches = 0usize;
    let mut equivalences = 0usize;
    for _ in 0..MAX_SECTIONS {
        cx.tick()?;
        // A further container may follow the last patch of one.
        if data.get(at..at + 4) == Some(MAGIC) {
            at += 4;
            continue;
        }
        let Some(found) = section(data, at) else {
            break;
        };
        let body = data.get(found.offset..found.offset + found.size);
        let body = body.ok_or_else(|| Error::truncated("a section is cut short"))?;
        if found.kind == SECTION_EQUIVALENCE {
            processors = equivalence(cx, body)?;
            equivalences += processors.len();
            let child = Child::new(Kind::Section, "amd-microcode-equivalence");
            cx.child(child, found.offset as u64, found.size as u64, |_| Ok(()))?;
        } else {
            let name = patch(body).map(|patch| format!("0x{:08x}", patch.level));
            let child =
                Child::new(Kind::Blob, "amd-microcode-patch").name(name.unwrap_or_default());
            cx.child(child, found.offset as u64, found.size as u64, |cx| {
                single(cx, &processors)
            })?;
            patches += 1;
        }
        at = found.offset + found.size;
    }
    cx.attr("equivalenceCount", equivalences);
    cx.attr("patchCount", patches);
    if at < data.len() {
        cx.diag(Error::malformed(format!(
            "no section header at offset {at:#x}"
        )));
        cx.gap(at..data.len())?;
    }
    Ok(())
}

/// Describes one patch.
fn single(cx: &mut Cx<'_>, processors: &Equivalence) -> Result<()> {
    let data = cx.data().clone();
    let found = patch(&data).ok_or_else(|| Error::malformed("no microcode patch header"))?;
    let listed = processors.get(&found.processor);
    let ids: Vec<String> = listed
        .into_iter()
        .flatten()
        .map(|id| format!("0x{id:08x}"))
        .collect();
    let id = cpuid(found.processor);
    cx.attr("patchLevel", format!("0x{:08x}", found.level));
    cx.attr_opt("date", found.date.clone());
    if found.date.is_none() {
        cx.attr("rawDate", format!("0x{:08x}", found.raw_date));
    }
    cx.attr("loaderId", format!("0x{:04x}", found.loader));
    cx.attr("processorRevisionId", format!("0x{:04x}", found.processor));
    cx.attr("cpuid", format!("0x{id:08x}"));
    if !ids.is_empty() {
        cx.attr("equivalentCpuIds", ids.clone());
    }
    let mut identity = Identity::new(Subject::Module, format!("AMD microcode {id:08x}"), 0.9);
    identity.version = Some(format!("0x{:08x}", found.level));
    identity.group = Some("AMD".to_owned());
    identity.evidence.push(Evidence {
        source: "header",
        technique: "binary-analysis",
        confidence: 0.9,
        value: found.date.map_or_else(
            || format!("patch level 0x{:08x}", found.level),
            |date| format!("patch level 0x{:08x} date {date}", found.level),
        ),
        offset: Some(0),
    });
    cx.identity(identity);
    Ok(())
}
