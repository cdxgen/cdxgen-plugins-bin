//! The flash map (FMAP) that coreboot and ChromeOS images carry to name their
//! parts, described in coreboot's BSD licensed
//! `commonlib/bsd/include/commonlib/bsd/fmap_serialized.h`.

#[cfg(test)]
mod tests;

use super::layout::{Gaps, Part, cover};
use super::util::{ascii, erased};
use super::{intel_csme, intel_flash};
use romi_core::*;

const SIGNATURE: &[u8] = b"__FMAP__";
const HEADER_SIZE: usize = 56;
const AREA_SIZE: usize = 42;
const NAME_SIZE: usize = 32;
/// Real maps have a few dozen areas.
const MAX_AREAS: u16 = 512;
/// The signature is looked for at this alignment.
const ALIGNMENT: usize = 16;
const FLAG_NAMES: [(u16, &str); 4] = [
    (1, "static"),
    (2, "compressed"),
    (4, "readOnly"),
    (8, "preserve"),
];

#[derive(Clone)]
struct Area {
    offset: u64,
    size: u64,
    name: String,
    flags: u16,
    children: Vec<Area>,
}

struct Map {
    at: usize,
    version: (u8, u8),
    base: u64,
    size: u32,
    name: String,
    areas: Vec<Area>,
}

/// The map whose header starts at `at`, when its areas fit its stated size.
fn map_at(data: &[u8], at: usize) -> Option<Map> {
    let mut reader = Reader::at(data, at).ok()?;
    if reader.take(8).ok()? != SIGNATURE {
        return None;
    }
    let major = reader.u8().ok()?;
    let minor = reader.u8().ok()?;
    let base = reader.u64_le().ok()?;
    let size = reader.u32_le().ok()?;
    let name = ascii(reader.take(NAME_SIZE).ok()?)?.to_owned();
    let count = reader.u16_le().ok()?;
    let own = at.checked_add(HEADER_SIZE + usize::from(count) * AREA_SIZE)?;
    if major != 1 || count == 0 || count > MAX_AREAS || own > size as usize {
        return None;
    }
    let mut areas = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let offset = u64::from(reader.u32_le().ok()?);
        let length = u64::from(reader.u32_le().ok()?);
        let name = ascii(reader.take(NAME_SIZE).ok()?)?.to_owned();
        let flags = reader.u16_le().ok()?;
        if offset + length > u64::from(size) || name.is_empty() {
            return None;
        }
        areas.push(Area {
            offset,
            size: length,
            name,
            flags,
            children: Vec::new(),
        });
    }
    Some(Map {
        at,
        version: (major, minor),
        base,
        size,
        name,
        areas,
    })
}

/// The map that describes the whole of `data`.
fn find(data: &[u8]) -> Option<Map> {
    (0..data.len().saturating_sub(HEADER_SIZE))
        .step_by(ALIGNMENT)
        .filter(|at| data.get(*at..*at + SIGNATURE.len()) == Some(SIGNATURE))
        .filter_map(|at| map_at(data, at))
        .find(|map| u64::from(map.size) == data.len() as u64)
}

/// Puts areas that lie inside another area under it.
fn nest(mut areas: Vec<Area>) -> Vec<Area> {
    areas.sort_by_key(|area| (area.offset, std::cmp::Reverse(area.size)));
    let mut top: Vec<Area> = Vec::new();
    for area in areas {
        insert(&mut top, area);
    }
    top
}

fn insert(level: &mut Vec<Area>, area: Area) {
    match level.last_mut() {
        Some(last)
            if area.offset >= last.offset && area.offset + area.size <= last.offset + last.size =>
        {
            insert(&mut last.children, area);
        }
        _ => level.push(area),
    }
}

pub(super) struct Fmap;

impl Parser for Fmap {
    fn format(&self) -> Format {
        Format {
            id: "fmap",
            kind: Kind::Image,
            version: 1,
            description: "Flash image laid out by an FMAP",
        }
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        // Searching the whole payload is only affordable where it starts.
        if origin.carved {
            return None;
        }
        find(data).map(|map| Match::new(Confidence::High, Some(u64::from(map.size))))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let Some(map) = find(&data) else {
            return Err(Error::malformed("no flash map describes this data"));
        };
        cx.attr("fmapOffset", map.at);
        cx.attr(
            "fmapVersion",
            format!("{}.{}", map.version.0, map.version.1),
        );
        cx.attr("fmapName", map.name.clone());
        cx.attr("base", format!("0x{:x}", map.base));
        cx.attr("areaCount", map.areas.len());
        if intel_flash::is_descriptor(&data) {
            cx.attr("intelDescriptor", true);
        }
        open(cx, nest(map.areas), 0)
    }
}

/// Opens `areas`, whose offsets are flash offsets, in a node that starts at the
/// flash offset `start`.
fn open(cx: &mut Cx<'_>, areas: Vec<Area>, start: u64) -> Result<()> {
    let parts = areas
        .into_iter()
        .map(|area| {
            let child = Child::new(Kind::Region, "fmap-area").name(area.name.clone());
            Part::new(area.offset - start, area.size, child, move |cx| {
                describe(cx, area)
            })
        })
        .collect();
    cover(cx, parts, Gaps::Search)
}

fn describe(cx: &mut Cx<'_>, area: Area) -> Result<()> {
    cx.attr("flashOffset", format!("0x{:x}", area.offset));
    cx.attr("flags", format!("0x{:04x}", area.flags));
    let names: Vec<_> = FLAG_NAMES
        .iter()
        .filter(|(bit, _)| area.flags & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    cx.attr("flagNames", names);
    let data = cx.data().clone();
    if !area.children.is_empty() {
        return open(cx, area.children, area.offset);
    }
    if let Some(fill) = erased(&data) {
        cx.attr("fill", format!("0x{fill:02x}"));
        return Ok(());
    }
    if data.starts_with(b"LARCHIVE") {
        return cx.descend(Mode::As("cbfs"));
    }
    match area.name.as_str() {
        "FMAP" => Ok(()),
        "SI_DESC" if intel_flash::is_descriptor(&data) => cx.descend(Mode::As("intel-flash")),
        "SI_ME" if intel_csme::recognizes(&data) => cx.descend(Mode::As("intel-csme")),
        _ => cx.descend(Mode::Search),
    }
}
