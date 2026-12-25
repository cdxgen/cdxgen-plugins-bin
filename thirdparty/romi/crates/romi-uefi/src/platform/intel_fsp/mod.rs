//! The information header of Intel's Firmware Support Package, described in
//! the FSP External Architecture Specification (section "FSP Information
//! Header") and EDK II's `IntelFsp2Pkg/Include/Guid/FspHeaderFile.h`.
//!
//! An FSP is a firmware volume whose first file holds this header in a raw
//! section, so the header is recognized where the walk reaches that section.

#[cfg(test)]
mod tests;

use super::util::ascii;
use romi_core::*;

const SIGNATURE: &[u8] = b"FSPH";
const EXTENDED: &[u8] = b"FSPE";
const PATCH_TABLE: &[u8] = b"FSPP";
/// The shortest and longest header of any revision.
const MIN_LENGTH: u32 = 0x40;
const MAX_LENGTH: u32 = 0x100;
const MAX_REVISION: u8 = 16;
const EXTENDED_SIZE: usize = 0x18;
const PATCH_SIZE: usize = 8;
/// Most tables that may follow the header.
const MAX_TABLES: usize = 4;
/// The first header revision that splits the FSP into components.
const COMPONENT_REVISION: u8 = 3;
/// The first header revision with the high bytes of the image revision.
const EXTENDED_REVISION: u8 = 6;

struct Header {
    length: u32,
    spec: u8,
    revision: u8,
    image_revision: u32,
    image_id: String,
    image_size: u32,
    image_base: u32,
    attributes: u16,
    component: u16,
    config_offset: u32,
    config_size: u32,
    /// Later fields, when the header is long enough.
    extended_image_revision: u16,
}

fn header(data: &[u8]) -> Option<Header> {
    if data.get(..4)? != SIGNATURE {
        return None;
    }
    let mut reader = Reader::at(data, 4).ok()?;
    let length = reader.u32_le().ok()?;
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&length) {
        return None;
    }
    let mut reader = Reader::new(data.get(..length as usize)?);
    reader.skip(10).ok()?;
    let spec = reader.u8().ok()?;
    let revision = reader.u8().ok()?;
    let image_revision = reader.u32_le().ok()?;
    let image_id = ascii(reader.take(8).ok()?)?.to_owned();
    let image_size = reader.u32_le().ok()?;
    let image_base = reader.u32_le().ok()?;
    let attributes = reader.u16_le().ok()?;
    let component = reader.u16_le().ok()?;
    let config_offset = reader.u32_le().ok()?;
    let config_size = reader.u32_le().ok()?;
    let extended_image_revision = Reader::at(data.get(..length as usize)?, 0x4c)
        .and_then(|mut reader| reader.u16_le())
        .unwrap_or(0);
    ((1..=MAX_REVISION).contains(&revision) && image_size > 0 && !image_id.is_empty()).then_some(
        Header {
            length,
            spec,
            revision,
            image_revision,
            image_id,
            image_size,
            image_base,
            attributes,
            component,
            config_offset,
            config_size,
            extended_image_revision,
        },
    )
}

/// The image version as major, minor, revision and build.
fn version(header: &Header) -> String {
    let [mut build, mut revision, minor, major] =
        header.image_revision.to_le_bytes().map(u32::from);
    if header.revision >= EXTENDED_REVISION {
        let [build_high, revision_high] = header.extended_image_revision.to_le_bytes();
        build |= u32::from(build_high) << 8;
        revision |= u32::from(revision_high) << 8;
    }
    format!("{major}.{minor}.{revision}.{build}")
}

fn component(header: &Header) -> Option<&'static str> {
    if header.revision < COMPONENT_REVISION {
        return None;
    }
    match header.component >> 12 {
        1 => Some("FSP-T"),
        2 => Some("FSP-M"),
        3 => Some("FSP-S"),
        4 => Some("FSP-I"),
        8 => Some("FSP-O"),
        _ => None,
    }
}

/// The length of the header and of the extended header and patch table behind
/// it.
fn extent(data: &[u8], length: usize) -> usize {
    let mut at = length;
    for _ in 0..MAX_TABLES {
        let table = data.get(at..).unwrap_or_default();
        let size = if table.starts_with(EXTENDED) && table.len() >= EXTENDED_SIZE {
            Reader::at(table, 4).and_then(|mut r| r.u32_le()).ok()
        } else if table.starts_with(PATCH_TABLE) && table.len() >= PATCH_SIZE {
            Reader::at(table, 4)
                .and_then(|mut r| r.u16_le())
                .ok()
                .map(u32::from)
        } else {
            None
        };
        match size.map(|size| size as usize) {
            Some(size) if size >= PATCH_SIZE && size <= table.len() => at += size,
            _ => break,
        }
    }
    at
}

pub(super) struct IntelFsp;

const MAGICS: &[Magic] = &[Magic {
    bytes: SIGNATURE,
    offset: 0,
    align: 4,
}];

impl Parser for IntelFsp {
    fn format(&self) -> Format {
        Format {
            id: "intel-fsp",
            kind: Kind::Blob,
            version: 1,
            description: "Intel Firmware Support Package information header",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let found = header(data)?;
        let size = extent(data, found.length as usize);
        Some(Match::new(Confidence::High, Some(size as u64)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let found = header(&data).ok_or_else(|| Error::malformed("no FSP information header"))?;
        let version = version(&found);
        let kind = component(&found);
        cx.attr("headerLength", found.length);
        cx.attr("headerRevision", found.revision);
        cx.attr(
            "specificationVersion",
            format!("{}.{}", found.spec >> 4, found.spec & 0x0f),
        );
        cx.attr("imageId", found.image_id.clone());
        cx.attr("imageRevision", version.clone());
        cx.attr("imageSize", found.image_size);
        cx.attr("imageBase", format!("0x{:08x}", found.image_base));
        cx.attr("imageAttributes", format!("0x{:04x}", found.attributes));
        cx.attr("componentAttributes", format!("0x{:04x}", found.component));
        cx.attr_opt("component", kind);
        cx.attr("releaseBuild", found.component & 1 != 0);
        cx.attr("officialRelease", found.component & 2 != 0);
        cx.attr("configurationOffset", found.config_offset);
        cx.attr("configurationSize", found.config_size);
        extended_header(cx, &data, found.length as usize);

        let name = kind.unwrap_or("FSP");
        cx.set_name(name);
        let mut identity = Identity::new(Subject::Module, format!("Intel {name}"), 0.95);
        identity.version = Some(version.clone());
        identity.group = Some(found.image_id.clone());
        identity.evidence.push(Evidence {
            source: "fsp-header",
            technique: "binary-analysis",
            confidence: 0.95,
            value: format!("image {} revision {version}", found.image_id),
            offset: Some(0),
        });
        cx.identity(identity);
        Ok(())
    }
}

/// The producer's identification in the table that follows the header.
fn extended_header(cx: &mut Cx<'_>, data: &[u8], at: usize) {
    let Some(table) = data.get(at..).filter(|table| table.starts_with(EXTENDED)) else {
        return;
    };
    let Some(table) = table.get(..EXTENDED_SIZE) else {
        return;
    };
    cx.attr_opt(
        "producerId",
        table.get(10..16).and_then(ascii).map(str::to_owned),
    );
    cx.attr_opt(
        "producerRevision",
        Reader::at(table, 16).and_then(|mut r| r.u32_le()).ok(),
    );
}
