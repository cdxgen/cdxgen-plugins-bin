//! The metadata that OpenWrt's sysupgrade reads from the end of an image: a
//! JSON chunk followed by a 16-byte "FWx0" trailer. The layout was read from
//! OpenWrt release images.

use romi_core::{
    Confidence, Cx, Error, Evidence, Format, Identity, Kind, Magic, Match, Origin, Parser, Reader,
    Registry, Result, Subject,
};
use serde_json::Value;

use crate::boot::util::find;

const TRAILER_MAGIC: &[u8] = b"FWx0";
const TRAILER: usize = 16;
/// The chunk starts with a version and a flags word, both zero.
const CHUNK_HEADER: usize = 8;
const METADATA_TYPE: u8 = 1;
const MAX_JSON: usize = 64 << 10;

const MAGICS: &[Magic] = &[
    Magic {
        bytes: b"{  \"metadata_version\"",
        offset: CHUNK_HEADER,
        align: 1,
    },
    Magic {
        bytes: b"{ \"metadata_version\"",
        offset: CHUNK_HEADER,
        align: 1,
    },
];

#[cfg(test)]
mod tests;

pub(super) fn register(registry: &mut Registry) {
    registry.add(Metadata);
}

struct Metadata;

struct Chunk<'a> {
    json: &'a [u8],
    crc: u32,
    size: usize,
}

fn chunk(data: &[u8]) -> Option<Chunk<'_>> {
    if data.get(..CHUNK_HEADER)? != [0; CHUNK_HEADER] {
        return None;
    }
    let area = data.get(..data.len().min(MAX_JSON + CHUNK_HEADER + TRAILER))?;
    let trailer = find(area, TRAILER_MAGIC, CHUNK_HEADER)?;
    let mut reader = Reader::at(data, trailer + 4).ok()?;
    let crc = reader.u32_be().ok()?;
    let kind = reader.u8().ok()?;
    reader.skip(3).ok()?;
    let size = usize::try_from(reader.u32_be().ok()?).ok()?;
    if kind != METADATA_TYPE || size != trailer + TRAILER {
        return None;
    }
    Some(Chunk {
        json: data.get(CHUNK_HEADER..trailer)?,
        crc,
        size,
    })
}

impl Parser for Metadata {
    fn format(&self) -> Format {
        Format {
            id: "openwrt-metadata",
            kind: Kind::Blob,
            version: 1,
            description: "OpenWrt sysupgrade image metadata",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let chunk = chunk(data)?;
        Some(Match::new(Confidence::High, Some(chunk.size as u64)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let chunk = chunk(&data).ok_or_else(|| Error::malformed("not a metadata chunk"))?;
        // The CRC covers the whole image before the trailer, which this node
        // does not see, so it is reported and not checked.
        cx.attr("imageCrc32", format!("0x{:08x}", chunk.crc));
        let json: Value = serde_json::from_slice(chunk.json)
            .map_err(|error| Error::malformed(format!("the metadata is not JSON: {error}")))?;
        for name in ["metadata_version", "compat_version"] {
            let value = json.get(name).and_then(Value::as_str);
            cx.attr_opt(camel(name), value);
        }
        if let Some(devices) = json.get("supported_devices").and_then(Value::as_array) {
            let devices: Vec<_> = devices.iter().filter_map(Value::as_str).take(64).collect();
            cx.attr("supportedDevices", devices);
        }
        let Some(version) = json.get("version") else {
            return Ok(());
        };
        let field = |name| version.get(name).and_then(Value::as_str);
        cx.attr_opt("target", field("target"));
        cx.attr_opt("board", field("board"));
        cx.attr_opt("revision", field("revision"));
        if let Some(distribution) = field("dist") {
            let mut identity = Identity::new(Subject::Firmware, distribution, 0.9);
            identity.version = field("version").map(str::to_owned);
            identity.evidence.push(Evidence {
                source: "openwrt-metadata",
                technique: "binary-analysis",
                confidence: 0.9,
                value: format!("{distribution} {}", field("version").unwrap_or_default()),
                offset: Some(CHUNK_HEADER as u64),
            });
            cx.identity(identity);
        }
        Ok(())
    }
}

fn camel(name: &str) -> &'static str {
    match name {
        "metadata_version" => "metadataVersion",
        _ => "compatVersion",
    }
}
