//! `$CPD` code partition directories, which list a partition's manifest,
//! metadata and modules.

use super::manifest::{self, Manifest};
use romi_core::*;
use serde_json::json;

pub(super) const SIGNATURE: &[u8] = b"$CPD";
const ENTRY_SIZE: usize = 24;
/// Most modules listed. Real partitions have up to about two hundred.
const MAX_ENTRIES: u32 = 512;
const OFFSET_MASK: u32 = 0x01ff_ffff;
const HUFFMAN: u32 = 0x0200_0000;

pub(super) struct Module {
    pub name: String,
    pub offset: u32,
    pub length: u32,
    pub huffman: bool,
}

pub(super) struct Directory {
    pub header_version: u8,
    pub short_name: Option<String>,
    pub modules: Vec<Module>,
    /// The manifest of the partition, the first entry whose name ends in
    /// `.man`.
    pub manifest: Option<Manifest>,
}

pub(super) fn read(data: &[u8]) -> Result<Directory> {
    let mut reader = Reader::new(data);
    if reader.take(4)? != SIGNATURE {
        return Err(Error::malformed("no code partition directory signature"));
    }
    let count = reader.u32_le()?;
    let header_version = reader.u8()?;
    let _entry_version = reader.u8()?;
    let header_length = reader.u8()?;
    reader.skip(1)?;
    let short_name = manifest::name(reader.take(4)?);
    if !matches!(header_version, 1 | 2) {
        return Err(Error::new(
            Code::FormatUnsupported,
            format!("code partition directory version {header_version} is not supported"),
        ));
    }
    if count > MAX_ENTRIES {
        return Err(Error::malformed("the directory lists too many entries"));
    }
    reader.seek(header_length)?;
    let mut modules = Vec::new();
    let mut manifest = None;
    for _ in 0..count {
        let mut entry = Reader::new(reader.take(ENTRY_SIZE)?);
        let name = manifest::name(entry.take(12)?).unwrap_or_default();
        let place = entry.u32_le()?;
        let length = entry.u32_le()?;
        let module = Module {
            offset: place & OFFSET_MASK,
            huffman: place & HUFFMAN != 0,
            length,
            name,
        };
        if manifest.is_none() && module.name.ends_with(".man") {
            manifest = data.get(module.offset as usize..).and_then(manifest::read);
        }
        modules.push(module);
    }
    Ok(Directory {
        header_version,
        short_name,
        modules,
        manifest,
    })
}

impl Directory {
    pub fn describe(&self, cx: &mut Cx<'_>) {
        cx.attr("directoryVersion", self.header_version);
        cx.attr_opt("directoryName", self.short_name.clone());
        let modules: Vec<_> = self
            .modules
            .iter()
            .map(|module| {
                json!({
                    "name": module.name,
                    "offset": module.offset,
                    "length": module.length,
                    "huffman": module.huffman,
                })
            })
            .collect();
        cx.attr("modules", modules);
    }
}
