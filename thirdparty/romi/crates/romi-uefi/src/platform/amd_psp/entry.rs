//! The files that the directories list.

use super::directory::{Directory, Entry, Table};
use super::names::{BIOS_TYPES, PSP_TYPES};
use romi_core::*;
use serde_json::json;

/// PSP entry types that point to further tables, and the BIOS type that does.
const PSP_TABLE_POINTERS: [u8; 4] = [0x40, 0x48, 0x49, 0x4a];
const BIOS_TABLE_POINTER: u8 = 0x70;
/// The BIOS binary and the CPU microcode patch of a BIOS directory.
const BIOS_BINARY: u8 = 0x62;
const BIOS_MICROCODE: u8 = 0x66;
/// The header in front of a compressed BIOS binary.
const COMPRESSED_HEADER: usize = 0x100;
const COMPRESSED_SIZE_AT: usize = 20;
/// The signature of the header of a PSP file.
const PSP_FILE_SIGNATURE: &[u8; 4] = b"$PS1";
const PSP_FILE_HEADER: usize = 0x100;

pub(super) fn is_table_pointer(table: Table, kind: u8) -> bool {
    match table {
        Table::Psp => PSP_TABLE_POINTERS.contains(&kind),
        Table::Bios => kind == BIOS_TABLE_POINTER,
        Table::Combo => false,
    }
}

fn name(table: Table, kind: u8) -> Option<&'static str> {
    let names = match table {
        Table::Bios => BIOS_TYPES,
        _ => PSP_TYPES,
    };
    names.iter().find(|(known, _)| *known == kind).map(|n| n.1)
}

pub(super) fn describe_table(cx: &mut Cx<'_>, table: &Directory) {
    cx.attr("level", table.cookie.level);
    cx.attr("checksum", format!("0x{:08x}", table.checksum));
    if table.cookie.table != Table::Combo {
        cx.attr("additionalInfo", format!("0x{:08x}", table.info));
        cx.attr("additionalInfoVersion", table.info >> 31);
        cx.attr("addressMode", table.mode());
        cx.attr("entryCount", table.entries.len());
        // Entries without data, such as the fuse chain, give only their value.
        let values: Vec<_> = table
            .entries
            .iter()
            .filter(|entry| entry.size == u32::MAX || entry.size == 0)
            .map(|entry| {
                json!({"entryType": format!("0x{:02x}", entry.kind), "value": format!("0x{:x}", entry.address)})
            })
            .collect();
        if !values.is_empty() {
            cx.attr("entriesWithoutData", values);
        }
    } else {
        let ids: Vec<_> = table
            .combo
            .iter()
            .map(|entry| {
                json!({
                    "idSelect": entry.id_select,
                    "id": format!("0x{:08x}", entry.id),
                    "address": format!("0x{:08x}", entry.address),
                })
            })
            .collect();
        cx.attr("entryCount", ids.len());
        cx.attr("entries", ids);
    }
    if !table.checksum_valid {
        cx.diag(Error::new(
            Code::ChecksumMismatch,
            "the directory checksum does not match",
        ));
    }
}

/// An entry that has data in the image.
pub(super) struct Listed {
    table: Table,
    entry: Entry,
    directory: usize,
    /// The bytes the entry occupies in the flash.
    pub size: usize,
    compressed: bool,
}

impl Listed {
    pub fn new(table: Table, entry: Entry, data: &[u8], start: usize, directory: usize) -> Self {
        let mut size = entry.size as usize;
        let compressed = table == Table::Bios && entry.flags & 0x8 != 0;
        if compressed {
            // The entry states the unpacked size, and the header the packed one.
            let packed = start
                .checked_add(COMPRESSED_SIZE_AT)
                .and_then(|at| Reader::at(data, at).ok())
                .and_then(|mut reader| reader.u32_le().ok());
            if let Some(packed) = packed {
                size = (packed as usize).saturating_add(COMPRESSED_HEADER);
            }
        }
        Self {
            table,
            entry,
            directory,
            size,
            compressed,
        }
    }

    pub fn open(&self, cx: &mut Cx<'_>, offset: usize, size: usize) -> Result<()> {
        let kind = self.entry.kind;
        let label =
            name(self.table, kind).map_or_else(|| format!("type 0x{kind:02x}"), str::to_owned);
        let child = Child::new(Kind::Blob, "amd-psp-entry").name(label);
        cx.child(child, offset as u64, size as u64, |cx| self.describe(cx))
    }

    fn describe(&self, cx: &mut Cx<'_>) -> Result<()> {
        let entry = self.entry;
        cx.attr("entryType", format!("0x{:02x}", entry.kind));
        cx.attr_opt("typeName", name(self.table, entry.kind));
        cx.attr(
            "directory",
            if self.table == Table::Bios {
                "bios"
            } else {
                "psp"
            },
        );
        cx.attr("directoryOffset", format!("0x{:x}", self.directory));
        cx.attr("subProgram", entry.sub);
        cx.attr("flags", format!("0x{:04x}", entry.flags));
        cx.attr("size", entry.size);
        cx.attr("location", format!("0x{:x}", entry.address));
        if let Some(destination) = entry.destination {
            cx.attr("destination", format!("0x{destination:x}"));
        }
        let data = cx.data().clone();
        psp_file(cx, &data);
        if self.compressed {
            cx.attr("compressed", true);
            let stream = data.get(COMPRESSED_HEADER..).unwrap_or_default();
            let decoded = cx.decode(Algo::Zlib, stream)?;
            cx.set_decoded(Algo::Zlib, decoded.data);
            return cx.descend(Mode::Search);
        }
        if self.table == Table::Bios {
            match entry.kind {
                BIOS_BINARY => return cx.descend(Mode::Search),
                BIOS_MICROCODE => return cx.descend(Mode::As("amd-microcode")),
                _ => {}
            }
        }
        Ok(())
    }
}

/// The fields of the `$PS1` header of a signed PSP file.
fn psp_file(cx: &mut Cx<'_>, data: &[u8]) {
    let Some(header) = data.get(..PSP_FILE_HEADER) else {
        return;
    };
    if header.get(0x10..0x14) != Some(PSP_FILE_SIGNATURE.as_slice()) {
        return;
    }
    let word = |at: usize| Reader::at(header, at).and_then(|mut r| r.u32_le()).ok();
    cx.attr_opt("signedSize", word(0x14));
    cx.attr_opt("encrypted", word(0x18).map(|value| value == 1));
    cx.attr_opt("signatureType", word(0x34));
    cx.attr_opt("uncompressedSize", word(0x50).filter(|size| *size != 0));
    cx.attr_opt("compressedSize", word(0x54).filter(|size| *size != 0));
}
