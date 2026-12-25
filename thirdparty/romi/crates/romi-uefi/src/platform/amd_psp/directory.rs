//! Reading the PSP, BIOS, combo and image slot tables of an AMD flash image,
//! as laid out in UEFITool's `amd_psp_directory.h`.

use romi_core::*;

/// Directory entries that are read from one table. Real tables hold tens.
const MAX_ENTRIES: u32 = 1024;
/// The size of one of the four cookie, checksum, count and information words.
const HEADER_SIZE: usize = 16;
const COMBO_HEADER_SIZE: usize = 32;
const PSP_ENTRY_SIZE: usize = 16;
const BIOS_ENTRY_SIZE: usize = 24;
const COMBO_ENTRY_SIZE: usize = 16;
pub(super) const ISH_SIZE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Table {
    Psp,
    Bios,
    Combo,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Cookie {
    pub text: &'static str,
    pub table: Table,
    /// One for the first level, two for the second.
    pub level: u8,
}

pub(super) fn cookie(data: &[u8]) -> Option<Cookie> {
    let (text, table, level) = match data.get(..4)? {
        b"$PSP" => ("$PSP", Table::Psp, 1),
        b"$PL2" => ("$PL2", Table::Psp, 2),
        b"$BHD" => ("$BHD", Table::Bios, 1),
        b"$BL2" => ("$BL2", Table::Bios, 2),
        b"2PSP" => ("2PSP", Table::Combo, 1),
        b"2BHD" => ("2BHD", Table::Combo, 1),
        _ => return None,
    };
    Some(Cookie { text, table, level })
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Entry {
    pub kind: u8,
    /// The sub program of a PSP entry, or the region type of a BIOS entry.
    pub sub: u8,
    pub flags: u16,
    pub size: u32,
    /// The address as stored, with its mode in the upper two bits.
    pub address: u64,
    /// Where a BIOS entry is copied to.
    pub destination: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ComboEntry {
    pub id_select: u32,
    pub id: u32,
    pub address: u32,
}

pub(super) struct Directory {
    pub cookie: Cookie,
    pub checksum: u32,
    pub checksum_valid: bool,
    /// The information word of the header, which combo tables use otherwise.
    pub info: u32,
    /// Size of the header and the entries.
    pub size: usize,
    pub entries: Vec<Entry>,
    pub combo: Vec<ComboEntry>,
}

impl Directory {
    /// The address mode of the entries that do not state their own.
    pub fn mode(&self) -> u8 {
        let shift = if self.info >> 31 == 0 { 29 } else { 24 };
        ((self.info >> shift) & 3) as u8
    }
}

/// Fletcher-32 over little-endian 16-bit words, started with all ones, which is
/// what AMD uses for its tables.
pub(super) fn fletcher32(data: &[u8]) -> u32 {
    let mut low: u32 = 0xffff;
    let mut high: u32 = 0xffff;
    for block in data.as_chunks::<2>().0.chunks(359) {
        for word in block {
            low = low.wrapping_add(u32::from(u16::from_le_bytes(*word)));
            high = high.wrapping_add(low);
        }
        low = (low & 0xffff) + (low >> 16);
        high = (high & 0xffff) + (high >> 16);
    }
    low = (low & 0xffff) + (low >> 16);
    high = (high & 0xffff) + (high >> 16);
    (high << 16) | (low & 0xffff)
}

/// Reads the table at the start of `data`.
pub(super) fn read(data: &[u8]) -> Result<Directory> {
    let cookie = cookie(data).ok_or_else(|| Error::malformed("no directory cookie"))?;
    let mut reader = Reader::at(data, 4)?;
    let checksum = reader.u32_le()?;
    let count = reader.u32_le()?;
    let info = reader.u32_le()?;
    if count > MAX_ENTRIES {
        return Err(Error::malformed("the directory lists too many entries"));
    }
    let count = count as usize;
    let (header, entry) = match cookie.table {
        Table::Psp => (HEADER_SIZE, PSP_ENTRY_SIZE),
        Table::Bios => (HEADER_SIZE, BIOS_ENTRY_SIZE),
        Table::Combo => (COMBO_HEADER_SIZE, COMBO_ENTRY_SIZE),
    };
    let size = header + count * entry;
    let body = data
        .get(..size)
        .ok_or_else(|| Error::truncated("the directory reaches past the end of the data"))?;
    let checksum_valid = body.get(8..).map(fletcher32) == Some(checksum);
    reader.seek(header)?;
    let mut entries = Vec::new();
    let mut combo = Vec::new();
    for _ in 0..count {
        match cookie.table {
            Table::Psp | Table::Bios => {
                let kind = reader.u8()?;
                let sub = reader.u8()?;
                let flags = reader.u16_le()?;
                let size = reader.u32_le()?;
                let address = reader.u64_le()?;
                let destination = match cookie.table {
                    Table::Bios => Some(reader.u64_le()?),
                    _ => None,
                };
                entries.push(Entry {
                    kind,
                    sub,
                    flags,
                    size,
                    address,
                    destination,
                });
            }
            Table::Combo => {
                let id_select = reader.u32_le()?;
                let id = reader.u32_le()?;
                let address = reader.u32_le()?;
                reader.skip(4)?;
                combo.push(ComboEntry {
                    id_select,
                    id,
                    address,
                });
            }
        }
    }
    Ok(Directory {
        cookie,
        checksum,
        checksum_valid,
        info,
        size,
        entries,
        combo,
    })
}

/// The address of the second level table named by an image slot header, when
/// its checksum holds.
pub(super) fn slot_header(data: &[u8]) -> Option<u32> {
    let table = data.get(..ISH_SIZE)?;
    let mut reader = Reader::new(table);
    let checksum = reader.u32_le().ok()?;
    let address = Reader::at(table, 16).ok()?.u32_le().ok()?;
    (fletcher32(table.get(4..)?) == checksum).then_some(address)
}
