//! AMD's embedded firmware structure and the PSP and BIOS directories it
//! points to. AMD publishes no specification of them; the layouts and the type
//! names are those of UEFITool's BSD licensed `common/formats/amd` headers.

mod agesa;
mod directory;
mod entry;
mod names;
#[cfg(test)]
mod tests;

use super::util::erased;
use directory::{Directory, Table};
use romi_core::*;
use std::collections::{BTreeMap, BTreeSet};

const SIGNATURE: u32 = 0x55aa_55aa;
/// Where the structure may be, counted from the start of the flash.
const LOCATIONS: [u32; 7] = [
    0x02_0000, 0xfa_0000, 0xf2_0000, 0xe2_0000, 0xc2_0000, 0x82_0000, 0x12_0000,
];
/// Flash is mapped below 4 GB in windows of 16 MB.
const MAPPING_BASE: u32 = 0xff00_0000;
const WINDOW: u32 = 0x100_0000;
/// The offsets of the directory pointers in the structure, with their names.
const POINTERS: [(usize, &str); 7] = [
    (0x10, "pspDirectory"),
    (0x14, "newPspDirectory"),
    (0x18, "bios0Directory"),
    (0x1c, "bios1Directory"),
    (0x20, "bios2Directory"),
    (0x28, "bios3Directory"),
    (0x2c, "backupPspDirectory"),
];
const FIRMWARE_POINTERS: [(usize, &str); 4] = [
    (0x04, "imcFirmware"),
    (0x08, "gecFirmware"),
    (0x0c, "xhciFirmware"),
    (0x30, "promontoryFirmware"),
];
const STRUCTURE_SIZE: u64 = 0x50;
/// Most tables and listed files of one image.
const MAX_TABLES: usize = 64;
const MAX_PARTS: usize = 4096;

/// Where the data of the node sits in the flash, and how large the flash is.
#[derive(Clone, Copy)]
struct Flash {
    base: u32,
    size: u32,
    length: usize,
}

impl Flash {
    fn new(base: u32, length: usize) -> Self {
        let size = if base == 0 {
            u32::try_from(length)
                .ok()
                .and_then(u32::checked_next_power_of_two)
                .map_or(WINDOW * 2, |size| size.clamp(0x1_0000, WINDOW * 2))
        } else {
            WINDOW
        };
        Self { base, size, length }
    }

    fn local(&self, flash: u64) -> Option<usize> {
        let offset = flash.checked_sub(u64::from(self.base))?;
        usize::try_from(offset)
            .ok()
            .filter(|offset| *offset < self.length)
    }

    /// The position in the data of a physical address or a flash offset.
    fn physical(&self, address: u32) -> Option<usize> {
        let offset = if address >= MAPPING_BASE {
            address & (self.size.min(WINDOW) - 1)
        } else {
            address & (self.size - 1)
        };
        self.local(u64::from(offset))
    }

    /// Resolves the location of a directory entry. The mode of the directory
    /// applies, unless it is relative to the table or slot, then the entry's
    /// does. Slot relative locations are not resolved.
    fn resolve(&self, address: u64, directory_mode: u8, directory: usize) -> Option<usize> {
        let low = u32::try_from(address & 0xffff_ffff).ok()?;
        let entry_mode = (address >> 62) as u8;
        let mode = match directory_mode {
            2 | 3 => entry_mode,
            mode => mode,
        };
        match mode {
            0 => self.physical(low),
            1 if low >= MAPPING_BASE => self.physical(low),
            1 => self.local(u64::from(low)),
            2 => directory
                .checked_add(usize::try_from(low).ok()?)
                .filter(|at| *at < self.length),
            _ => None,
        }
    }
}

fn pointer(data: &[u8], structure: usize, offset: usize) -> Option<u32> {
    let value = Reader::at(data, structure.checked_add(offset)?)
        .ok()?
        .u32_le()
        .ok()?;
    (value != 0 && value != u32::MAX).then_some(value)
}

fn has_signature(data: &[u8], at: usize) -> bool {
    Reader::at(data, at)
        .and_then(|mut reader| reader.u32_le())
        .is_ok_and(|word| word == SIGNATURE)
}

fn points_to_table(data: &[u8], structure: usize, flash: Flash) -> bool {
    POINTERS.iter().any(|(offset, _)| {
        pointer(data, structure, *offset)
            .and_then(|address| flash.physical(address))
            .and_then(|at| data.get(at..))
            .is_some_and(|table| directory::cookie(table).is_some())
    })
}

/// The position of the structure and the flash offset of the data.
fn locate(data: &[u8]) -> Option<(usize, Flash)> {
    if has_signature(data, 0) {
        return std::iter::once(0)
            .chain(LOCATIONS)
            .map(|base| Flash::new(base, data.len()))
            .find(|flash| points_to_table(data, 0, *flash))
            .map(|flash| (0, flash));
    }
    let flash = Flash::new(0, data.len());
    LOCATIONS
        .iter()
        .filter_map(|at| usize::try_from(*at).ok())
        .find(|at| has_signature(data, *at) && points_to_table(data, *at, flash))
        .map(|at| (at, flash))
}

pub(super) struct AmdPsp;

const MAGIC: [u8; 4] = [0xaa, 0x55, 0xaa, 0x55];
const MAGICS: &[Magic] = &[
    magic(0, 0),
    magic(0x02_0000, 0x1000),
    magic(0xfa_0000, 0x1000),
    magic(0xf2_0000, 0x1000),
    magic(0xe2_0000, 0x1000),
    magic(0xc2_0000, 0x1000),
    magic(0x82_0000, 0x1000),
    magic(0x12_0000, 0x1000),
];

const fn magic(offset: usize, align: usize) -> Magic {
    Magic {
        bytes: &MAGIC,
        offset,
        align,
    }
}

impl Parser for AmdPsp {
    fn format(&self) -> Format {
        Format {
            id: "amd-psp",
            kind: Kind::Image,
            version: 1,
            description: "AMD embedded firmware structure, PSP and BIOS directories",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        locate(data).map(|_| Match::new(Confidence::High, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let Some((structure, flash)) = locate(&data) else {
            return Err(Error::new(
                Code::FormatUnsupported,
                "no embedded firmware structure that leads to a directory",
            ));
        };
        cx.attr("embeddedFirmwareOffset", format!("0x{structure:x}"));
        cx.attr("flashOffset", format!("0x{:x}", flash.base));
        for (offset, name) in FIRMWARE_POINTERS.iter().chain(&POINTERS) {
            if let Some(value) = pointer(&data, structure, *offset) {
                cx.attr(name, format!("0x{value:08x}"));
            }
        }
        agesa::report(cx, &data);

        let mut walk = Walk::default();
        for (offset, _) in POINTERS {
            if let Some(at) = pointer(&data, structure, offset).and_then(|a| flash.physical(a)) {
                walk.queue.push(at);
            }
        }
        walk.collect(cx, &data, flash)?;
        walk.emit(cx, &data, structure)
    }
}

enum Part {
    Structure,
    Table(Box<Directory>),
    Entry(entry::Listed),
}

#[derive(Default)]
struct Walk {
    queue: Vec<usize>,
    visited: BTreeSet<usize>,
    /// Parts by offset and size, so that files that two tables list appear once.
    parts: BTreeMap<(usize, usize, u8), Part>,
    unresolved: u64,
}

impl Walk {
    fn collect(&mut self, cx: &mut Cx<'_>, data: &[u8], flash: Flash) -> Result<()> {
        while let Some(at) = self.queue.pop() {
            cx.tick()?;
            if !self.visited.insert(at) {
                continue;
            }
            if self.visited.len() > MAX_TABLES {
                cx.diag(Error::new(Code::ItemLimit, "too many directories"));
                break;
            }
            let Some(table) = data.get(at..) else {
                continue;
            };
            if directory::cookie(table).is_none() {
                if let Some(address) = directory::slot_header(table) {
                    self.follow(flash.physical(address));
                } else {
                    cx.diag(Error::malformed(format!(
                        "no directory or slot header at offset {at:#x}"
                    )));
                }
                continue;
            }
            let read = directory::read(table);
            let Some(found) = cx.keep(read)? else {
                continue;
            };
            self.entries(cx, data, flash, at, &found)?;
            self.parts
                .insert((at, found.size, 0), Part::Table(Box::new(found)));
        }
        Ok(())
    }

    fn follow(&mut self, at: Option<usize>) {
        match at {
            Some(at) => self.queue.push(at),
            None => self.unresolved += 1,
        }
    }

    fn entries(
        &mut self,
        cx: &mut Cx<'_>,
        data: &[u8],
        flash: Flash,
        at: usize,
        directory: &Directory,
    ) -> Result<()> {
        for entry in &directory.combo {
            cx.tick()?;
            self.follow(flash.physical(entry.address));
        }
        let mode = directory.mode();
        for listed in &directory.entries {
            cx.tick()?;
            let table = directory.cookie.table;
            if entry::is_table_pointer(table, listed.kind) {
                self.follow(flash.resolve(listed.address, mode, at));
                continue;
            }
            if listed.size == u32::MAX || listed.size == 0 {
                continue;
            }
            let Some(start) = flash.resolve(listed.address, mode, at) else {
                self.unresolved += 1;
                continue;
            };
            if self.parts.len() >= MAX_PARTS {
                cx.diag(Error::new(Code::ItemLimit, "too many directory entries"));
                break;
            }
            let listed = entry::Listed::new(table, *listed, data, start, at);
            let order = if table == Table::Psp { 1 } else { 2 };
            self.parts
                .entry((start, listed.size, order))
                .or_insert(Part::Entry(listed));
        }
        Ok(())
    }

    fn emit(mut self, cx: &mut Cx<'_>, data: &[u8], structure: usize) -> Result<()> {
        if self.unresolved > 0 {
            cx.diag(Error::truncated(format!(
                "{} locations are outside the data or use a mode that is not resolved",
                self.unresolved
            )));
        }
        let size = (STRUCTURE_SIZE as usize).min(data.len().saturating_sub(structure));
        self.parts.insert((structure, size, 0), Part::Structure);
        let mut covered = 0;
        for ((offset, size, _), part) in self.parts {
            cx.tick()?;
            if offset > covered {
                between(cx, data, covered, offset)?;
            }
            let available = data.len().saturating_sub(offset);
            if size > available {
                cx.diag(Error::truncated(format!(
                    "the entry at offset {offset:#x} reaches past the end of the data"
                )));
            }
            let size = size.min(available);
            covered = covered.max(offset + size);
            match part {
                Part::Structure => {
                    let child = Child::new(Kind::Section, "amd-firmware-structure");
                    cx.child(child, offset as u64, size as u64, |_| Ok(()))?;
                }
                Part::Table(table) => {
                    let child =
                        Child::new(Kind::Section, "amd-psp-directory").name(table.cookie.text);
                    cx.child(child, offset as u64, size as u64, |cx| {
                        entry::describe_table(cx, &table);
                        Ok(())
                    })?;
                }
                Part::Entry(listed) => listed.open(cx, offset, size)?,
            }
        }
        if covered < data.len() {
            between(cx, data, covered, data.len())?;
        }
        Ok(())
    }
}

/// Bytes that no table lists, searched for other formats unless erased.
fn between(cx: &mut Cx<'_>, data: &[u8], from: usize, to: usize) -> Result<()> {
    if data
        .get(from..to)
        .is_some_and(|bytes| erased(bytes).is_some())
    {
        return cx.gap(from..to);
    }
    let child = Child::new(Kind::Blob, "unknown");
    cx.child(child, from as u64, (to - from) as u64, |cx| {
        cx.descend(Mode::Search)
    })
}
