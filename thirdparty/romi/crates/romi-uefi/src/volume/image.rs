//! The headers of PE32, PE32+ and TE executables: the PE/COFF specification,
//! and "TE Image Format" in PI volume 1. Nothing here opens nodes.

use romi_core::{Error, Reader, Result, lossy};

/// Most sections of an image that are read.
const MAX_SECTIONS: usize = 96;
/// Most debug directory entries that are read.
const MAX_DEBUG_ENTRIES: usize = 16;
/// Longest debug path that is kept.
const MAX_PATH: usize = 1024;
/// Where the PE header of a plausible image can start. EDK II runtime drivers
/// for AArch64 put it just below 64 KiB.
const MAX_PE_OFFSET: u32 = 1 << 20;

const DEBUG_ENTRY: usize = 28;
const DEBUG_TYPE_CODEVIEW: u32 = 2;
const TE_HEADER: usize = 40;

/// One entry of the section table.
#[derive(Debug, Clone)]
pub struct SectionHeader {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    Pe32,
    Pe32Plus,
    Te,
}

#[derive(Debug)]
pub struct Image {
    pub flavor: Flavor,
    pub machine: u16,
    pub subsystem: u16,
    /// Zero in reproducible builds, and absent in TE.
    pub timestamp: u32,
    pub sections: Vec<SectionHeader>,
    pub debug_path: Option<String>,
    /// File offset and size of the certificate table.
    pub certificates: Option<(u32, u32)>,
    /// Where the headers and the last section end in the file.
    pub end: u64,
    /// Set when the image says something that cannot be followed.
    pub problem: Option<Error>,
}

/// What the headers need to map a virtual address to the file.
struct Layout {
    /// Bytes that a TE image dropped from the front of the original file.
    adjust: i64,
    size_of_headers: u32,
}

impl Image {
    pub fn pe(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        if reader.take(2)? != b"MZ" {
            return Err(Error::malformed("there is no MZ signature"));
        }
        reader.seek(0x3c)?;
        let pe_offset = reader.u32_le()?;
        if !(0x40..=MAX_PE_OFFSET).contains(&pe_offset) {
            return Err(Error::malformed("the PE header offset is implausible"));
        }
        reader.seek(pe_offset)?;
        if reader.take(4)? != b"PE\0\0" {
            return Err(Error::malformed("there is no PE signature"));
        }
        let machine = reader.u16_le()?;
        let count = reader.u16_le()?;
        let timestamp = reader.u32_le()?;
        reader.skip(8)?;
        let optional_size = usize::from(reader.u16_le()?);
        reader.skip(2)?;
        let optional = reader.take(optional_size)?;
        let sections_start = reader.pos();

        let mut header = Reader::new(optional);
        let flavor = match header.u16_le()? {
            0x10b => Flavor::Pe32,
            0x20b => Flavor::Pe32Plus,
            _ => return Err(Error::malformed("the optional header magic is unknown")),
        };
        header.seek(60)?;
        let size_of_headers = header.u32_le()?;
        header.seek(68)?;
        let subsystem = header.u16_le()?;
        let count_offset = if flavor == Flavor::Pe32 { 92 } else { 108 };
        header.seek(count_offset)?;
        let directories = header.u32_le()?;
        let mut directory = |index: u32| -> Option<(u32, u32)> {
            if index >= directories {
                return None;
            }
            header.seek(count_offset + 4 + index as usize * 8).ok()?;
            let entry = (header.u32_le().ok()?, header.u32_le().ok()?);
            (entry.1 != 0).then_some(entry)
        };
        let certificates = directory(4);
        let debug = directory(6);

        let layout = Layout {
            adjust: 0,
            size_of_headers,
        };
        let mut image = Image {
            flavor,
            machine,
            subsystem,
            timestamp,
            sections: Vec::new(),
            debug_path: None,
            certificates,
            end: u64::from(size_of_headers),
            problem: None,
        };
        image.read_sections(data, sections_start, count, &layout)?;
        if let Some((offset, size)) = certificates {
            image.end = image.end.max(u64::from(offset) + u64::from(size));
        }
        image.read_debug(data, debug, &layout);
        Ok(image)
    }

    pub fn te(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        if reader.take(2)? != b"VZ" {
            return Err(Error::malformed("there is no TE signature"));
        }
        let machine = reader.u16_le()?;
        let count = u16::from(reader.u8()?);
        let subsystem = u16::from(reader.u8()?);
        let stripped = reader.u16_le()?;
        reader.seek(24)?;
        reader.skip(8)?;
        let debug = (reader.u32_le()?, reader.u32_le()?);
        if usize::from(stripped) < TE_HEADER {
            return Err(Error::malformed("the stripped size is too small"));
        }
        let layout = Layout {
            adjust: TE_HEADER as i64 - i64::from(stripped),
            size_of_headers: 0,
        };
        let mut image = Image {
            flavor: Flavor::Te,
            machine,
            subsystem,
            timestamp: 0,
            sections: Vec::new(),
            debug_path: None,
            certificates: None,
            end: TE_HEADER as u64,
            problem: None,
        };
        image.read_sections(data, TE_HEADER, count, &layout)?;
        image.read_debug(data, (debug.1 != 0).then_some(debug), &layout);
        Ok(image)
    }

    fn read_sections(
        &mut self,
        data: &[u8],
        start: usize,
        count: u16,
        layout: &Layout,
    ) -> Result<()> {
        if count == 0 || usize::from(count) > MAX_SECTIONS {
            return Err(Error::malformed("the number of sections is implausible"));
        }
        let mut reader = Reader::at(data, start)?;
        for _ in 0..count {
            let name = lossy(reader.take(8)?);
            let virtual_size = reader.u32_le()?;
            let virtual_address = reader.u32_le()?;
            let raw_size = reader.u32_le()?;
            let raw_offset = reader.u32_le()?;
            reader.skip(16)?;
            if raw_size != 0 {
                let end = i64::from(raw_offset) + layout.adjust + i64::from(raw_size);
                self.end = self.end.max(u64::try_from(end).unwrap_or(0));
            }
            self.sections.push(SectionHeader {
                name,
                virtual_size,
                virtual_address,
                raw_size,
                raw_offset,
            });
        }
        Ok(())
    }

    /// The offset in the file of a virtual address.
    fn file_offset(&self, address: u32, layout: &Layout) -> Option<usize> {
        let original = self
            .sections
            .iter()
            .find_map(|section| {
                let size = section.virtual_size.max(section.raw_size);
                let within = address.checked_sub(section.virtual_address)?;
                (within < size).then(|| u64::from(section.raw_offset) + u64::from(within))
            })
            .or_else(|| (address < layout.size_of_headers).then(|| address.into()))?;
        usize::try_from(i64::try_from(original).ok()? + layout.adjust).ok()
    }

    /// The range of the file that a section occupies.
    pub fn section_range(&self, section: &SectionHeader, data: &[u8]) -> Option<(usize, usize)> {
        let adjust = if self.flavor == Flavor::Te {
            // TE section headers keep the offsets of the original file.
            data.get(6..8)
                .map(|b| TE_HEADER as i64 - i64::from(u16::from_le_bytes([b[0], b[1]])))?
        } else {
            0
        };
        let start = usize::try_from(i64::from(section.raw_offset) + adjust).ok()?;
        // The raw size is rounded up to the file alignment.
        let size = if section.virtual_size == 0 {
            section.raw_size
        } else {
            section.raw_size.min(section.virtual_size)
        };
        let size = usize::try_from(size).ok()?;
        (start.checked_add(size)? <= data.len()).then_some((start, size))
    }

    fn read_debug(&mut self, data: &[u8], directory: Option<(u32, u32)>, layout: &Layout) {
        let Some((address, size)) = directory else {
            return;
        };
        match self.codeview(data, address, size, layout) {
            Ok(path) => self.debug_path = path,
            Err(error) => self.problem = Some(error),
        }
    }

    fn codeview(
        &self,
        data: &[u8],
        address: u32,
        size: u32,
        layout: &Layout,
    ) -> Result<Option<String>> {
        let outside = || Error::malformed("the debug directory is outside the image");
        let start = self.file_offset(address, layout).ok_or_else(outside)?;
        let count = (size as usize / DEBUG_ENTRY).min(MAX_DEBUG_ENTRIES);
        for index in 0..count {
            let mut reader = Reader::at(data, start.saturating_add(index * DEBUG_ENTRY))?;
            reader.skip(12)?;
            let kind = reader.u32_le()?;
            let length = reader.u32_le()?;
            let address = reader.u32_le()?;
            let pointer = reader.u32_le()?;
            if kind != DEBUG_TYPE_CODEVIEW {
                continue;
            }
            // GenFw gives a file offset, but some images only set the address.
            let at = if pointer != 0 {
                usize::try_from(i64::from(pointer) + layout.adjust).ok()
            } else {
                self.file_offset(address, layout)
            };
            let record = at
                .and_then(|at| data.get(at..)?.get(..length as usize))
                .ok_or_else(outside)?;
            return codeview_path(record).map(Some);
        }
        Ok(None)
    }
}

/// The path in a CodeView record. RSDS is the current form, NB10 the older one
/// and MTOC what Apple's tools write.
fn codeview_path(record: &[u8]) -> Result<String> {
    let mut reader = Reader::new(record);
    let skip = match reader.take(4)? {
        b"RSDS" => 20,
        b"NB10" => 12,
        b"MTOC" => 16,
        _ => return Err(Error::malformed("the CodeView signature is unknown")),
    };
    reader.skip(skip)?;
    let rest = reader.rest();
    Ok(lossy(rest.get(..MAX_PATH).unwrap_or(rest)))
}

pub fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "ia32",
        0x8664 => "x86-64",
        0x01c0 => "arm",
        0x01c2 => "thumb",
        0x01c4 => "armnt",
        0xaa64 => "aarch64",
        0x0200 => "ia64",
        0x0ebc => "ebc",
        0x5032 => "riscv32",
        0x5064 => "riscv64",
        0x5128 => "riscv128",
        0x6232 => "loongarch32",
        0x6264 => "loongarch64",
        _ => "unknown",
    }
}

pub fn subsystem_name(subsystem: u16) -> &'static str {
    match subsystem {
        1 => "native",
        2 => "windows-gui",
        3 => "windows-console",
        10 => "efi-application",
        11 => "efi-boot-service-driver",
        12 => "efi-runtime-driver",
        13 => "efi-rom",
        _ => "unknown",
    }
}
