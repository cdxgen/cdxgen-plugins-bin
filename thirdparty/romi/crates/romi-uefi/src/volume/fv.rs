//! `uefi-volume`: a firmware volume (PI volume 3, "Firmware Volume Format").

use super::ffs;
use super::guid::{self, Guid};
use romi_core::{
    Child, Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Mode, Origin, Parser, Reader,
    Result,
};
use serde_json::{Value, json};

const SIGNATURE: &[u8] = b"_FVH";
const SIGNATURE_OFFSET: usize = 40;
/// EFI_FIRMWARE_VOLUME_HEADER up to the block map.
const FIXED_HEADER: usize = 56;
/// EFI_FVB2_ERASE_POLARITY: erased bits read as one.
const ERASE_POLARITY: u32 = 0x800;
/// Most block map entries that are listed.
const MAX_BLOCKS: usize = 64;

pub struct Volume;

const MAGICS: &[Magic] = &[Magic {
    bytes: SIGNATURE,
    offset: SIGNATURE_OFFSET,
    align: 8,
}];

struct Header {
    file_system: Guid,
    length: u64,
    attributes: u32,
    header_length: usize,
    ext_header: usize,
    revision: u8,
}

fn header(data: &[u8]) -> Result<Header> {
    let mut reader = Reader::new(data);
    reader.skip(16)?;
    let file_system = Guid::read(&mut reader)?;
    let length = reader.u64_le()?;
    if reader.take(4)? != SIGNATURE {
        return Err(Error::malformed("there is no firmware volume signature"));
    }
    let attributes = reader.u32_le()?;
    let header_length = usize::from(reader.u16_le()?);
    reader.skip(2)?;
    let ext_header = usize::from(reader.u16_le()?);
    reader.skip(1)?;
    Ok(Header {
        file_system,
        length,
        attributes,
        header_length,
        ext_header,
        revision: reader.u8()?,
    })
}

/// The 16-bit words of the header add up to zero.
fn checksum_holds(data: &[u8], length: usize) -> bool {
    data.get(..length).is_some_and(|header| {
        header.as_chunks::<2>().0.iter().fold(0u16, |sum, word| {
            sum.wrapping_add(u16::from_le_bytes(*word))
        }) == 0
    })
}

impl Parser for Volume {
    fn format(&self) -> Format {
        Format {
            id: "uefi-volume",
            kind: Kind::Volume,
            version: 1,
            description: "UEFI firmware volume",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let header = header(data).ok()?;
        let plausible = header.header_length >= FIXED_HEADER + 8
            && header.header_length.is_multiple_of(2)
            && header.length >= header.header_length as u64
            && matches!(header.revision, 1 | 2)
            && checksum_holds(data, header.header_length);
        plausible.then(|| Match::new(Confidence::High, Some(header.length)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let header = header(&data)?;
        if header.header_length < FIXED_HEADER || header.header_length > data.len() {
            return Err(Error::truncated("the volume header does not fit"));
        }
        if !checksum_holds(&data, header.header_length) {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "the volume header checksum is wrong",
            ));
        }
        cx.attr("fileSystem", header.file_system.to_string());
        cx.attr("revision", header.revision);
        cx.attr("attributes", format!("0x{:08x}", header.attributes));
        cx.attr("volumeLength", header.length);
        blocks(cx, &data, &header)?;

        let available = data.len() as u64;
        if header.length > available {
            cx.diag(Error::truncated("the volume is longer than its data"));
        }
        let length = usize::try_from(header.length.min(available)).unwrap_or(data.len());
        if length < header.header_length {
            return Err(Error::malformed("the volume is shorter than its header"));
        }

        let files_start = extended_header(cx, &data, &header)?;
        let erased = if header.attributes & ERASE_POLARITY != 0 {
            0xff
        } else {
            0
        };
        match header.file_system {
            guid::FFS1 | guid::FFS2 | guid::FFS3 => {
                cx.attr("fileSystemName", file_system_name(header.file_system));
                let layout = ffs::Layout {
                    erased,
                    large_files: header.file_system == guid::FFS3,
                };
                ffs::files(cx, &data, files_start, length, layout)?;
            }
            guid::NV_DATA => {
                cx.attr("fileSystemName", "nv-data");
                body(cx, header.header_length, length, Mode::As("uefi-variables"))?;
            }
            _ => {
                cx.diag(Error::new(
                    Code::FormatUnsupported,
                    format!(
                        "the volume uses the unknown file system {}",
                        header.file_system
                    ),
                ));
                body(cx, header.header_length, length, Mode::Search)?;
            }
        }
        if length < data.len() {
            cx.gap(length..data.len())?;
        }
        Ok(())
    }
}

fn file_system_name(file_system: Guid) -> &'static str {
    match file_system {
        guid::FFS1 => "ffs1",
        guid::FFS2 => "ffs2",
        _ => "ffs3",
    }
}

/// The bytes after the header, for volumes that hold no files.
fn body(cx: &mut Cx<'_>, start: usize, end: usize, mode: Mode) -> Result<()> {
    let child = Child::new(Kind::Region, "unknown");
    cx.child(child, start as u64, (end - start) as u64, |cx| {
        cx.descend(mode)
    })
}

/// Lists the block map, which must describe the whole volume.
fn blocks(cx: &mut Cx<'_>, data: &[u8], header: &Header) -> Result<()> {
    let map = data
        .get(FIXED_HEADER..header.header_length)
        .unwrap_or_default();
    let mut reader = Reader::new(map);
    let mut listed: Vec<Value> = Vec::new();
    let mut total = 0u64;
    let mut ended = false;
    while reader.remaining() >= 8 {
        cx.tick()?;
        let (count, size) = (reader.u32_le()?, reader.u32_le()?);
        if count == 0 && size == 0 {
            ended = true;
            break;
        }
        total = total.saturating_add(u64::from(count) * u64::from(size));
        if listed.len() < MAX_BLOCKS {
            listed.push(json!({"count": count, "size": size}));
        }
    }
    cx.attr("blockMap", listed);
    if !ended {
        cx.diag(Error::malformed("the block map has no terminator"));
    } else if total != header.length {
        cx.diag(Error::malformed(
            "the block map does not add up to the volume length",
        ));
    }
    Ok(())
}

/// Reads the extended header and returns where the files start.
fn extended_header(cx: &mut Cx<'_>, data: &[u8], header: &Header) -> Result<usize> {
    let mut start = header.header_length;
    if header.ext_header != 0 {
        let mut reader = Reader::at(data, header.ext_header)?;
        let name = Guid::read(&mut reader)?;
        let size = reader.u32_le()?;
        cx.attr("volumeName", name.to_string());
        let end = usize::try_from(size)
            .ok()
            .filter(|size| *size >= 20)
            .and_then(|size| header.ext_header.checked_add(size))
            .filter(|end| *end <= data.len());
        match end {
            Some(end) => start = start.max(end),
            None => cx.diag(Error::malformed("the extended header has a wrong size")),
        }
    }
    Ok(start.next_multiple_of(8))
}
