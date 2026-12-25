//! The sections of a file (PI volume 3, "Firmware File Section").

use super::depex;
use super::guid::{self, Guid};
use super::identity::Facts;
use super::image::Image;
use super::pe;
use romi_core::{Algo, Child, Code, Cx, Error, Kind, Mode, Reader, Result, utf16le};

const HEADER: usize = 4;
/// Sections of 16 MiB and more give their size in four more bytes.
const LARGE_HEADER: usize = 8;
const LARGE_SIZE: u32 = 0x00ff_ffff;
/// EDK II puts the size of the result and of the scratch buffer before the
/// Brotli data.
const BROTLI_HEADER: usize = 16;
/// EFI_GUIDED_SECTION_PROCESSING_REQUIRED.
const PROCESSING_REQUIRED: u16 = 0x01;

const COMPRESSION: u8 = 0x01;
const GUID_DEFINED: u8 = 0x02;
const DISPOSABLE: u8 = 0x03;
const PE32: u8 = 0x10;
const PIC: u8 = 0x11;
const TE: u8 = 0x12;
const DXE_DEPEX: u8 = 0x13;
const VERSION: u8 = 0x14;
const USER_INTERFACE: u8 = 0x15;
const VOLUME_IMAGE: u8 = 0x17;
const FREEFORM_SUBTYPE: u8 = 0x18;
const RAW: u8 = 0x19;
const PEI_DEPEX: u8 = 0x1b;
const MM_DEPEX: u8 = 0x1c;

struct Section {
    kind: u8,
    start: usize,
    header: usize,
    size: usize,
}

fn type_name(kind: u8) -> &'static str {
    match kind {
        COMPRESSION => "compression",
        GUID_DEFINED => "guid-defined",
        DISPOSABLE => "disposable",
        PE32 => "pe32",
        PIC => "pic",
        TE => "te",
        DXE_DEPEX => "dxe-depex",
        VERSION => "version",
        USER_INTERFACE => "user-interface",
        0x16 => "compatibility16",
        VOLUME_IMAGE => "firmware-volume-image",
        FREEFORM_SUBTYPE => "freeform-subtype-guid",
        RAW => "raw",
        PEI_DEPEX => "pei-depex",
        MM_DEPEX => "mm-depex",
        _ => "unknown",
    }
}

/// The header of the section at `start`, whose size fits the data.
fn section(data: &[u8], start: usize) -> Result<Section> {
    let mut reader = Reader::at(data, start)?;
    let mut size = reader.u24_le()?;
    let kind = reader.u8()?;
    let mut header = HEADER;
    if size == LARGE_SIZE {
        size = reader.u32_le()?;
        header = LARGE_HEADER;
    }
    let size = usize::try_from(size)
        .ok()
        .filter(|size| *size >= header && *size <= data.len() - start)
        .ok_or_else(|| {
            Error::truncated(format!(
                "the section at offset {start} has the impossible size {size}"
            ))
        })?;
    Ok(Section {
        kind,
        start,
        header,
        size,
    })
}

/// The user interface name among the sections from `start`, which names the
/// module before its image is described.
fn find_name(cx: &mut Cx<'_>, data: &[u8], start: usize) -> Result<Option<String>> {
    let mut at = start;
    while at < data.len() {
        cx.tick()?;
        let Ok(found) = section(data, at) else {
            break;
        };
        if found.kind == USER_INTERFACE {
            let text = data.get(at + found.header..at + found.size);
            return Ok(text.map(utf16le).filter(|name| !name.is_empty()));
        }
        at = (at + found.size).next_multiple_of(4);
    }
    Ok(None)
}

/// Opens a node for each section of `data` from `start`, and gathers what
/// they say about the module.
pub fn walk(cx: &mut Cx<'_>, data: &[u8], start: usize, facts: &mut Facts) -> Result<()> {
    if let Some(name) = find_name(cx, data, start)? {
        facts.ui_name.get_or_insert(name);
    }
    let mut at = start;
    while at < data.len() {
        cx.tick()?;
        let found = match section(data, at) {
            Ok(found) => found,
            Err(error) => {
                // Zeros or erased bytes may follow the last section.
                let rest = data.get(at..).unwrap_or_default();
                if rest.iter().any(|byte| !matches!(*byte, 0 | 0xff)) {
                    cx.diag(error);
                    cx.gap(at..data.len())?;
                }
                return Ok(());
            }
        };
        open(cx, &found, facts)?;
        // Sections start at multiples of 4 from the start of their file.
        at = (at + found.size).next_multiple_of(4);
    }
    Ok(())
}

fn open(cx: &mut Cx<'_>, found: &Section, facts: &mut Facts) -> Result<()> {
    let child = Child::new(Kind::Section, "ffs-section");
    cx.child(child, found.start as u64, found.size as u64, |cx| {
        cx.attr("type", type_name(found.kind));
        cx.attr("typeCode", format!("0x{:02x}", found.kind));
        describe(cx, found, facts)
    })
}

fn describe(cx: &mut Cx<'_>, found: &Section, facts: &mut Facts) -> Result<()> {
    let data = cx.data().clone();
    let body = data.get(found.header..).unwrap_or_default();
    let body_start = found.header as u64;
    match found.kind {
        COMPRESSION => compression(cx, body, facts),
        GUID_DEFINED => guid_defined(cx, &data, found.header, facts),
        DISPOSABLE => walk(cx, body, 0, facts),
        PE32 | TE => {
            let format = if found.kind == PE32 { "pe" } else { "te" };
            let name = facts.ui_name.clone().or_else(|| facts.guid_name());
            let mut child = Child::new(Kind::Blob, format);
            if let Some(name) = name {
                child = child.name(name);
            }
            cx.child(child, body_start, body.len() as u64, |cx| {
                let data = cx.data().clone();
                let image = if found.kind == PE32 {
                    Image::pe(&data)?
                } else {
                    Image::te(&data)?
                };
                facts.image(&image);
                pe::describe(cx, &image)
            })
        }
        USER_INTERFACE => {
            let name = utf16le(body);
            cx.attr("name", name.as_str());
            facts.ui_name.get_or_insert(name);
            Ok(())
        }
        VERSION => {
            let mut reader = Reader::new(body);
            let build = reader.u16_le()?;
            let version = utf16le(reader.rest());
            cx.attr("buildNumber", build);
            cx.attr("version", version.as_str());
            facts.version.get_or_insert((build, version));
            Ok(())
        }
        DXE_DEPEX | PEI_DEPEX | MM_DEPEX => {
            let (operations, error) = depex::decode(body);
            cx.attr("expression", operations);
            error.map_or(Ok(()), Err)
        }
        VOLUME_IMAGE => nested(cx, body_start, body.len(), Mode::As("uefi-volume")),
        RAW | PIC => nested(cx, body_start, body.len(), Mode::Search),
        FREEFORM_SUBTYPE => {
            let mut reader = Reader::new(body);
            cx.attr("subType", Guid::read(&mut reader)?.to_string());
            let size = reader.remaining();
            nested(cx, body_start + 16, size, Mode::Search)
        }
        0x16 => Ok(()),
        _ => Err(Error::new(
            Code::SectionUnsupported,
            format!("the section type 0x{:02x} is not known", found.kind),
        )),
    }
}

fn nested(cx: &mut Cx<'_>, start: u64, size: usize, mode: Mode) -> Result<()> {
    let child = Child::new(Kind::Blob, "unknown");
    cx.child(child, start, size as u64, |cx| cx.descend(mode))
}

/// Replaces the data of the node with the result and walks its sections.
fn unpack(cx: &mut Cx<'_>, algo: Algo, packed: &[u8], facts: &mut Facts) -> Result<()> {
    let decoded = cx.decode(algo, packed)?.data;
    cx.set_decoded(algo, decoded);
    let data = cx.data().clone();
    walk(cx, &data, 0, facts)
}

fn compression(cx: &mut Cx<'_>, body: &[u8], facts: &mut Facts) -> Result<()> {
    let mut reader = Reader::new(body);
    let size = reader.u32_le()?;
    let method = reader.u8()?;
    let packed = reader.rest();
    cx.attr("uncompressedLength", size);
    cx.attr("compressionType", method);
    match method {
        0 => walk(cx, packed, 0, facts),
        1 => {
            // The specification means EFI 1.1 here, and some vendors use
            // Tiano, which only the result tells apart.
            let decoded = match cx.decode(Algo::Efi, packed) {
                Ok(decoded) => (Algo::Efi, decoded.data),
                Err(error) if error.code == Code::DecompressionFailed => {
                    let decoded = cx.decode(Algo::Tiano, packed).map_err(|_| error)?;
                    (Algo::Tiano, decoded.data)
                }
                Err(error) => return Err(error),
            };
            if decoded.1.len() as u64 != u64::from(size) {
                cx.diag(Error::malformed(
                    "the result does not have the length that the section states",
                ));
            }
            cx.set_decoded(decoded.0, decoded.1);
            let data = cx.data().clone();
            walk(cx, &data, 0, facts)
        }
        _ => Err(Error::new(
            Code::CompressionUnsupported,
            format!("the compression type {method} is not known"),
        )),
    }
}

fn guid_defined(cx: &mut Cx<'_>, data: &[u8], header: usize, facts: &mut Facts) -> Result<()> {
    let mut reader = Reader::at(data, header)?;
    let definition = Guid::read(&mut reader)?;
    let offset = usize::from(reader.u16_le()?);
    let attributes = reader.u16_le()?;
    cx.attr("guid", definition.to_string());
    cx.attr("attributes", format!("0x{attributes:04x}"));
    // The data starts after the header that was just read, or later.
    let body = data
        .get(offset..)
        // EDK II aligns the data, so that the sections in it stay aligned.
        .filter(|_| offset >= reader.pos() && offset.is_multiple_of(4))
        .ok_or_else(|| Error::malformed("the data offset is wrong"))?;
    match definition {
        guid::LZMA => unpack(cx, Algo::Lzma, body, facts),
        guid::LZMA_X86 => unpack(cx, Algo::LzmaX86, body, facts),
        guid::TIANO => unpack(cx, Algo::Tiano, body, facts),
        guid::BROTLI => {
            let stream = body
                .get(BROTLI_HEADER..)
                .ok_or_else(|| Error::truncated("the Brotli header is cut short"))?;
            unpack(cx, Algo::Brotli, stream, facts)
        }
        guid::CRC32 => {
            // The checksum is the last field of the header.
            let stored = Reader::at(data, reader.pos())?.u32_le()?;
            if stored != crc32(body) {
                cx.diag(Error::new(
                    Code::ChecksumMismatch,
                    "the CRC32 of the section is wrong",
                ));
            }
            walk(cx, data, offset, facts)
        }
        // Data that needs no processing can be read as it is.
        _ if attributes & PROCESSING_REQUIRED == 0 => walk(cx, data, offset, facts),
        _ => Err(Error::new(
            Code::SectionUnsupported,
            format!("the section needs the unknown processing {definition}"),
        )),
    }
}

/// CRC-32 as in ISO 3309, which UEFI uses.
pub fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1))
        })
    })
}
