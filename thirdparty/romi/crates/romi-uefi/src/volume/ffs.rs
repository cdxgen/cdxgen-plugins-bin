//! The files of a volume (PI volume 3, "Firmware File System").

use super::guid::Guid;
use super::identity::{self, Facts};
use super::sections;
use romi_core::{Child, Code, Cx, Error, Kind, Mode, Reader, Result};

const HEADER: usize = 24;
/// EFI_FFS_FILE_HEADER2, for files of 16 MiB and more.
const LARGE_HEADER: usize = 32;
const ATTRIB_LARGE_FILE: u8 = 0x01;
const ATTRIB_CHECKSUM: u8 = 0x40;
/// The file checksum of a file that does not have one.
const FIXED_CHECKSUM: u8 = 0xaa;

const TYPE_RAW: u8 = 0x01;
const TYPE_PAD: u8 = 0xf0;

/// What the volume header says about its files.
#[derive(Debug, Clone, Copy)]
pub struct Layout {
    /// Value of an erased byte.
    pub erased: u8,
    /// Whether files may use the large header (FFS3).
    pub large_files: bool,
}

struct FileHeader {
    name: Guid,
    data_checksum: u8,
    kind: u8,
    attributes: u8,
    state: u8,
    header_size: usize,
    size: u64,
}

fn file_header(data: &[u8], layout: Layout) -> Result<FileHeader> {
    let mut reader = Reader::new(data);
    let name = Guid::read(&mut reader)?;
    // The header checksum is verified over the header bytes.
    reader.skip(1)?;
    let data_checksum = reader.u8()?;
    let kind = reader.u8()?;
    let attributes = reader.u8()?;
    let mut size = u64::from(reader.u24_le()?);
    // With erase polarity one the bits of the state are stored inverted.
    let state = reader.u8()? ^ layout.erased;
    let mut header_size = HEADER;
    if attributes & ATTRIB_LARGE_FILE != 0 {
        size = reader.u64_le()?;
        header_size = LARGE_HEADER;
    }
    Ok(FileHeader {
        name,
        data_checksum,
        kind,
        attributes,
        state,
        header_size,
        size,
    })
}

/// The name of the highest state bit that is set.
fn state_name(state: u8) -> &'static str {
    match state {
        0x20.. => "header-invalid",
        0x10.. => "deleted",
        0x08.. => "marked-for-update",
        0x04.. => "data-valid",
        0x02.. => "header-valid",
        0x01 => "header-construction",
        0 => "none",
    }
}

fn type_name(kind: u8) -> &'static str {
    match kind {
        0x01 => "raw",
        0x02 => "freeform",
        0x03 => "security-core",
        0x04 => "pei-core",
        0x05 => "dxe-core",
        0x06 => "peim",
        0x07 => "driver",
        0x08 => "combined-peim-driver",
        0x09 => "application",
        0x0a => "smm",
        0x0b => "firmware-volume-image",
        0x0c => "combined-smm-dxe",
        0x0d => "smm-core",
        0x0e => "standalone-mm",
        0x0f => "standalone-mm-core",
        0xc0..=0xdf => "oem",
        0xe0..=0xef => "debug",
        0xf0 => "pad",
        0xf1.. => "ffs-reserved",
        _ => "unknown",
    }
}

/// The header bytes, without the state and the data checksum, add up to zero.
fn header_checksum_holds(data: &[u8], header: &FileHeader) -> bool {
    let sum = data
        .iter()
        .take(header.header_size)
        .fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    let state = data.get(23).copied().unwrap_or(0);
    sum.wrapping_sub(state).wrapping_sub(header.data_checksum) == 0
}

fn data_checksum_holds(body: &[u8], header: &FileHeader) -> bool {
    if header.attributes & ATTRIB_CHECKSUM == 0 {
        header.data_checksum == FIXED_CHECKSUM
    } else {
        body.iter()
            .fold(header.data_checksum, |sum, byte| sum.wrapping_add(*byte))
            == 0
    }
}

/// Opens a node for each file between `start` and `end` of the volume.
pub fn files(cx: &mut Cx<'_>, data: &[u8], start: usize, end: usize, layout: Layout) -> Result<()> {
    let mut at = start;
    while at < end {
        cx.tick()?;
        let rest = data.get(at..end).unwrap_or_default();
        if rest.iter().take(HEADER).all(|byte| *byte == layout.erased) {
            // Free space runs to the end of the volume.
            if rest.iter().any(|byte| *byte != layout.erased) {
                cx.diag(Error::malformed("there is data in the free space"));
            }
            return cx.gap(at..end);
        }
        let header = match file_header(rest, layout) {
            Ok(header) => header,
            Err(error) => {
                cx.diag(error);
                return cx.gap(at..end);
            }
        };
        let bytes = usize::try_from(header.size)
            .ok()
            .filter(|size| *size >= header.header_size)
            .and_then(|size| rest.get(..size));
        let Some(bytes) = bytes else {
            cx.diag(Error::truncated(format!(
                "the file at offset {at} has the impossible size {}",
                header.size
            )));
            return cx.gap(at..end);
        };
        file(cx, at, bytes, &header, layout)?;
        // Files start at multiples of 8 from the start of the volume.
        at = (at + bytes.len()).next_multiple_of(8);
    }
    Ok(())
}

fn file(
    cx: &mut Cx<'_>,
    at: usize,
    bytes: &[u8],
    header: &FileHeader,
    layout: Layout,
) -> Result<()> {
    let child = Child::new(Kind::File, "ffs-file");
    cx.child(child, at as u64, bytes.len() as u64, |cx| {
        cx.attr("guid", header.name.to_string());
        cx.attr("type", type_name(header.kind));
        cx.attr("typeCode", format!("0x{:02x}", header.kind));
        cx.attr("attributes", format!("0x{:02x}", header.attributes));
        cx.attr("state", state_name(header.state));
        if header.kind == TYPE_PAD {
            return pad(cx, header, layout);
        }
        if !header_checksum_holds(bytes, header) {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "the file header checksum is wrong",
            ));
        }
        if header.header_size == LARGE_HEADER && !layout.large_files {
            cx.diag(Error::malformed("a large file is in a volume without FFS3"));
        }
        let body = bytes.get(header.header_size..).unwrap_or_default();
        if !data_checksum_holds(body, header) {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "the file data checksum is wrong",
            ));
        }
        // Only complete files are part of the firmware: a file that was never
        // finished, or has been deleted, is reported and not opened.
        if !matches!(header.state, 0x04..=0x0f) {
            return Ok(());
        }
        content(cx, header)
    })
}

/// A pad file fills space. Anything but erased bytes in it is worth a look.
fn pad(cx: &mut Cx<'_>, header: &FileHeader, layout: Layout) -> Result<()> {
    let data = cx.data().clone();
    let body = data.get(header.header_size..).unwrap_or_default();
    if body.iter().all(|byte| *byte == layout.erased) {
        return Ok(());
    }
    raw(cx, header.header_size)
}

fn raw(cx: &mut Cx<'_>, start: usize) -> Result<()> {
    let size = cx.data().len().saturating_sub(start);
    let child = Child::new(Kind::Blob, "unknown");
    cx.child(child, start as u64, size as u64, |cx| {
        cx.descend(Mode::Search)
    })
}

fn content(cx: &mut Cx<'_>, header: &FileHeader) -> Result<()> {
    if header.kind == TYPE_RAW {
        let known = identity::file_name(header.name);
        if let Some(name) = known {
            cx.set_name(name);
        }
        return raw(cx, header.header_size);
    }
    let data = cx.data().clone();
    let mut facts = Facts::new(header.name);
    sections::walk(cx, &data, header.header_size, &mut facts)?;
    identity::record(cx, &facts);
    Ok(())
}
