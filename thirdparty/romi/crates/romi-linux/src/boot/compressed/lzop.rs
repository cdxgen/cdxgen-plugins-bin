//! The container that the `lzop` tool writes around LZO1X blocks. No
//! specification is published; the layout follows descriptions of the format
//! and the files that lzop writes.

use super::Stream;
use crate::boot::util::is_boot_material;
use romi_core::checksum::crc32;
use romi_core::{
    Algo, Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Reader, Result,
    lossy,
};

const MAGIC: &[u8] = &[0x89, b'L', b'Z', b'O', 0, 0x0d, 0x0a, 0x1a, 0x0a];
const MAGICS: &[Magic] = &[Magic {
    bytes: MAGIC,
    offset: 0,
    align: 4,
}];

const ADLER32_DATA: u32 = 0x0000_0001;
const ADLER32_COMPRESSED: u32 = 0x0000_0002;
const EXTRA_FIELD: u32 = 0x0000_0040;
const CRC32_DATA: u32 = 0x0000_0100;
const CRC32_COMPRESSED: u32 = 0x0000_0200;
const MULTIPART: u32 = 0x0000_0400;
const FILTER: u32 = 0x0000_0800;
const CRC32_HEADER: u32 = 0x0000_1000;

/// Largest block that is accepted; lzop writes blocks of 256 KiB.
const MAX_BLOCK: u32 = 64 << 20;
/// Most bytes that all blocks may decompress to.
const MAX_OUTPUT: usize = 256 << 20;

pub(super) struct Lzop;

struct Header<'a> {
    version: u16,
    method: u8,
    flags: u32,
    name: &'a [u8],
    modified: u32,
    /// Where the first block starts.
    end: usize,
}

fn adler32(data: &[u8]) -> u32 {
    let mut a = 1_u32;
    let mut b = 0_u32;
    // 5552 is the longest run whose sums cannot overflow 32 bits.
    for chunk in data.chunks(5552) {
        for byte in chunk {
            a += u32::from(*byte);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

fn checksum(data: &[u8], flags: u32) -> u32 {
    if flags & CRC32_HEADER != 0 {
        crc32(data)
    } else {
        adler32(data)
    }
}

fn header(data: &[u8]) -> Result<Header<'_>> {
    let mut reader = Reader::new(data);
    if reader.take(MAGIC.len())? != MAGIC {
        return Err(Error::malformed("not an lzop file"));
    }
    let version = reader.u16_be()?;
    let _library = reader.u16_be()?;
    // Fields that newer versions of lzop added.
    let recent = version >= 0x0940;
    if recent {
        reader.skip(2)?;
    }
    let method = reader.u8()?;
    if recent {
        reader.skip(1)?;
    }
    let flags = reader.u32_be()?;
    if flags & FILTER != 0 {
        reader.skip(4)?;
    }
    let _mode = reader.u32_be()?;
    let modified = reader.u32_be()?;
    if recent {
        reader.skip(4)?;
    }
    let length = reader.u8()?;
    let name = reader.take(length)?;
    let checked = data.get(MAGIC.len()..reader.pos()).unwrap_or_default();
    if reader.u32_be()? != checksum(checked, flags) {
        return Err(Error::new(
            Code::ChecksumMismatch,
            "the lzop header checksum does not match",
        ));
    }
    if flags & EXTRA_FIELD != 0 {
        let length = reader.u32_be()?;
        reader.skip(length)?;
        reader.skip(4)?;
    }
    Ok(Header {
        version,
        method,
        flags,
        name,
        modified,
        end: reader.pos(),
    })
}

/// True when `data` starts with an lzop header whose checksum matches.
pub(super) fn header_is_valid(data: &[u8]) -> bool {
    header(data).is_ok()
}

/// The blocks of an lzop file and where the file ends.
fn blocks(cx: &mut Cx<'_>, data: &[u8], header: &Header<'_>) -> Result<(Vec<u8>, usize)> {
    let flags = header.flags;
    let mut reader = Reader::at(data, header.end)?;
    let mut out = Vec::new();
    loop {
        cx.tick()?;
        let size = reader.u32_be()?;
        if size == 0 {
            return Ok((out, reader.pos()));
        }
        let packed = reader.u32_be()?;
        if size > MAX_BLOCK || packed == 0 || packed > size {
            return Err(Error::malformed("an lzop block has impossible sizes"));
        }
        let mut field =
            |present: bool| -> Result<Option<u32>> { present.then(|| reader.u32_be()).transpose() };
        let data_adler = field(flags & ADLER32_DATA != 0)?;
        let data_crc = field(flags & CRC32_DATA != 0)?;
        // A block that did not shrink is stored, without a second checksum.
        let smaller = packed < size;
        let packed_adler = field(smaller && flags & ADLER32_COMPRESSED != 0)?;
        let packed_crc = field(smaller && flags & CRC32_COMPRESSED != 0)?;
        let block = reader.take(packed)?;
        if packed_adler.is_some_and(|sum| sum != adler32(block))
            || packed_crc.is_some_and(|sum| sum != crc32(block))
        {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "a compressed lzop block does not match its checksum",
            ));
        }
        let size = size as usize;
        if size > MAX_OUTPUT - out.len() {
            return Err(Error::new(
                Code::SectionBudget,
                "the lzop content is too large",
            ));
        }
        let start = out.len();
        if smaller {
            let decoded = cx.decode_up_to(Algo::Lzo, block, size as u64)?;
            if decoded.data.len() != size {
                return Err(Error::new(
                    Code::DecompressionFailed,
                    "an lzop block is shorter than its header states",
                ));
            }
            out.extend_from_slice(&decoded.data);
        } else {
            out.extend_from_slice(block);
        }
        let written = out.get(start..).unwrap_or_default();
        if data_adler.is_some_and(|sum| sum != adler32(written))
            || data_crc.is_some_and(|sum| sum != crc32(written))
        {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "a decompressed lzop block does not match its checksum",
            ));
        }
    }
}

impl Parser for Lzop {
    fn format(&self) -> Format {
        Format {
            id: "lzop",
            kind: Kind::Section,
            version: 1,
            description: "lzop file of LZO1X compressed blocks",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        if !origin.path.is_none_or(is_boot_material) {
            return None;
        }
        header_is_valid(data).then(|| Match::new(Confidence::High, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let header = header(&data)?;
        cx.attr("lzopVersion", format!("0x{:04x}", header.version));
        if !header.name.is_empty() {
            cx.attr("originalName", lossy(header.name));
        }
        if header.modified != 0 {
            cx.attr("modified", header.modified);
        }
        let stream = stream(cx, &data)?;
        super::open(cx, stream, &data)
    }
}

/// Decompresses the lzop file at the start of `data`.
pub(super) fn stream(cx: &mut Cx<'_>, data: &[u8]) -> Result<Stream> {
    let header = header(data)?;
    if header.flags & (FILTER | MULTIPART) != 0 || !(1..=3).contains(&header.method) {
        return Err(Error::new(
            Code::CompressionUnsupported,
            format!(
                "lzop method {} with flags 0x{:08x} is not supported",
                header.method, header.flags
            ),
        ));
    }
    let (content, consumed) = blocks(cx, data, &header)?;
    Ok(Stream {
        algo: Algo::Lzo,
        data: content,
        consumed,
        members: 1,
    })
}
