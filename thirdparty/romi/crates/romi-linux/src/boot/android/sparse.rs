//! The sparse image format of `libsparse` (`sparse_format.h`, Apache-2.0): a
//! raw image as a list of chunks that are stored, repeated or left empty.

use romi_core::checksum::crc32_raw;
use romi_core::{
    Child, Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Reader, Result,
};

const MAGIC: &[u8] = &0xed26_ff3a_u32.to_le_bytes();
const MAGICS: &[Magic] = &[Magic {
    bytes: MAGIC,
    offset: 0,
    align: 4,
}];
const FILE_HEADER: u16 = 28;
const CHUNK_HEADER: u16 = 12;

const RAW: u16 = 0xcac1;
const FILL: u16 = 0xcac2;
const DONT_CARE: u16 = 0xcac3;
const CRC32: u16 = 0xcac4;

pub(super) struct Sparse;

#[derive(Clone, Copy)]
struct Header {
    header_size: u16,
    chunk_header: u16,
    block: u32,
    blocks: u32,
    chunks: u32,
}

fn header(data: &[u8]) -> Option<Header> {
    let mut reader = Reader::new(data);
    if reader.take(4).ok()? != MAGIC {
        return None;
    }
    let major = reader.u16_le().ok()?;
    let _minor = reader.u16_le().ok()?;
    let header_size = reader.u16_le().ok()?;
    let chunk_header = reader.u16_le().ok()?;
    let block = reader.u32_le().ok()?;
    let blocks = reader.u32_le().ok()?;
    let chunks = reader.u32_le().ok()?;
    let valid = major == 1
        && header_size >= FILE_HEADER
        && chunk_header >= CHUNK_HEADER
        && block > 0
        && block.is_multiple_of(4);
    valid.then_some(Header {
        header_size,
        chunk_header,
        block,
        blocks,
        chunks,
    })
}

struct Chunk<'a> {
    kind: u16,
    /// Size in the raw image.
    size: u64,
    body: &'a [u8],
}

/// Reads the next chunk.
fn chunk<'a>(reader: &mut Reader<'a>, header: Header) -> Result<Chunk<'a>> {
    let start = reader.pos();
    let kind = reader.u16_le()?;
    let _reserved = reader.u16_le()?;
    let blocks = reader.u32_le()?;
    let total = reader.u32_le()?;
    reader.seek(start)?;
    reader.skip(header.chunk_header)?;
    let body = total
        .checked_sub(u32::from(header.chunk_header))
        .ok_or_else(|| Error::malformed("a chunk is shorter than its header"))?;
    let size = u64::from(blocks) * u64::from(header.block);
    let expected = match kind {
        RAW => Some(size),
        FILL | CRC32 => Some(4),
        DONT_CARE => Some(0),
        _ => return Err(Error::malformed(format!("unknown chunk type 0x{kind:04x}"))),
    };
    if expected != Some(u64::from(body)) {
        return Err(Error::malformed("a chunk has the wrong size for its type"));
    }
    Ok(Chunk {
        kind,
        size: if kind == CRC32 { 0 } else { size },
        body: reader.take(body)?,
    })
}

/// Where the last chunk ends, or none when the chunks are damaged.
fn end(data: &[u8], header: Header) -> Option<usize> {
    let mut reader = Reader::at(data, usize::from(header.header_size)).ok()?;
    for _ in 0..header.chunks {
        chunk(&mut reader, header).ok()?;
    }
    Some(reader.pos())
}

/// Writes the raw image that the chunks describe.
fn expand(cx: &mut Cx<'_>, data: &[u8], header: Header, out: &mut [u8]) -> Result<()> {
    let mut reader = Reader::at(data, usize::from(header.header_size))?;
    let mut at = 0_usize;
    // The CRC-32 of the first `hashed` bytes of the image.
    let mut crc = !0;
    let mut hashed = 0_usize;
    for _ in 0..header.chunks {
        cx.tick()?;
        let chunk = chunk(&mut reader, header)?;
        if chunk.kind == CRC32 {
            let stored = Reader::new(chunk.body).u32_le()?;
            crc = crc32_raw(crc, out.get(hashed..at).unwrap_or_default());
            hashed = at;
            if !crc != stored {
                cx.diag(Error::new(
                    Code::ChecksumMismatch,
                    "a CRC chunk does not match the data before it",
                ));
            }
            continue;
        }
        let target = usize::try_from(chunk.size)
            .ok()
            .and_then(|size| at.checked_add(size))
            .and_then(|end| out.get_mut(at..end).map(|target| (end, target)));
        let Some((end, target)) = target else {
            return Err(Error::malformed("the chunks exceed the image size"));
        };
        match chunk.kind {
            RAW => target.copy_from_slice(chunk.body),
            FILL => {
                for word in target.chunks_mut(4) {
                    word.copy_from_slice(&chunk.body[..word.len()]);
                }
            }
            _ => {}
        }
        at = end;
    }
    if at != out.len() {
        cx.diag(Error::malformed(
            "the chunks cover less than the stated image size",
        ));
    }
    Ok(())
}

impl Parser for Sparse {
    fn format(&self) -> Format {
        Format {
            id: "android-sparse",
            kind: Kind::Image,
            version: 1,
            description: "Android sparse image",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let header = header(data)?;
        let size = end(data, header).map(|end| end as u64);
        Some(Match::new(Confidence::High, size))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let header = header(&data).ok_or_else(|| Error::malformed("not a sparse image"))?;
        let size = u64::from(header.block) * u64::from(header.blocks);
        cx.attr("blockSize", header.block);
        cx.attr("totalBlocks", header.blocks);
        cx.attr("totalChunks", header.chunks);
        cx.attr("rawSize", size);
        let mut out = cx.assemble(size, data.len() as u64)?;
        let result = expand(cx, &data, header, &mut out);
        cx.keep(result)?;
        let child = Child::new(Kind::Blob, "unknown").name("raw image");
        cx.derived(child, out, |cx| cx.descend(romi_core::Mode::Search))
    }
}
