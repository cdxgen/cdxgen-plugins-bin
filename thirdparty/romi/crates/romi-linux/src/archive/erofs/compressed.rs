//! Compressed inodes. The index gives the logical extents, and each extent is
//! one compressed (or plain) physical cluster, a tail beside the inode, or a
//! range of the packed inode.

use super::data::Reader;
use super::index::{Entry, Index};
use super::inode::{Inode, Layout};
use super::superblock::INCOMPAT_LZ4_0PADDING;
use crate::archive::output::Output;
use romi_core::Bytes;
use romi_core::{Algo, Code, Error, Reader as Bytewise, Result, slice};

/// Largest extent after decompression that the format allows.
const MAX_DECODED: u64 = 12 << 20;
/// Largest physical cluster that the format allows.
const MAX_ENCODED: u64 = 1 << 20;

const ADVISE_COMPACT_2B: u16 = 0x0001;
const ADVISE_EXTENTS: u16 = 0x0001;
const ADVISE_BIG_1: u16 = 0x0002;
const ADVISE_BIG_2: u16 = 0x0004;
const ADVISE_INLINE: u16 = 0x0008;
const ADVISE_INTERLACED: u16 = 0x0010;
const ADVISE_FRAGMENT: u16 = 0x0020;

struct Head {
    start: u64,
    kind: u8,
    block: u32,
    partial: bool,
    blocks: Option<u16>,
}

struct Header {
    /// The first four bytes: the fragment offset, or the inline size above 16
    /// bits of zero.
    first: u32,
    advise: u16,
    algorithms: u8,
    cluster_bits: u8,
}

fn unsupported(message: &'static str) -> Error {
    Error::new(Code::CompressionUnsupported, message)
}

pub(super) fn write(reader: &mut Reader, inode: &Inode, out: &mut dyn Output) -> Result<()> {
    if inode.size == 0 {
        return Ok(());
    }
    let position = inode.end().next_multiple_of(8);
    let raw = slice(&reader.data, position, 8u64)?;
    let mut r = Bytewise::new(&raw);
    let header = Header {
        first: r.u32_le()?,
        advise: r.u16_le()?,
        algorithms: r.u8()?,
        cluster_bits: r.u8()?,
    };
    // The top bit says that the whole file is in the packed inode, and the
    // header is then its offset there.
    if header.cluster_bits & 0x80 != 0 {
        let offset = Bytewise::new(&raw).u64_le()? & !(1 << 63);
        return fragment(reader, inode, offset, inode.size, out);
    }
    if inode.layout == Layout::Full && header.advise & ADVISE_EXTENTS != 0 {
        return Err(unsupported("extent metadata is not read"));
    }
    let compact = inode.layout == Layout::Compact;
    if header.advise & !0x3f != 0 || header.cluster_bits & !0x0f != 0 {
        return Err(unsupported("unknown compression header flags"));
    }
    let big_1 = header.advise & ADVISE_BIG_1 != 0;
    let big_2 = header.advise & ADVISE_BIG_2 != 0;
    let cluster_bits = reader.superblock.block_bits + (header.cluster_bits & 0x0f);
    let two_byte = compact && header.advise & ADVISE_COMPACT_2B != 0;
    if compact && (cluster_bits > 14 || (two_byte && cluster_bits > 12) || big_1 != big_2) {
        return Err(unsupported("unsupported compact index"));
    }
    let data = reader.data.clone();
    let index = Index {
        data: &data,
        start: position + if compact { 8 } else { 16 },
        count: inode.size.div_ceil(1 << cluster_bits),
        cluster_bits,
        compact,
        total: inode.size.div_ceil(reader.superblock.block_size()),
        two_byte,
        big: big_1,
    };
    let file = File {
        inode,
        header: &header,
        big: [big_1, big_2],
        cluster_bits,
        index_end: index.end(),
    };
    let mut current: Option<Head> = None;
    for number in 0..index.count {
        out.write(&[])?; // Counts a step of the walk.
        match index.entry(number)? {
            Entry::Continuation { blocks } => {
                if let Some(head) = &mut current {
                    head.blocks = head.blocks.or(blocks);
                }
            }
            Entry::Head {
                kind,
                offset,
                block,
                partial,
            } => {
                if u64::from(offset) >= 1 << cluster_bits {
                    return Err(Error::malformed("an extent starts outside its cluster"));
                }
                let start = (number << cluster_bits).saturating_add(u64::from(offset));
                if start > inode.size {
                    return Err(Error::malformed("an extent starts outside the file"));
                }
                match current.take() {
                    Some(head) => file.extent(reader, &head, start, out)?,
                    None if start != 0 => {
                        return Err(Error::malformed("the file has no first extent"));
                    }
                    None => {}
                }
                current = Some(Head {
                    start,
                    kind,
                    block,
                    partial,
                    blocks: None,
                });
            }
        }
    }
    match current {
        Some(head) => file.extent(reader, &head, inode.size, out),
        None => Err(Error::malformed("the file has no extent")),
    }
}

struct File<'a> {
    inode: &'a Inode,
    header: &'a Header,
    big: [bool; 2],
    cluster_bits: u8,
    index_end: u64,
}

impl File<'_> {
    /// Writes the extent that starts at `head` and ends at `end`.
    fn extent(
        &self,
        reader: &mut Reader,
        head: &Head,
        end: u64,
        out: &mut dyn Output,
    ) -> Result<()> {
        let Some(length) = end.checked_sub(head.start) else {
            return Err(Error::malformed("the extents are not in order"));
        };
        if length == 0 {
            return Ok(());
        }
        let last = end == self.inode.size;
        if last && self.header.advise & ADVISE_FRAGMENT != 0 {
            let high = if self.inode.layout == Layout::Full {
                head.block
            } else {
                0
            };
            let offset = u64::from(self.header.first) | (u64::from(high) << 32);
            return fragment(reader, self.inode, offset, length, out);
        }
        if length > MAX_DECODED {
            return Err(unsupported("an extent is larger than 12 MiB"));
        }
        let inline = last && self.header.advise & ADVISE_INLINE != 0;
        let (position, size) = if inline {
            (self.index_end, u64::from(self.header.first >> 16))
        } else {
            let big = self.big[usize::from(head.kind == 3)];
            let size = if head.kind == 0 || !big {
                1 << self.cluster_bits
            } else {
                u64::from(head.blocks.unwrap_or(1)) * reader.superblock.block_size()
            };
            (reader.block_position(head.block), size)
        };
        if size == 0 || size > MAX_ENCODED {
            return Err(Error::malformed("an extent has an impossible size"));
        }
        // A short image may end before the padding of its last cluster.
        let available = (reader.data.len() as u64).saturating_sub(position);
        let raw = slice(&reader.data, position, size.min(available))?;
        if head.kind == 0 {
            return self.plain(reader, head, &raw, length, out);
        }
        let algorithm = if head.kind == 3 {
            self.header.algorithms >> 4
        } else {
            self.header.algorithms & 0x0f
        };
        let zero_padded =
            algorithm != 0 || reader.superblock.incompatible & INCOMPAT_LZ4_0PADDING != 0;
        let start = if zero_padded {
            raw.iter().position(|byte| *byte != 0).unwrap_or(raw.len())
        } else {
            0
        };
        let input = raw.slice(start..);
        let decoded = decode(algorithm, &input, length, head.partial, out)?;
        if decoded.len() as u64 != length {
            return Err(Error::new(
                Code::DecompressionFailed,
                "an extent does not decompress to its length",
            ));
        }
        out.write(&decoded)
    }

    /// Uncompressed data. An interlaced cluster is rotated so that each byte
    /// keeps its offset within a block.
    fn plain(
        &self,
        reader: &Reader,
        head: &Head,
        raw: &Bytes,
        length: u64,
        out: &mut dyn Output,
    ) -> Result<()> {
        let size = raw.len() as u64;
        if length > size {
            return Err(Error::malformed("a plain extent exceeds its cluster"));
        }
        if self.header.advise & ADVISE_INTERLACED == 0 {
            return out.write(raw.get(..length as usize).unwrap_or_default());
        }
        let start = (head.start % reader.superblock.block_size()) as usize;
        let (second, first) = raw.split_at(start.min(raw.len()));
        let part = first.len().min(length as usize);
        out.write(first.get(..part).unwrap_or_default())?;
        let rest = length as usize - part;
        out.write(second.get(..rest).unwrap_or_default())
    }
}

/// Decompresses one cluster to `length` bytes.
fn decode(
    algorithm: u8,
    input: &[u8],
    length: u64,
    partial: bool,
    out: &mut dyn Output,
) -> Result<Vec<u8>> {
    match algorithm {
        0 => lz4(input, length as usize),
        1 => micro_lzma(input, length, out),
        // A partial reference ends before the stream does, which these
        // decoders cannot do.
        2 | 3 if partial => Err(unsupported("a partly referenced cluster")),
        2 => out.decode(Algo::Deflate, input, length),
        3 => out.decode(Algo::Zstd, input, length),
        _ => Err(unsupported("unknown compression method")),
    }
}

/// MicroLZMA is raw LZMA whose first byte, which is always zero, holds the
/// inverted properties instead.
fn micro_lzma(input: &[u8], length: u64, out: &mut dyn Output) -> Result<Vec<u8>> {
    let Some((&first, rest)) = input.split_first() else {
        return Err(Error::new(Code::DecompressionFailed, "an empty cluster"));
    };
    let mut stream = vec![!first];
    stream.extend(u32::MAX.to_le_bytes());
    stream.extend(length.to_le_bytes());
    stream.push(0);
    stream.extend_from_slice(rest);
    out.decode(Algo::Lzma, &stream, length)
}

/// The LZ4 block format, stopping once `length` bytes are decoded. A cluster
/// may end with padding, and a shared one decodes to more than one file uses.
fn lz4(input: &[u8], length: usize) -> Result<Vec<u8>> {
    fn corrupt() -> Error {
        Error::new(Code::DecompressionFailed, "corrupt LZ4 data")
    }
    fn extended(r: &mut Bytewise<'_>, short: u8) -> Result<usize> {
        let mut length = usize::from(short);
        if short == 15 {
            loop {
                let byte = r.u8()?;
                length = length.saturating_add(usize::from(byte));
                if byte != 255 {
                    break;
                }
            }
        }
        Ok(length)
    }
    let mut r = Bytewise::new(input);
    let mut out = Vec::with_capacity(length);
    while out.len() < length {
        let token = r.u8().map_err(|_| corrupt())?;
        let literals = extended(&mut r, token >> 4).map_err(|_| corrupt())?;
        let literals = literals.min(length - out.len());
        out.extend_from_slice(r.take(literals).map_err(|_| corrupt())?);
        if out.len() == length {
            break;
        }
        let distance = usize::from(r.u16_le().map_err(|_| corrupt())?);
        if distance == 0 || distance > out.len() {
            return Err(corrupt());
        }
        let count = extended(&mut r, token & 15).map_err(|_| corrupt())?;
        let count = count.saturating_add(4).min(length - out.len());
        let start = out.len() - distance;
        // The source may overlap the bytes being written.
        for index in start..start + count {
            let byte = out.get(index).copied().ok_or_else(corrupt)?;
            out.push(byte);
        }
    }
    Ok(out)
}

/// Writes a range of the packed inode, which is decoded once.
fn fragment(
    reader: &mut Reader,
    inode: &Inode,
    offset: u64,
    length: u64,
    out: &mut dyn Output,
) -> Result<()> {
    let nid = reader.superblock.packed_nid;
    if nid == 0 || nid == inode.nid {
        return Err(Error::malformed("a fragment without a packed inode"));
    }
    if reader.packed.is_none() {
        let packed = read_packed(reader, nid, out);
        reader.packed = Some(packed);
    }
    match &reader.packed {
        Some(Ok(packed)) => out.write(&slice(packed, offset, length)?),
        Some(Err(error)) => Err(error.clone()),
        None => Err(Error::malformed("no packed inode")),
    }
}

/// Collects the content of the packed inode in memory.
struct Collect<'a> {
    inner: &'a mut dyn Output,
    bytes: Vec<u8>,
}

/// Most bytes of the packed inode.
const MAX_PACKED: usize = 256 << 20;

impl Output for Collect<'_> {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        if self.bytes.len() + data.len() > MAX_PACKED {
            return Err(Error::new(
                Code::SectionBudget,
                "the packed inode is too large",
            ));
        }
        self.bytes.extend_from_slice(data);
        Ok(())
    }

    fn zeros(&mut self, count: u64) -> Result<()> {
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        if count > MAX_PACKED.saturating_sub(self.bytes.len()) {
            return Err(Error::new(
                Code::SectionBudget,
                "the packed inode is too large",
            ));
        }
        self.bytes.resize(self.bytes.len() + count, 0);
        Ok(())
    }

    fn decode(&mut self, algo: Algo, input: &[u8], cap: u64) -> Result<Vec<u8>> {
        self.inner.decode(algo, input, cap)
    }
}

fn read_packed(reader: &mut Reader, nid: u64, out: &mut dyn Output) -> Result<Bytes> {
    let packed = Inode::read(&reader.data, &reader.superblock, nid)?;
    let mut collect = Collect {
        inner: out,
        bytes: Vec::new(),
    };
    // A packed inode cannot refer to itself, which `fragment` refuses.
    reader.write(&packed, &mut collect)?;
    Ok(collect.bytes.into())
}
