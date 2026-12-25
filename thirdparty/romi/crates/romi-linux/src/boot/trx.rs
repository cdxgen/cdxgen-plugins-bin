//! The TRX image of Broadcom-based routers: a header with a CRC-32 and the
//! offsets of up to three (version 1) or four (version 2) partitions.

use crate::boot::compressed;
use romi_core::checksum::crc32;
use romi_core::{
    Child, Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Reader,
    Registry, Result,
};

const MAGIC: &[u8] = b"HDR0";
const MAGICS: &[Magic] = &[Magic {
    bytes: MAGIC,
    offset: 0,
    align: 4,
}];

#[cfg(test)]
mod tests;

pub(super) fn register(registry: &mut Registry) {
    registry.add(Trx);
}

struct Trx;

struct Header {
    length: usize,
    crc: u32,
    flags: u16,
    version: u16,
    /// Offsets of the partitions that are used, in increasing order.
    offsets: Vec<usize>,
    size: usize,
}

fn header(data: &[u8]) -> Option<Header> {
    let mut reader = Reader::new(data);
    if reader.take(4).ok()? != MAGIC {
        return None;
    }
    let length = usize::try_from(reader.u32_le().ok()?).ok()?;
    let crc = reader.u32_le().ok()?;
    let flags = reader.u16_le().ok()?;
    let version = reader.u16_le().ok()?;
    let count = match version {
        1 => 3,
        2 => 4,
        _ => return None,
    };
    let size = 16 + 4 * count;
    let mut offsets = Vec::new();
    for _ in 0..count {
        let offset = usize::try_from(reader.u32_le().ok()?).ok()?;
        if offset != 0 {
            if offset < size || offset >= length || offsets.last() >= Some(&offset) {
                return None;
            }
            offsets.push(offset);
        }
    }
    (length > size && !offsets.is_empty()).then_some(Header {
        length,
        crc,
        flags,
        version,
        offsets,
        size,
    })
}

impl Parser for Trx {
    fn format(&self) -> Format {
        Format {
            id: "trx",
            kind: Kind::Image,
            version: 1,
            description: "TRX firmware image of Broadcom-based routers",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let header = header(data)?;
        Some(Match::new(Confidence::High, Some(header.length as u64)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let header = header(&data).ok_or_else(|| Error::malformed("not a TRX header"))?;
        cx.attr("formatVersion", header.version);
        cx.attr("flags", format!("0x{:04x}", header.flags));
        cx.attr("imageSize", header.length);
        cx.attr("headerSize", header.size);
        match data.get(12..header.length) {
            // The checksum covers everything from the flags on and is not
            // inverted at the end.
            Some(checked) => {
                if !crc32(checked) != header.crc {
                    cx.diag(Error::new(
                        Code::ChecksumMismatch,
                        "the TRX CRC does not match",
                    ));
                }
            }
            None => cx.diag(Error::truncated("the TRX image is cut short")),
        }
        let end = header.length.min(data.len());
        let ends = header.offsets.iter().skip(1).copied().chain([end]);
        for (index, (start, next)) in header.offsets.iter().copied().zip(ends).enumerate() {
            cx.tick()?;
            let child = Child::new(Kind::Blob, "unknown").name(format!("partition-{index}"));
            let size = next.min(end).saturating_sub(start);
            let result = cx.child(child, start, size, compressed::content);
            cx.keep(result)?;
        }
        Ok(())
    }
}
