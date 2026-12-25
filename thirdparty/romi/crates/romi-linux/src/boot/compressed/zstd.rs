//! Zstandard, as RFC 8878 defines it. Frames that follow each other are one
//! content.

use super::Codec;
use romi_core::{Algo, Confidence, Cx, Format, Kind, Magic, Reader};

const MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];

pub(super) const ZSTD: Codec = Codec {
    format: Format {
        id: "zstd",
        kind: Kind::Section,
        version: 1,
        description: "Zstandard compressed data (RFC 8878)",
    },
    magics: &[Magic {
        bytes: MAGIC,
        offset: 0,
        align: 4,
    }],
    recognize,
    algo: |data| data.starts_with(MAGIC).then_some(Algo::Zstd),
    describe,
    joins: true,
};

/// The decompressed size that the frame header states, if the header is valid
/// (RFC 8878, section 3.1.1.1).
fn frame(data: &[u8]) -> Option<Option<u64>> {
    let mut reader = Reader::new(data);
    if reader.take(4).ok()? != MAGIC {
        return None;
    }
    let descriptor = reader.u8().ok()?;
    if descriptor & 0x08 != 0 {
        return None;
    }
    let single_segment = descriptor & 0x20 != 0;
    if !single_segment {
        reader.skip(1).ok()?;
    }
    reader
        .skip([0, 1, 2, 4][usize::from(descriptor & 3)])
        .ok()?;
    let size = match descriptor >> 6 {
        0 if single_segment => Some(u64::from(reader.u8().ok()?)),
        0 => None,
        1 => Some(u64::from(reader.u16_le().ok()?) + 256),
        2 => Some(u64::from(reader.u32_le().ok()?)),
        _ => Some(reader.u64_le().ok()?),
    };
    Some(size)
}

fn recognize(data: &[u8], _carved: bool) -> Option<Confidence> {
    frame(data).map(|_| Confidence::Medium)
}

fn describe(cx: &mut Cx<'_>, data: &[u8]) {
    cx.attr_opt("statedSize", frame(data).flatten());
}
