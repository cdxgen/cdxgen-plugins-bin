//! The .lzma format of the LZMA SDK: a properties byte, the dictionary size,
//! the decompressed size and then the stream. It has no magic number, so the
//! header must be strictly plausible.

use super::Codec;
use romi_core::{Algo, Confidence, Cx, Format, Kind, Magic, Reader};

/// Largest decompressed size that a header is believed to state.
const MAX_SIZE: u64 = 1 << 32;
/// Largest stated size that is believed for a stream found by searching.
const MAX_CARVED: u64 = 256 << 20;

pub(super) const LZMA: Codec = Codec {
    format: Format {
        id: "lzma",
        kind: Kind::Section,
        version: 1,
        description: "LZMA compressed data with a 13-byte header",
    },
    // Only the default properties byte is searched for. Other values are
    // recognized at the start of a payload, where chance matches are unlikely.
    magics: &[Magic {
        bytes: &[0x5d, 0, 0],
        offset: 0,
        align: 4,
    }],
    recognize,
    algo: |_| Some(Algo::Lzma),
    describe,
    joins: false,
};

struct Header {
    properties: u8,
    dictionary: u32,
    size: Option<u64>,
}

fn header(data: &[u8]) -> Option<Header> {
    let mut reader = Reader::new(data);
    let properties = reader.u8().ok()?;
    let dictionary = reader.u32_le().ok()?;
    let size = reader.u64_le().ok()?;
    // The range coder starts every stream with a zero byte.
    let first = reader.u8().ok()?;
    // lc + 9 * (lp + 5 * pb) with pb <= 4. Encoders keep lc + lp at most 4.
    let valid_properties = properties < 9 * 5 * 5 && properties % 9 + (properties / 9) % 5 <= 4;
    // Encoders choose 2^n or 3 * 2^n bytes.
    let valid_dictionary = dictionary >= 1 << 12
        && (dictionary.is_power_of_two()
            || (dictionary % 3 == 0 && (dictionary / 3).is_power_of_two()));
    let size = match size {
        u64::MAX => None,
        1..=MAX_SIZE => Some(size),
        _ => return None,
    };
    (valid_properties && valid_dictionary && first == 0).then_some(Header {
        properties,
        dictionary,
        size,
    })
}

fn recognize(data: &[u8], carved: bool) -> Option<Confidence> {
    let header = header(data)?;
    // Chance matches inside other data tend to state enormous sizes.
    let believed = !carved || header.size.is_none_or(|size| size <= MAX_CARVED);
    believed.then_some(Confidence::Medium)
}

fn describe(cx: &mut Cx<'_>, data: &[u8]) {
    let Some(header) = header(data) else { return };
    let lc = header.properties % 9;
    let lp = (header.properties / 9) % 5;
    let pb = header.properties / 45;
    cx.attr("properties", format!("lc{lc} lp{lp} pb{pb}"));
    cx.attr("dictionarySize", header.dictionary);
    cx.attr_opt("statedSize", header.size);
}
