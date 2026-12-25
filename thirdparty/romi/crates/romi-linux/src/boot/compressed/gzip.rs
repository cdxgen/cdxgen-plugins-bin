//! gzip, as RFC 1952 and RFC 1951 define it. Members that follow each other are
//! one content.

use super::Codec;
use romi_core::{Algo, Confidence, Cx, Format, Kind, Magic, Reader, Result, lossy};

const FHCRC: u8 = 1 << 1;
const FEXTRA: u8 = 1 << 2;
const FNAME: u8 = 1 << 3;
const FCOMMENT: u8 = 1 << 4;
const RESERVED: u8 = 0xe0;
/// Longest file name or comment that is believed, so that a probe stays short.
const MAX_TEXT: usize = 4096;

pub(super) const GZIP: Codec = Codec {
    format: Format {
        id: "gzip",
        kind: Kind::Section,
        version: 1,
        description: "gzip compressed data (RFC 1952)",
    },
    magics: &[Magic {
        bytes: &[0x1f, 0x8b, 0x08],
        offset: 0,
        align: 4,
    }],
    recognize,
    algo: |_| Some(Algo::Gzip),
    describe,
    joins: true,
};

struct Header<'a> {
    time: u32,
    os: u8,
    name: Option<&'a [u8]>,
    /// Where the deflate data starts.
    body: usize,
}

fn header(data: &[u8]) -> Result<Header<'_>> {
    let mut reader = Reader::new(data);
    if reader.array::<3>()? != [0x1f, 0x8b, 0x08] {
        return Err(romi_core::Error::malformed("not a gzip member"));
    }
    let flags = reader.u8()?;
    if flags & RESERVED != 0 {
        return Err(romi_core::Error::malformed("reserved gzip flags are set"));
    }
    let time = reader.u32_le()?;
    let _extra_flags = reader.u8()?;
    let os = reader.u8()?;
    if flags & FEXTRA != 0 {
        let length = reader.u16_le()?;
        reader.skip(length)?;
    }
    let mut text = |present: bool| -> Result<Option<&[u8]>> {
        if !present {
            return Ok(None);
        }
        let start = reader.pos();
        while reader.u8()? != 0 {
            if reader.pos() - start > MAX_TEXT {
                return Err(romi_core::Error::malformed("a gzip name is too long"));
            }
        }
        Ok(data.get(start..reader.pos() - 1))
    };
    let name = text(flags & FNAME != 0)?;
    text(flags & FCOMMENT != 0)?;
    if flags & FHCRC != 0 {
        reader.skip(2)?;
    }
    Ok(Header {
        time,
        os,
        name,
        body: reader.pos(),
    })
}

/// Checks the header of the first deflate block, which random data rarely
/// passes (RFC 1951, section 3.2).
fn first_block_is_plausible(body: &[u8]) -> bool {
    let Some(first) = body.first() else {
        return false;
    };
    match (first >> 1) & 3 {
        0 => body
            .get(1..5)
            .is_some_and(|b| b[0] == !b[2] && b[1] == !b[3]),
        1 => true,
        2 => body
            .get(1)
            .is_some_and(|second| first >> 3 <= 29 && second & 0x1f <= 29),
        _ => false,
    }
}

fn recognize(data: &[u8], _carved: bool) -> Option<Confidence> {
    let header = header(data).ok()?;
    let body = data.get(header.body..)?;
    let known_os = header.os <= 13 || header.os == 0xff;
    (known_os && first_block_is_plausible(body)).then_some(Confidence::Medium)
}

fn describe(cx: &mut Cx<'_>, data: &[u8]) {
    let Ok(header) = header(data) else { return };
    if header.time != 0 {
        cx.attr("modified", header.time);
    }
    cx.attr_opt("originalName", header.name.map(lossy));
}
