//! XZ, as the .xz file format specification (xz.tukaani.org) defines it.

use super::Codec;
use romi_core::checksum::crc32;
use romi_core::{Algo, Confidence, Cx, Format, Kind, Magic};

const MAGIC: &[u8] = &[0xfd, b'7', b'z', b'X', b'Z', 0];

pub(super) const XZ: Codec = Codec {
    format: Format {
        id: "xz",
        kind: Kind::Section,
        version: 1,
        description: "XZ compressed data",
    },
    magics: &[Magic {
        bytes: MAGIC,
        offset: 0,
        align: 4,
    }],
    recognize,
    algo: |data| data.starts_with(MAGIC).then_some(Algo::Xz),
    describe,
    joins: true,
};

/// The stream header is the magic, two flag bytes and their CRC-32.
fn check_type(data: &[u8]) -> Option<u8> {
    let header = data.get(..12)?;
    let flags = header.get(6..8)?;
    let stored = u32::from_le_bytes(header.get(8..12)?.try_into().ok()?);
    let valid = header.starts_with(MAGIC)
        && flags[0] == 0
        && flags[1] & 0xf0 == 0
        && crc32(flags) == stored;
    valid.then_some(flags[1])
}

fn recognize(data: &[u8], _carved: bool) -> Option<Confidence> {
    check_type(data).map(|_| Confidence::High)
}

fn describe(cx: &mut Cx<'_>, data: &[u8]) {
    let name = match check_type(data) {
        Some(0) => "none",
        Some(1) => "crc32",
        Some(4) => "crc64",
        Some(10) => "sha256",
        _ => return,
    };
    cx.attr("check", name);
}
