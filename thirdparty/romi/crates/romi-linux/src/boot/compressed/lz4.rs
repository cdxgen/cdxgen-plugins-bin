//! LZ4, as the LZ4 frame format description defines it, and the legacy frame
//! format of `lz4 -l` that Linux uses for kernels.

use super::Codec;
use romi_core::{Algo, Confidence, Cx, Format, Kind, Magic};

const FRAME: &[u8] = &0x184d_2204_u32.to_le_bytes();
const LEGACY: &[u8] = &0x184c_2102_u32.to_le_bytes();
/// Largest compressed block of the legacy format, for blocks of 8 MiB.
const LEGACY_BLOCK: u32 = (8 << 20) + (8 << 20) / 255 + 16;

pub(super) const LZ4: Codec = Codec {
    format: Format {
        id: "lz4",
        kind: Kind::Section,
        version: 1,
        description: "LZ4 compressed data, frame or legacy format",
    },
    magics: &[
        Magic {
            bytes: FRAME,
            offset: 0,
            align: 4,
        },
        Magic {
            bytes: LEGACY,
            offset: 0,
            align: 4,
        },
    ],
    recognize,
    algo,
    describe,
    joins: true,
};

fn algo(data: &[u8]) -> Option<Algo> {
    if data.starts_with(FRAME) {
        Some(Algo::Lz4Frame)
    } else if data.starts_with(LEGACY) {
        Some(Algo::Lz4Legacy)
    } else {
        None
    }
}

fn recognize(data: &[u8], _carved: bool) -> Option<Confidence> {
    let valid = match algo(data)? {
        Algo::Lz4Frame => {
            let flags = *data.get(4)?;
            let block = *data.get(5)?;
            // Version 01, reserved bits zero, block sizes 4 to 7.
            flags >> 6 == 1 && flags & 0x02 == 0 && block & 0x8f == 0 && block >> 4 >= 4
        }
        _ => {
            let size = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?);
            size > 0 && size <= LEGACY_BLOCK && usize::try_from(size).ok()? <= data.len() - 8
        }
    };
    valid.then_some(Confidence::Medium)
}

fn describe(cx: &mut Cx<'_>, data: &[u8]) {
    let variant = match algo(data) {
        Some(Algo::Lz4Frame) => "frame",
        _ => "legacy",
    };
    cx.attr("variant", variant);
}
