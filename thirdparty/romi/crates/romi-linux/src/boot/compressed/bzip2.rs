//! bzip2. The format has no formal specification; the layout used here is the
//! "BZh" header followed by a block or end-of-stream marker.

use super::Codec;
use romi_core::{Algo, Confidence, Cx, Format, Kind, Magic};

pub(super) const BZIP2: Codec = Codec {
    format: Format {
        id: "bzip2",
        kind: Kind::Section,
        version: 1,
        description: "bzip2 compressed data",
    },
    magics: &[Magic {
        bytes: b"BZh",
        offset: 0,
        align: 4,
    }],
    recognize,
    algo: |_| Some(Algo::Bzip2),
    describe,
    joins: true,
};

fn recognize(data: &[u8], _carved: bool) -> Option<Confidence> {
    let level = *data.get(3)?;
    let marker = data.get(4..10)?;
    // The binary coded digits of pi start a block, those of its square root end
    // the stream.
    let valid = data.starts_with(b"BZh")
        && level.is_ascii_digit()
        && level != b'0'
        && (marker == [0x31, 0x41, 0x59, 0x26, 0x53, 0x59]
            || marker == [0x17, 0x72, 0x45, 0x38, 0x50, 0x90]);
    valid.then_some(Confidence::High)
}

fn describe(cx: &mut Cx<'_>, data: &[u8]) {
    if let Some(level) = data.get(3) {
        cx.attr("blockSize", u64::from(level.saturating_sub(b'0')) * 100_000);
    }
}
