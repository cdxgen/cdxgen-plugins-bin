//! Compressed payloads. Each node takes the decompressed bytes as its own data
//! and holds one child for the content.

mod bzip2;
mod gzip;
mod lz4;
mod lzma;
mod lzop;
mod xz;
mod zstd;

#[cfg(test)]
mod tests;

use super::kernel;
use super::util::is_boot_material;
use romi_core::{
    Algo, Bytes, Child, Code, Cx, Error, Format, Kind, Magic, Match, Mode, Origin, Parser,
    Registry, Result,
};

/// Most bytes that the members of one stream may decompress to together.
const MAX_JOINED: u64 = 256 << 20;
/// Most members of one stream that are joined.
const MAX_MEMBERS: u32 = 4096;

pub(super) fn register(registry: &mut Registry) {
    registry.add(gzip::GZIP);
    registry.add(xz::XZ);
    registry.add(lzma::LZMA);
    registry.add(zstd::ZSTD);
    registry.add(bzip2::BZIP2);
    registry.add(lz4::LZ4);
    registry.add(lzop::Lzop);
}

/// A compression format whose decoder is part of the core.
struct Codec {
    format: Format,
    magics: &'static [Magic],
    /// How sure it is that the data starts with a stream of this format. The
    /// flag is set for bytes found by searching, which deserve more doubt.
    recognize: fn(&[u8], bool) -> Option<romi_core::Confidence>,
    /// The decompression method of the stream at the start of the data.
    algo: fn(&[u8]) -> Option<Algo>,
    describe: fn(&mut Cx<'_>, &[u8]),
    /// Whether streams that follow each other form one content, as the
    /// format's specification says.
    joins: bool,
}

/// The result of decompressing one stream or a run of streams.
pub(super) struct Stream {
    pub algo: Algo,
    pub data: Vec<u8>,
    /// Bytes of input used.
    pub consumed: usize,
    pub members: u32,
}

/// Decompresses the stream at the start of `input` and, if `joins` allows, the
/// streams of the same format after it.
fn decompress(cx: &mut Cx<'_>, codec: &Codec, input: &[u8]) -> Result<Stream> {
    let mut at = 0;
    let mut out = Vec::new();
    let mut algo = None;
    let mut members = 0;
    while let Some(rest) = input.get(at..).filter(|rest| !rest.is_empty()) {
        cx.tick()?;
        let Some(next) = (codec.algo)(rest) else {
            break;
        };
        let decoded = cx.decode_up_to(next, rest, MAX_JOINED.saturating_sub(out.len() as u64));
        let decoded = match decoded {
            Ok(decoded) => decoded,
            Err(error) if members == 0 || error.code.ends_walk() => return Err(error),
            Err(error) => {
                cx.diag(error);
                break;
            }
        };
        if decoded.consumed == 0 {
            break;
        }
        algo = Some(next);
        at += decoded.consumed;
        members += 1;
        if out.is_empty() {
            out = decoded.data;
        } else {
            out.extend_from_slice(&decoded.data);
        }
        let more = input
            .get(at..)
            .is_some_and(|rest| (codec.recognize)(rest, false).is_some());
        if !codec.joins || !more {
            break;
        }
        if members == MAX_MEMBERS {
            cx.diag(Error::new(Code::NodeLimit, "too many compressed members"));
            break;
        }
    }
    let algo = algo.ok_or_else(|| {
        Error::new(
            Code::DecompressionFailed,
            "the data holds no compressed stream",
        )
    })?;
    Ok(Stream {
        algo,
        data: out,
        consumed: at,
        members,
    })
}

/// Makes the decompressed bytes the data of this node, opens the content and
/// accounts for what follows the stream in `input`.
pub(super) fn open(cx: &mut Cx<'_>, stream: Stream, input: &Bytes) -> Result<()> {
    let tail = input.slice(stream.consumed.min(input.len())..);
    let appended_size = u32::try_from(stream.data.len())
        .is_ok_and(|size| tail.as_ref() == size.to_le_bytes().as_slice());
    cx.set_decoded(stream.algo, stream.data);
    if stream.members > 1 {
        cx.attr("members", stream.members);
    }
    if !tail.is_empty() {
        cx.attr("compressedSize", stream.consumed);
    }
    let size = cx.data().len();
    if size > 0 {
        let result = cx.child(Child::new(Kind::Blob, "unknown"), 0, size, content);
        cx.keep(result)?;
    }
    if tail.is_empty() {
        return Ok(());
    }
    if appended_size {
        // Build systems append the decompressed size to kernel payloads.
        cx.attr("appendedSize", size);
    } else if tail.iter().all(|byte| *byte == 0) || tail.iter().all(|byte| *byte == 0xff) {
        cx.attr("trailingPadding", tail.len());
    } else {
        cx.attr("trailingOffset", stream.consumed);
        let child = Child::new(Kind::Blob, "unknown").name("trailing data");
        let result = cx.derived(child, tail, |cx| cx.descend(Mode::Search));
        cx.keep(result)?;
    }
    Ok(())
}

/// Recognizes decompressed or embedded content, including a kernel that has no
/// header of its own.
pub(super) fn content(cx: &mut Cx<'_>) -> Result<()> {
    if kernel::is_headerless(cx.data()) {
        cx.descend(Mode::As(kernel::ID))
    } else {
        cx.descend(Mode::Search)
    }
}

impl Parser for Codec {
    fn format(&self) -> Format {
        self.format
    }

    fn magics(&self) -> &'static [Magic] {
        self.magics
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        if !origin.path.is_none_or(is_boot_material) {
            return None;
        }
        (self.recognize)(data, origin.carved).map(|confidence| Match::new(confidence, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        (self.describe)(cx, &data);
        let stream = decompress(cx, self, &data)?;
        open(cx, stream, &data)
    }
}

/// Decompresses a stream of the format `id` at the start of `data`, for parsers
/// that find streams inside their own structures.
pub(super) fn expand(cx: &mut Cx<'_>, id: &str, data: &[u8]) -> Result<Stream> {
    if id == "lzop" {
        return lzop::stream(cx, data);
    }
    let codec = codec(id)
        .ok_or_else(|| Error::new(Code::CompressionUnsupported, format!("no decoder for {id}")))?;
    decompress(cx, codec, data)
}

fn codec(id: &str) -> Option<&'static Codec> {
    [
        &gzip::GZIP,
        &xz::XZ,
        &lzma::LZMA,
        &zstd::ZSTD,
        &bzip2::BZIP2,
        &lz4::LZ4,
    ]
    .into_iter()
    .find(|codec| codec.format.id == id)
}

/// The format id of the stream that starts `data`, if the header is plausible.
pub(super) fn sniff(data: &[u8]) -> Option<&'static str> {
    ["gzip", "xz", "lzma", "zstd", "bzip2", "lz4"]
        .into_iter()
        .filter_map(codec)
        .find(|codec| (codec.recognize)(data, false).is_some())
        .map(|codec| codec.format.id)
        .or_else(|| lzop::header_is_valid(data).then_some("lzop"))
}
