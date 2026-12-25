//! YAFFS2, recognized but not read. The fields of an object header follow
//! published descriptions of YAFFS; no image made by a YAFFS tool was available
//! to check them. Images have no superblock, and each chunk is followed by a
//! spare area whose size and layout depend on the flash and the driver, so the
//! files are not listed.

#[cfg(test)]
mod tests;

use romi_core::{
    Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Reader, Result, lossy,
};

pub(super) struct Yaffs2;

/// An unused checksum field, which mkyaffs2image fills with ones.
const MAGICS: &[Magic] = &[Magic {
    bytes: &[0xff, 0xff],
    offset: 8,
    align: 0,
}];

/// Bytes of an object header that are checked: up to the file size.
const HEADER: usize = 296;
/// Size of a chunk with its spare area, for the common NAND page sizes. A dump
/// without spare areas has the plain page size.
const STRIDES: [(usize, usize); 8] = [
    (512, 16),
    (2048, 64),
    (4096, 128),
    (4096, 224),
    (8192, 448),
    (512, 0),
    (2048, 0),
    (4096, 0),
];

#[derive(Debug)]
struct Object {
    kind: u32,
    parent: u32,
    name: String,
}

/// Reads an object header whose fields are all plausible.
fn object(data: &[u8], big: bool) -> Option<Object> {
    let data = data.get(..HEADER)?;
    let word = |offset: usize| {
        let mut reader = Reader::at(data, offset).ok()?;
        if big {
            reader.u32_be().ok()
        } else {
            reader.u32_le().ok()
        }
    };
    let kind = word(0)?;
    let parent = word(4)?;
    if data.get(8..10)? != [0xff, 0xff] {
        return None;
    }
    let name = data.get(10..266)?;
    let length = name.iter().position(|byte| *byte == 0)?;
    let (name, rest) = name.split_at(length);
    if name.is_empty()
        || name
            .iter()
            .any(|byte| byte.is_ascii_control() || *byte == b'/')
    {
        return None;
    }
    if rest.iter().any(|byte| *byte != 0 && *byte != 0xff) {
        return None;
    }
    let mode = word(268)?;
    // 1 file, 2 symlink, 3 directory, 4 hard link, 5 device or pipe.
    let plausible = match kind {
        1 => mode & 0o170_000 == 0o100_000,
        2 => mode & 0o170_000 == 0o120_000,
        3 => mode & 0o170_000 == 0o040_000,
        4 => true,
        5 => matches!(
            mode & 0o170_000,
            0o020_000 | 0o060_000 | 0o010_000 | 0o140_000
        ),
        _ => false,
    };
    (plausible && parent > 0 && parent < 0x4_0000).then(|| Object {
        kind,
        parent,
        name: lossy(name),
    })
}

struct Found {
    big: bool,
    chunk: usize,
    spare: usize,
}

/// The first object is in the root directory, and a second object header
/// follows at a multiple of a chunk.
fn layout(data: &[u8]) -> Option<Found> {
    let (big, first) = [false, true]
        .into_iter()
        .find_map(|big| Some((big, object(data, big)?)))?;
    if first.parent != 1 {
        return None;
    }
    // A file's data takes chunks between its header and the next, so the
    // layout that needs the fewest chunks to reach it is the right one.
    let fewest = STRIDES.iter().filter_map(|&(chunk, spare)| {
        let index = (1..=64usize).find(|index| {
            data.get(index * (chunk + spare)..)
                .is_some_and(|rest| object(rest, big).is_some())
        })?;
        Some((index, std::cmp::Reverse(chunk + spare), chunk, spare))
    });
    fewest
        .min()
        .map(|(_, _, chunk, spare)| Found { big, chunk, spare })
}

impl Parser for Yaffs2 {
    fn format(&self) -> Format {
        Format {
            id: "yaffs2",
            kind: Kind::Filesystem,
            version: 1,
            description: "YAFFS2 filesystem (recognized, files are not listed)",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        layout(data).map(|_| Match::new(Confidence::Medium, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let found =
            layout(&data).ok_or_else(|| Error::malformed("there is no pair of object headers"))?;
        cx.attr("byteOrder", if found.big { "big" } else { "little" });
        cx.attr("chunkSize", found.chunk);
        cx.attr("spareSize", found.spare);
        if let Some(first) = object(&data, found.big) {
            cx.attr("firstObject", first.name);
            cx.attr("firstObjectType", first.kind);
        }
        Err(Error::new(
            Code::FilesystemUnsupported,
            "the files of YAFFS2 are not listed",
        ))
    }
}
