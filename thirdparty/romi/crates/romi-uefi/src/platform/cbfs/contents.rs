//! What a CBFS file holds: its attributes, its hash, and the payload behind
//! compression, stage headers and payload segments.

use super::super::amd_microcode;
use super::header::{self, Compression, File};
use romi_core::*;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

/// The header of a stage of the older format, before its data.
const LEGACY_STAGE_HEADER: usize = 28;
/// A payload segment table entry.
const SEGMENT_SIZE: usize = 28;
const MAX_SEGMENTS: usize = 64;
const SEGMENT_CODE: u32 = 0x434f_4445;
const SEGMENT_DATA: u32 = 0x4441_5441;
/// Notes that older versions of cbfstool added.
const SEGMENT_PARAMS: u32 = 0x5041_5241;
const SEGMENT_BSS: u32 = 0x4253_5320;
const SEGMENT_ENTRY: u32 = 0x454e_5452;
/// The hash algorithms of vboot's `vb2_hash_algorithm`.
const HASHES: [(u8, &str); 5] = [
    (1, "sha1"),
    (2, "sha256"),
    (3, "sha512"),
    (4, "sha224"),
    (5, "sha384"),
];

pub(super) fn describe(cx: &mut Cx<'_>, file: &File<'_>) -> Result<()> {
    attributes(cx, file);
    let data = cx.data().clone();
    check_hash(cx, file, &data);
    match file.kind {
        header::TYPE_DELETED | header::TYPE_EMPTY => Ok(()),
        header::TYPE_MASTER_HEADER => master_header(cx, &data),
        header::TYPE_PAYLOAD => payload(cx, &data),
        header::TYPE_LEGACY_STAGE => legacy_stage(cx, &data),
        _ => {
            let compression = file.attributes.compression;
            if compression != Compression::None {
                decompress(cx, compression, &data, file.attributes.decompressed_size)?;
            }
            dispatch(cx, file)
        }
    }
}

/// Hands the data, decompressed by now, to the format that fits the file.
fn dispatch(cx: &mut Cx<'_>, file: &File<'_>) -> Result<()> {
    let name = file.name.as_str();
    if name == "sbom" || name.ends_with("/sbom") {
        return cx.descend(Mode::As("uswid"));
    }
    if matches!(name, "config" | "revision" | "build_info") {
        return Ok(());
    }
    match file.kind {
        header::TYPE_STAGE | header::TYPE_BOOTBLOCK | header::TYPE_OPTION_ROM => {
            cx.descend(Mode::Exact)
        }
        // Intel updates have a header of their own, and AMD patches are bare.
        header::TYPE_MICROCODE if amd_microcode::is_patch(cx.data()) => {
            cx.descend(Mode::As("amd-microcode"))
        }
        header::TYPE_MICROCODE => cx.descend(Mode::Exact),
        header::TYPE_AMD_FIRMWARE => cx.descend(Mode::As("amd-psp")),
        _ => cx.descend(Mode::Search),
    }
}

fn attributes(cx: &mut Cx<'_>, file: &File<'_>) {
    let attributes = &file.attributes;
    cx.attr("typeCode", format!("0x{:x}", file.kind));
    cx.attr_opt("type", header::type_name(file.kind));
    cx.attr("length", file.length);
    if attributes.compression != Compression::None {
        cx.attr("compressionType", attributes.compression.name());
    }
    cx.attr_opt("decompressedSize", attributes.decompressed_size);
    cx.attr_opt("position", attributes.position);
    cx.attr_opt("alignment", attributes.alignment);
    if let Some(stage) = attributes.stage {
        cx.attr("loadAddress", format!("0x{:x}", stage.load));
        cx.attr("entryOffset", format!("0x{:x}", stage.entry));
        cx.attr("memorySize", stage.memory);
    }
    if !attributes.unknown.is_empty() {
        let tags: Vec<_> = attributes
            .unknown
            .iter()
            .map(|tag| format!("0x{tag:08x}"))
            .collect();
        cx.attr("unknownAttributes", tags);
    }
}

fn check_hash(cx: &mut Cx<'_>, file: &File<'_>, data: &[u8]) {
    let Some(hash) = &file.attributes.hash else {
        return;
    };
    let name = HASHES.iter().find(|(code, _)| *code == hash.algorithm);
    cx.attr(
        "hashAlgorithm",
        name.map_or_else(|| format!("type {}", hash.algorithm), |n| n.1.to_owned()),
    );
    cx.attr("hash", hex(hash.digest));
    let computed = match hash.algorithm {
        2 => Sha256::digest(data).to_vec(),
        3 => Sha512::digest(data).to_vec(),
        4 => Sha224::digest(data).to_vec(),
        5 => Sha384::digest(data).to_vec(),
        _ => return,
    };
    // Attributes are padded to four bytes, so compare only the digest.
    let verified = hash.digest.get(..computed.len()) == Some(computed.as_slice());
    cx.attr("hashVerified", verified);
    if !verified {
        cx.diag(Error::new(
            Code::ChecksumMismatch,
            "the file hash does not match its data",
        ));
    }
}

/// Replaces the data of the node with its decompressed form.
fn decompress(
    cx: &mut Cx<'_>,
    compression: Compression,
    data: &[u8],
    expected: Option<u32>,
) -> Result<()> {
    let algo = algorithm(compression)?;
    let decoded = cx.decode(algo, data)?;
    if expected.is_some_and(|size| decoded.data.len() != size as usize) {
        cx.diag(Error::malformed(
            "the decompressed size differs from the one the header states",
        ));
    }
    cx.set_decoded(algo, decoded.data);
    Ok(())
}

fn algorithm(compression: Compression) -> Result<Algo> {
    match compression {
        Compression::Lzma => Ok(Algo::Lzma),
        Compression::Lz4 => Ok(Algo::Lz4Frame),
        Compression::Zstd => Ok(Algo::Zstd),
        Compression::None | Compression::Unknown(_) => Err(Error::new(
            Code::CompressionUnsupported,
            format!("compression {} is not supported", compression.name()),
        )),
    }
}

/// The master header of images without an FMAP.
fn master_header(cx: &mut Cx<'_>, data: &[u8]) -> Result<()> {
    // The pointer to the master header at the end of an image is a file of
    // the same type that holds only an offset from that end.
    if let Ok(offset) = <[u8; 4]>::try_from(data) {
        cx.attr("headerPointer", i32::from_le_bytes(offset));
        return Ok(());
    }
    let mut reader = Reader::new(data);
    if reader.take(4)? != b"ORBC" {
        return Err(Error::malformed("the master header has no magic"));
    }
    let version = reader.u32_be()?;
    let flash_size = reader.u32_be()?;
    let bootblock_size = reader.u32_be()?;
    let alignment = reader.u32_be()?;
    let offset = reader.u32_be()?;
    let architecture = reader.u32_be()?;
    cx.attr("masterHeaderVersion", format!("0x{version:08x}"));
    cx.attr("flashSize", flash_size);
    cx.attr("bootblockSize", bootblock_size);
    cx.attr("alignment", alignment);
    cx.attr("filesOffset", offset);
    let architecture_name = match architecture {
        0x0000_0001 => Some("x86"),
        0x0000_0010 => Some("arm"),
        0x0000_aa64 => Some("aarch64"),
        0x0000_0100 => Some("mips"),
        0xc001_d0de => Some("riscv"),
        0x4075_70ff => Some("ppc64"),
        _ => None,
    };
    cx.attr_opt("architecture", architecture_name);
    Ok(())
}

fn legacy_stage(cx: &mut Cx<'_>, data: &Bytes) -> Result<()> {
    let mut reader = Reader::new(data);
    let compression = Compression::from_code(reader.u32_le()?);
    let entry = reader.u64_le()?;
    let load = reader.u64_le()?;
    let length = reader.u32_le()?;
    let memory = reader.u32_le()?;
    cx.attr("loadAddress", format!("0x{load:x}"));
    cx.attr("entryAddress", format!("0x{entry:x}"));
    cx.attr("memorySize", memory);
    let body = slice(data, LEGACY_STAGE_HEADER, length)?;
    let child = Child::new(Kind::Section, "stage-data").name("data");
    cx.child(child, LEGACY_STAGE_HEADER as u64, body.len() as u64, |cx| {
        if compression != Compression::None {
            decompress(cx, compression, &body, None)?;
        }
        cx.descend(Mode::Exact)
    })
}

struct Segment {
    name: &'static str,
    compression: Compression,
    offset: u32,
    load: u64,
    length: u32,
    memory: u32,
}

/// A simple ELF payload: a table of segments that ends with the entry point.
fn payload(cx: &mut Cx<'_>, data: &Bytes) -> Result<()> {
    let mut reader = Reader::new(data);
    let mut segments = Vec::new();
    let mut ended = false;
    while segments.len() < MAX_SEGMENTS {
        let mut entry = Reader::new(reader.take(SEGMENT_SIZE)?);
        let kind = entry.u32_be()?;
        let compression = Compression::from_code(entry.u32_be()?);
        let offset = entry.u32_be()?;
        let load = entry.u64_be()?;
        let length = entry.u32_be()?;
        let memory = entry.u32_be()?;
        let name = match kind {
            SEGMENT_CODE => "code",
            SEGMENT_DATA => "data",
            SEGMENT_BSS => "bss",
            SEGMENT_PARAMS => "parameters",
            SEGMENT_ENTRY => {
                cx.attr("entryAddress", format!("0x{load:x}"));
                ended = true;
                break;
            }
            _ => {
                return Err(Error::malformed(format!(
                    "unknown payload segment type 0x{kind:08x}"
                )));
            }
        };
        segments.push(Segment {
            name,
            compression,
            offset,
            load,
            length,
            memory,
        });
    }
    if !ended {
        cx.diag(Error::malformed("the payload has no entry segment"));
    }
    cx.attr("segmentCount", segments.len());
    segments.sort_by_key(|segment| segment.offset);
    for segment in segments {
        cx.tick()?;
        if segment.length == 0 {
            continue;
        }
        let child = Child::new(Kind::Section, "payload-segment").name(segment.name);
        let result = cx.child(child, segment.offset, segment.length, |cx| {
            cx.attr("loadAddress", format!("0x{:x}", segment.load));
            cx.attr("memorySize", segment.memory);
            if segment.compression != Compression::None {
                cx.attr("compressionType", segment.compression.name());
                let data = cx.data().clone();
                decompress(cx, segment.compression, &data, None)?;
            }
            cx.descend(Mode::Search)
        });
        cx.keep(result)?;
    }
    Ok(())
}
