//! The CBFS file header and its attributes, from coreboot's BSD licensed
//! `commonlib/bsd/include/commonlib/bsd/cbfs_serialized.h`. All numbers are
//! big-endian.

use romi_core::*;

pub(super) const MAGIC: &[u8] = b"LARCHIVE";
/// Files start at a multiple of this from the start of the filesystem.
pub(super) const ALIGNMENT: usize = 64;
const FIXED_SIZE: usize = 24;
/// The header, name and attributes are far shorter than this.
const MAX_METADATA: u32 = 4096;
const MAX_ATTRIBUTES: usize = 32;

pub(super) const TYPE_DELETED: u32 = 0;
pub(super) const TYPE_EMPTY: u32 = 0xffff_ffff;
pub(super) const TYPE_BOOTBLOCK: u32 = 0x01;
pub(super) const TYPE_MASTER_HEADER: u32 = 0x02;
pub(super) const TYPE_LEGACY_STAGE: u32 = 0x10;
pub(super) const TYPE_STAGE: u32 = 0x11;
pub(super) const TYPE_PAYLOAD: u32 = 0x20;
pub(super) const TYPE_OPTION_ROM: u32 = 0x30;
pub(super) const TYPE_MICROCODE: u32 = 0x53;
pub(super) const TYPE_FSP: u32 = 0x60;
pub(super) const TYPE_AMD_FIRMWARE: u32 = 0x80;

const TYPE_NAMES: [(u32, &str); 25] = [
    (TYPE_DELETED, "deleted"),
    (TYPE_EMPTY, "empty"),
    (TYPE_BOOTBLOCK, "bootblock"),
    (TYPE_MASTER_HEADER, "cbfs-header"),
    (0x03, "ecbfs-mcache"),
    (TYPE_LEGACY_STAGE, "legacy-stage"),
    (TYPE_STAGE, "stage"),
    (TYPE_PAYLOAD, "payload"),
    (0x21, "fit-payload"),
    (TYPE_OPTION_ROM, "option-rom"),
    (0x40, "boot-splash"),
    (0x50, "raw"),
    (0x51, "vsa"),
    (0x52, "mbi"),
    (TYPE_MICROCODE, "microcode"),
    (0x54, "intel-fit"),
    (TYPE_FSP, "fsp"),
    (0x61, "mrc"),
    (0x62, "mma"),
    (0x63, "efi"),
    (0x70, "struct"),
    (TYPE_AMD_FIRMWARE, "amdfw"),
    (0xaa, "cmos-default"),
    (0xab, "spd"),
    (0xac, "mrc-cache"),
];
const TYPE_CMOS_LAYOUT: u32 = 0x1aa;

pub(super) fn type_name(kind: u32) -> Option<&'static str> {
    if kind == TYPE_CMOS_LAYOUT {
        return Some("cmos-layout");
    }
    TYPE_NAMES
        .iter()
        .find(|(known, _)| *known == kind)
        .map(|(_, name)| *name)
}

const TAG_COMPRESSION: u32 = 0x4243_5a4c;
const TAG_HASH: u32 = 0x6873_6148;
const TAG_POSITION: u32 = 0x4243_5350;
const TAG_ALIGNMENT: u32 = 0x4243_4c41;
const TAG_STAGE: u32 = 0x5374_6748;
/// An unused attribute is filled with zeros or ones.
const TAG_UNUSED: [u32; 2] = [0, u32::MAX];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Compression {
    None,
    Lzma,
    Lz4,
    Zstd,
    Unknown(u32),
}

impl Compression {
    pub fn from_code(code: u32) -> Self {
        match code {
            0 => Self::None,
            1 => Self::Lzma,
            2 => Self::Lz4,
            3 => Self::Zstd,
            other => Self::Unknown(other),
        }
    }

    pub fn name(self) -> String {
        match self {
            Self::None => "none".to_owned(),
            Self::Lzma => "lzma".to_owned(),
            Self::Lz4 => "lz4".to_owned(),
            Self::Zstd => "zstd".to_owned(),
            Self::Unknown(code) => format!("type {code}"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Stage {
    pub load: u64,
    pub entry: u32,
    pub memory: u32,
}

#[derive(Debug, Clone)]
pub(super) struct Hash<'a> {
    pub algorithm: u8,
    pub digest: &'a [u8],
}

#[derive(Debug, Clone)]
pub(super) struct Attributes<'a> {
    pub compression: Compression,
    pub decompressed_size: Option<u32>,
    pub hash: Option<Hash<'a>>,
    pub stage: Option<Stage>,
    pub position: Option<u32>,
    pub alignment: Option<u32>,
    /// Tags that are not known.
    pub unknown: Vec<u32>,
}

#[derive(Debug, Clone)]
pub(super) struct File<'a> {
    pub kind: u32,
    pub name: String,
    /// Offset of the data from the header.
    pub data_offset: u32,
    pub length: u32,
    pub attributes: Attributes<'a>,
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    Reader::at(data, at).ok()?.u32_be().ok()
}

/// The header at the start of `data`, when the whole file fits in it.
pub(super) fn read(data: &[u8]) -> Option<File<'_>> {
    if data.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    let length = be32(data, 8)?;
    let kind = be32(data, 12)?;
    let attributes_offset = be32(data, 16)?;
    let data_offset = be32(data, 20)?;
    if data_offset < FIXED_SIZE as u32
        || data_offset > MAX_METADATA
        || attributes_offset > data_offset
        || u64::from(data_offset) + u64::from(length) > data.len() as u64
    {
        return None;
    }
    let header = data.get(..data_offset as usize)?;
    let name_end = match attributes_offset {
        0 => header.len(),
        at if (at as usize) >= FIXED_SIZE => at as usize,
        _ => return None,
    };
    let name = lossy(header.get(FIXED_SIZE..name_end)?);
    let attributes = attributes(header, attributes_offset as usize);
    Some(File {
        kind,
        name,
        data_offset,
        length,
        attributes,
    })
}

fn attributes(header: &[u8], start: usize) -> Attributes<'_> {
    let mut found = Attributes {
        compression: Compression::None,
        decompressed_size: None,
        hash: None,
        stage: None,
        position: None,
        alignment: None,
        unknown: Vec::new(),
    };
    let mut at = start;
    if at == 0 {
        return found;
    }
    for _ in 0..MAX_ATTRIBUTES {
        let (Some(tag), Some(length)) = (be32(header, at), be32(header, at + 4)) else {
            break;
        };
        let Some(body) = (length >= 8)
            .then(|| header.get(at + 8..at.saturating_add(length as usize)))
            .flatten()
        else {
            break;
        };
        match tag {
            TAG_COMPRESSION => {
                if let (Some(code), Some(size)) = (be32(body, 0), be32(body, 4)) {
                    found.compression = Compression::from_code(code);
                    found.decompressed_size = Some(size);
                }
            }
            TAG_HASH => {
                if let (Some(code), Some(digest)) = (be32(body, 0), body.get(4..)) {
                    found.hash = Some(Hash {
                        algorithm: code.to_be_bytes()[3],
                        digest,
                    });
                }
            }
            TAG_STAGE => {
                let load = Reader::new(body).u64_be().ok();
                if let (Some(load), Some(entry), Some(memory)) =
                    (load, be32(body, 8), be32(body, 12))
                {
                    found.stage = Some(Stage {
                        load,
                        entry,
                        memory,
                    });
                }
            }
            TAG_POSITION => found.position = be32(body, 0),
            TAG_ALIGNMENT => found.alignment = be32(body, 0),
            tag if TAG_UNUSED.contains(&tag) => {}
            other => found.unknown.push(other),
        }
        at += length as usize;
    }
    found
}
