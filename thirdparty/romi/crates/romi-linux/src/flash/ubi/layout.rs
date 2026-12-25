//! The on-flash structures of UBI, which the UBI documentation at
//! linux-mtd.infradead.org describes. Field offsets were checked against images
//! made by ubinize and written by Linux. All integers are big endian and every
//! header ends with a CRC-32 that starts from all ones.

use crate::flash::crc::crc32_from_ones;
use romi_core::{Reader, Result, lossy};

pub(super) const EC_MAGIC: &[u8; 4] = b"UBI#";
pub(super) const VID_MAGIC: &[u8; 4] = b"UBI!";
/// Size of the erase counter header and of the volume identifier header.
pub(super) const HEADER: usize = 64;
/// Size of one record of the volume table.
pub(super) const RECORD: usize = 172;
/// Most records in a volume table.
pub(super) const MAX_VOLUMES: usize = 128;
/// Internal volumes have identifiers from this value upwards.
pub(super) const INTERNAL: u32 = 0x7fff_efff;
/// The internal volume that holds the volume table.
pub(super) const LAYOUT_VOLUME: u32 = INTERNAL;
/// The internal volumes of fastmap, its superblock and its data.
pub(super) const FASTMAP_SUPERBLOCK: u32 = 0x7fff_f000;
pub(super) const FASTMAP_DATA: u32 = 0x7fff_f001;

/// The erase counter header at the start of a physical erase block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct EraseCounter {
    pub version: u8,
    pub erase_count: u64,
    pub vid_offset: u32,
    pub data_offset: u32,
    pub image_seq: u32,
}

/// The volume identifier header of a block that holds data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct VolumeId {
    pub volume_type: u8,
    pub copy_flag: u8,
    pub volume: u32,
    pub block: u32,
    pub data_size: u32,
    pub used_blocks: u32,
    pub data_pad: u32,
    pub data_crc: u32,
    pub sequence: u64,
}

/// What a header area holds.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Header<T> {
    Valid(T),
    /// Flash that was erased and not written since.
    Erased,
    /// Neither erased nor a header with a correct CRC.
    Damaged,
}

fn checked<'a>(data: &'a [u8], magic: &[u8; 4]) -> Header<Reader<'a>> {
    let Some(header) = data.get(..HEADER) else {
        return Header::Damaged;
    };
    if header.iter().all(|byte| *byte == 0xff) {
        return Header::Erased;
    }
    let (body, crc) = header.split_at(HEADER - 4);
    if !body.starts_with(magic) || crc32_from_ones(body).to_be_bytes() != crc {
        return Header::Damaged;
    }
    let mut reader = Reader::new(header);
    match reader.skip(4) {
        Ok(()) => Header::Valid(reader),
        Err(_) => Header::Damaged,
    }
}

fn read<T>(header: Header<Reader<'_>>, fields: impl FnOnce(Reader<'_>) -> Result<T>) -> Header<T> {
    match header {
        Header::Valid(reader) => fields(reader).map_or(Header::Damaged, Header::Valid),
        Header::Erased => Header::Erased,
        Header::Damaged => Header::Damaged,
    }
}

pub(super) fn erase_counter(data: &[u8]) -> Header<EraseCounter> {
    read(checked(data, EC_MAGIC), |mut reader| {
        let version = reader.u8()?;
        reader.skip(3)?;
        Ok(EraseCounter {
            version,
            erase_count: reader.u64_be()?,
            vid_offset: reader.u32_be()?,
            data_offset: reader.u32_be()?,
            image_seq: reader.u32_be()?,
        })
    })
}

pub(super) fn volume_id(data: &[u8]) -> Header<VolumeId> {
    read(checked(data, VID_MAGIC), |mut reader| {
        // Version, volume type, copy flag and compatibility of internal volumes.
        let [_, volume_type, copy_flag, _] = reader.array()?;
        let volume = reader.u32_be()?;
        let block = reader.u32_be()?;
        reader.skip(4)?;
        let data_size = reader.u32_be()?;
        let used_blocks = reader.u32_be()?;
        let data_pad = reader.u32_be()?;
        let data_crc = reader.u32_be()?;
        reader.skip(4)?;
        Ok(VolumeId {
            volume_type,
            copy_flag,
            volume,
            block,
            data_size,
            used_blocks,
            data_pad,
            data_crc,
            sequence: reader.u64_be()?,
        })
    })
}

/// One volume as the volume table describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Record {
    pub reserved_blocks: u32,
    pub alignment: u32,
    pub data_pad: u32,
    pub volume_type: u8,
    pub update_marker: u8,
    pub name: String,
    pub flags: u8,
}

/// Parses one volume table record, or `None` when its CRC is wrong. Unused
/// records have no reserved blocks.
pub(super) fn record(data: &[u8]) -> Option<Record> {
    let record = data.get(..RECORD)?;
    let (body, crc) = record.split_at(RECORD - 4);
    if crc32_from_ones(body).to_be_bytes() != crc {
        return None;
    }
    let mut reader = Reader::new(body);
    let reserved_blocks = reader.u32_be().ok()?;
    let alignment = reader.u32_be().ok()?;
    let data_pad = reader.u32_be().ok()?;
    let volume_type = reader.u8().ok()?;
    let update_marker = reader.u8().ok()?;
    let name_length = usize::from(reader.u16_be().ok()?);
    let name = reader.take(128usize).ok()?;
    Some(Record {
        reserved_blocks,
        alignment,
        data_pad,
        volume_type,
        update_marker,
        name: lossy(&name[..name_length.min(name.len())]),
        flags: reader.u8().ok()?,
    })
}
