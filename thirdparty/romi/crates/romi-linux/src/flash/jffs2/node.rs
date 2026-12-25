//! JFFS2 nodes. D. Woodhouse's paper "JFFS: The Journalling Flash File System"
//! (Ottawa Linux Symposium, 2001) describes the design. Field offsets and the
//! CRC coverage were checked against images made by mkfs.jffs2 and written by
//! Linux. A node is written in the byte order of the machine that wrote it.

use crate::flash::crc::crc32_from_zero;
use romi_core::{Code, Error, Reader, Result};

/// Size of the common header: magic, type, total length and header CRC.
pub(super) const HEADER: usize = 12;
/// A node type with this bit set is in use; clearing it makes a node obsolete
/// on NOR flash without erasing it.
const ACCURATE: u16 = 0x2000;
/// A reader that does not know a type with both of these bits must not mount
/// the filesystem.
const INCOMPATIBLE: u16 = 0xc000;

pub(super) const DIRENT: u16 = 0xe001;
pub(super) const INODE: u16 = 0xe002;
pub(super) const CLEANMARKER: u16 = 0x2003;
pub(super) const PADDING: u16 = 0x2004;
pub(super) const SUMMARY: u16 = 0x2006;
pub(super) const XATTR: u16 = 0xe008;
pub(super) const XREF: u16 = 0xe009;

pub(super) fn known(kind: u16) -> bool {
    matches!(
        kind,
        DIRENT | INODE | CLEANMARKER | PADDING | SUMMARY | XATTR | XREF
    )
}

pub(super) fn incompatible(kind: u16) -> bool {
    kind & INCOMPATIBLE == INCOMPATIBLE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Endian {
    Little,
    Big,
}

impl Endian {
    /// The byte order in which `data` starts with the node magic 0x1985.
    pub fn of(data: &[u8]) -> Option<Self> {
        match data.get(..2)? {
            [0x85, 0x19] => Some(Endian::Little),
            [0x19, 0x85] => Some(Endian::Big),
            _ => None,
        }
    }

    pub fn u16(self, reader: &mut Reader<'_>) -> Result<u16> {
        match self {
            Endian::Little => reader.u16_le(),
            Endian::Big => reader.u16_be(),
        }
    }

    pub fn u32(self, reader: &mut Reader<'_>) -> Result<u32> {
        match self {
            Endian::Little => reader.u32_le(),
            Endian::Big => reader.u32_be(),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Endian::Little => "little",
            Endian::Big => "big",
        }
    }
}

/// The header of a node whose header CRC is correct.
#[derive(Debug, Clone, Copy)]
pub(super) struct Header {
    /// The type with the accurate bit set.
    pub kind: u16,
    pub obsolete: bool,
    pub length: usize,
}

pub(super) fn header(data: &[u8], endian: Endian) -> Option<Header> {
    if Endian::of(data) != Some(endian) {
        return None;
    }
    let mut reader = Reader::new(data);
    reader.skip(2).ok()?;
    let stored = endian.u16(&mut reader).ok()?;
    let length = endian.u32(&mut reader).ok()?;
    let crc = endian.u32(&mut reader).ok()?;
    let mut covered = [0; 8];
    covered.copy_from_slice(data.get(..8)?);
    let kind = stored | ACCURATE;
    let kind_bytes = match endian {
        Endian::Little => kind.to_le_bytes(),
        Endian::Big => kind.to_be_bytes(),
    };
    covered[2..4].copy_from_slice(&kind_bytes);
    let length = usize::try_from(length).ok()?;
    (length >= HEADER && crc32_from_zero(&covered) == crc).then_some(Header {
        kind,
        obsolete: stored & ACCURATE == 0,
        length,
    })
}

fn checked(data: &[u8], crc: u32, what: &'static str) -> Result<()> {
    if crc32_from_zero(data) == crc {
        Ok(())
    } else {
        Err(Error::new(Code::ChecksumMismatch, what))
    }
}

fn prefix(node: &[u8], size: usize) -> Result<&[u8]> {
    node.get(..size)
        .ok_or_else(|| Error::truncated("a node is shorter than its fields"))
}

/// A directory entry. Inode zero removes the name.
#[derive(Debug, Clone)]
pub(super) struct Dirent<'a> {
    pub parent: u32,
    pub version: u32,
    pub inode: u32,
    pub kind: u8,
    pub name: &'a [u8],
}

pub(super) fn dirent(node: &[u8], endian: Endian) -> Result<Dirent<'_>> {
    let mut reader = Reader::at(node, HEADER)?;
    let parent = endian.u32(&mut reader)?;
    let version = endian.u32(&mut reader)?;
    let inode = endian.u32(&mut reader)?;
    reader.skip(4)?;
    let [name_length, kind, _, _] = reader.array()?;
    let node_crc = endian.u32(&mut reader)?;
    let name_crc = endian.u32(&mut reader)?;
    let name = reader.take(name_length)?;
    checked(
        prefix(node, 32)?,
        node_crc,
        "the CRC of a directory entry does not match",
    )?;
    checked(name, name_crc, "the CRC of a name does not match")?;
    Ok(Dirent {
        parent,
        version,
        inode,
        kind,
        name,
    })
}

/// An inode node: the metadata of the file and one range of its data.
#[derive(Debug, Clone, Copy)]
pub(super) struct Inode<'a> {
    pub inode: u32,
    pub version: u32,
    pub mode: u32,
    pub uid: u16,
    pub gid: u16,
    /// Size of the file at the time of writing.
    pub file_size: u32,
    /// Range of the file that `data` holds.
    pub offset: u32,
    pub size: u32,
    pub compression: u8,
    pub data: &'a [u8],
}

pub(super) fn inode(node: &[u8], endian: Endian) -> Result<Inode<'_>> {
    let mut reader = Reader::at(node, HEADER)?;
    let number = endian.u32(&mut reader)?;
    let version = endian.u32(&mut reader)?;
    let mode = endian.u32(&mut reader)?;
    let uid = endian.u16(&mut reader)?;
    let gid = endian.u16(&mut reader)?;
    let file_size = endian.u32(&mut reader)?;
    // Access, modification and change times.
    reader.skip(12)?;
    let offset = endian.u32(&mut reader)?;
    let stored = endian.u32(&mut reader)?;
    let size = endian.u32(&mut reader)?;
    let [compression, _] = reader.array()?;
    reader.skip(2)?;
    let data_crc = endian.u32(&mut reader)?;
    let node_crc = endian.u32(&mut reader)?;
    checked(
        prefix(node, 60)?,
        node_crc,
        "the CRC of an inode node does not match",
    )?;
    let data = reader.take(stored)?;
    checked(data, data_crc, "the CRC of file data does not match")?;
    Ok(Inode {
        inode: number,
        version,
        mode,
        uid,
        gid,
        file_size,
        offset,
        size,
        compression,
        data,
    })
}

/// The value of an extended attribute.
#[derive(Debug, Clone, Copy)]
pub(super) struct Xattr<'a> {
    pub id: u32,
    pub version: u32,
    /// Index of the name space.
    pub prefix: u8,
    pub name: &'a [u8],
    pub value: &'a [u8],
}

pub(super) fn xattr(node: &[u8], endian: Endian) -> Result<Xattr<'_>> {
    let mut reader = Reader::at(node, HEADER)?;
    let id = endian.u32(&mut reader)?;
    let version = endian.u32(&mut reader)?;
    let [prefix_index, name_length] = reader.array()?;
    let value_length = endian.u16(&mut reader)?;
    let data_crc = endian.u32(&mut reader)?;
    let node_crc = endian.u32(&mut reader)?;
    checked(
        prefix(node, 28)?,
        node_crc,
        "the CRC of an extended attribute does not match",
    )?;
    let data = reader.take(usize::from(name_length) + 1 + usize::from(value_length))?;
    checked(
        data,
        data_crc,
        "the CRC of an attribute value does not match",
    )?;
    let (name, rest) = data.split_at(usize::from(name_length));
    Ok(Xattr {
        id,
        version,
        prefix: prefix_index,
        name,
        value: rest.get(1..).unwrap_or_default(),
    })
}

/// The link between an inode and an extended attribute. An odd sequence number
/// removes it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Xref {
    pub inode: u32,
    pub id: u32,
    pub sequence: u32,
}

pub(super) fn xref(node: &[u8], endian: Endian) -> Result<Xref> {
    let mut reader = Reader::at(node, HEADER)?;
    let inode = endian.u32(&mut reader)?;
    let id = endian.u32(&mut reader)?;
    let sequence = endian.u32(&mut reader)?;
    let node_crc = endian.u32(&mut reader)?;
    checked(
        prefix(node, 24)?,
        node_crc,
        "the CRC of an attribute reference does not match",
    )?;
    Ok(Xref {
        inode,
        id,
        sequence,
    })
}
