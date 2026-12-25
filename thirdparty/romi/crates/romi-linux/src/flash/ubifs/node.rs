//! Nodes, the unit of everything UBIFS writes. The white paper "UBIFS file
//! system" (A. Hunter, 2008) describes their purpose. Field offsets were checked
//! against images made by mkfs.ubifs and written by Linux. All integers are
//! little endian.

use romi_core::checksum::crc32_raw;
use romi_core::{Code, Error, Reader, Result};

pub(super) const MAGIC: [u8; 4] = 0x0610_1831_u32.to_le_bytes();
/// Longest node that is read. Data and inode nodes hold at most one block of
/// content, so only index nodes with an unusual fanout could be larger.
const MAX_NODE: usize = 64 << 10;
/// Size of the common header of every node.
pub(super) const COMMON: usize = 24;

pub(super) const INODE: u8 = 0;
pub(super) const DATA: u8 = 1;
pub(super) const DIRECTORY_ENTRY: u8 = 2;
pub(super) const XATTR_ENTRY: u8 = 3;
pub(super) const TRUNCATION: u8 = 4;
pub(super) const PADDING: u8 = 5;
pub(super) const SUPERBLOCK: u8 = 6;
pub(super) const MASTER: u8 = 7;
pub(super) const REFERENCE: u8 = 8;
pub(super) const INDEX: u8 = 9;
pub(super) const COMMIT_START: u8 = 10;

/// One node whose CRC is correct.
#[derive(Debug, Clone, Copy)]
pub(super) struct Node<'a> {
    pub kind: u8,
    /// Whether the node belongs to a group and ends it: 0 is no group, 1 in a
    /// group and 2 last of a group.
    pub group: u8,
    pub sequence: u64,
    /// The whole node with its header.
    pub bytes: &'a [u8],
}

impl<'a> Node<'a> {
    /// A cursor at `offset` of the node.
    pub fn at(&self, offset: usize) -> Result<Reader<'a>> {
        Reader::at(self.bytes, offset)
    }
}

/// Reads the node at `offset`.
pub(super) fn read(data: &[u8], offset: usize) -> Result<Node<'_>> {
    let mut reader = Reader::at(data, offset)?;
    if reader.array()? != MAGIC {
        return Err(Error::malformed("no UBIFS node where one is expected"));
    }
    let crc = reader.u32_le()?;
    let sequence = reader.u64_le()?;
    let length = reader.u32_le()? as usize;
    let [kind, group] = reader.array()?;
    if !(COMMON..=MAX_NODE).contains(&length) {
        return Err(Error::malformed("a node has an impossible length"));
    }
    let bytes = offset
        .checked_add(length)
        .and_then(|end| data.get(offset..end))
        .ok_or_else(|| Error::truncated("a node extends past the end of the volume"))?;
    if bytes.get(8..).map(|bytes| crc32_raw(!0, bytes)) != Some(crc) {
        return Err(Error::new(
            Code::ChecksumMismatch,
            "the CRC of a node does not match",
        ));
    }
    Ok(Node {
        kind,
        group,
        sequence,
        bytes,
    })
}

/// The simple key format: an inode number, then a type in the top three bits
/// and a hash or block number in the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Key {
    pub inode: u32,
    pub kind: u8,
    pub value: u32,
}

impl Key {
    pub fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let inode = reader.u32_le()?;
        let word = reader.u32_le()?;
        Ok(Self {
            inode,
            kind: (word >> 29) as u8,
            value: word & 0x1fff_ffff,
        })
    }
}
