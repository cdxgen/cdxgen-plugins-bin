//! The nodes that make up the current state of the filesystem, keyed by what
//! they describe.

use super::node::{self, Key};
use romi_core::{Error, Result};
use std::collections::BTreeMap;

/// A node in the volume.
#[derive(Debug, Clone, Copy)]
pub(super) struct Located {
    pub offset: usize,
    pub sequence: u64,
}

/// A directory or extended attribute entry.
#[derive(Debug, Clone, Copy)]
pub(super) struct Named {
    /// Zero marks a deleted entry.
    pub inode: u64,
    pub kind: u8,
    pub sequence: u64,
}

/// Entries by the inode of their parent and their name.
pub(super) type Entries = BTreeMap<(u32, Vec<u8>), Named>;

#[derive(Debug, Default)]
pub(super) struct State {
    pub inodes: BTreeMap<u32, Located>,
    /// Data nodes by inode and block number.
    pub blocks: BTreeMap<(u32, u32), Located>,
    pub names: Entries,
    pub xattrs: Entries,
}

/// The key and name of a directory or extended attribute entry node.
pub(super) fn entry(node: &node::Node<'_>) -> Result<(Key, Vec<u8>, Named)> {
    let key = Key::read(&mut node.at(node::COMMON)?)?;
    let inode = node.at(40)?.u64_le()?;
    let mut reader = node.at(49)?;
    let kind = reader.u8()?;
    let length = reader.u16_le()?;
    reader.skip(4)?;
    let name = reader.take(length)?.to_vec();
    if name.is_empty() {
        return Err(Error::malformed("a directory entry has no name"));
    }
    let named = Named {
        inode,
        kind,
        sequence: node.sequence,
    };
    Ok((key, name, named))
}
