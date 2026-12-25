//! The files of the current state: inodes, their content and attributes.

use super::node;
use super::replay::BLOCK;
use super::state::State;
use crate::flash::tree::{self, Inode, Source};
use crate::holes::Holes;
use romi_core::{Algo, Code, Cx, EntryKind, EntryWriter, Error, Result};

/// Inode flag of files and directories that are encrypted.
const CRYPT: u32 = 0x40;
/// Inode flag of an inode that holds an extended attribute value.
const XATTR: u32 = 0x20;
const INODE_HEADER: usize = 160;

/// The fields of an inode node.
pub(super) struct InodeNode<'a> {
    size: u64,
    links: u32,
    uid: u32,
    gid: u32,
    mode: u32,
    flags: u32,
    data: &'a [u8],
}

impl InodeNode<'_> {
    pub fn read(data: &[u8], offset: usize) -> Result<InodeNode<'_>> {
        let node = node::read(data, offset)?;
        let size = node.at(48)?.u64_le()?;
        let mut reader = node.at(92)?;
        let links = reader.u32_le()?;
        let uid = reader.u32_le()?;
        let gid = reader.u32_le()?;
        let mode = reader.u32_le()?;
        let flags = reader.u32_le()?;
        let length = reader.u32_le()?;
        let data = node.at(INODE_HEADER)?.take(length)?;
        Ok(InodeNode {
            size,
            links,
            uid,
            gid,
            mode,
            flags,
            data,
        })
    }

    /// True when the inode is not part of any directory: a value of an extended
    /// attribute, or a deleted file that was still open.
    pub fn is_hidden(&self) -> bool {
        self.links == 0 || self.flags & XATTR != 0
    }

    pub fn is_encrypted(&self) -> bool {
        self.flags & CRYPT != 0
    }

    pub fn kind(&self) -> EntryKind {
        EntryKind::from_mode(self.mode).unwrap_or(EntryKind::File)
    }
}

/// The type byte of a directory entry node.
pub(super) fn entry_kind(kind: u8) -> EntryKind {
    match kind {
        1 => EntryKind::Directory,
        2 => EntryKind::Symlink,
        3 => EntryKind::BlockDevice,
        4 => EntryKind::CharDevice,
        5 => EntryKind::Fifo,
        6 => EntryKind::Socket,
        _ => EntryKind::File,
    }
}

pub(super) struct Files<'a> {
    pub data: &'a [u8],
    pub state: &'a State,
    pub holes: Holes,
}

impl<'a> Files<'a> {
    fn node(&self, ino: u64) -> Option<Result<InodeNode<'a>>> {
        let ino = u32::try_from(ino).ok()?;
        let at = self.state.inodes.get(&ino)?;
        Some(InodeNode::read(self.data, at.offset))
    }

    fn xattrs(&self, cx: &mut Cx<'_>, ino: u64) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::new();
        let Ok(host) = u32::try_from(ino) else {
            return Ok(out);
        };
        let entries = self
            .state
            .xattrs
            .range((host, Vec::new())..)
            .take_while(|((of, _), _)| *of == host);
        for ((_, name), named) in entries {
            cx.tick()?;
            match self.node(named.inode) {
                Some(value) => {
                    if let Some(value) = cx.keep(value)? {
                        out.push((name.clone(), value.data.to_vec()));
                    }
                }
                None => cx.diag(Error::malformed(
                    "an extended attribute has no inode for its value",
                )),
            }
        }
        Ok(out)
    }
}

impl Source for Files<'_> {
    fn inode(&mut self, cx: &mut Cx<'_>, ino: u64) -> Result<Option<Inode>> {
        let xattrs = self.xattrs(cx, ino)?;
        let Some(node) = self.node(ino) else {
            return Ok(None);
        };
        let node = node?;
        let kind = node.kind();
        let device = match kind {
            // Eight bytes hold the same encoding as four, widened.
            EntryKind::CharDevice | EntryKind::BlockDevice => {
                tree::device_number(node.data.get(..4).unwrap_or(node.data))
            }
            _ => None,
        };
        Ok(Some(Inode {
            mode: Some(node.mode),
            uid: Some(node.uid),
            gid: Some(node.gid),
            size: node.size,
            target: (kind == EntryKind::Symlink).then(|| node.data.to_vec()),
            device,
            xattrs,
        }))
    }

    fn content(&mut self, ino: u64, out: &mut EntryWriter<'_>) -> Result<()> {
        let Some(node) = self.node(ino) else {
            return Err(Error::malformed("the inode has no node"));
        };
        let node = node?;
        if node.is_encrypted() {
            return Err(Error::new(Code::Encrypted, "the file is encrypted"));
        }
        let Ok(inode) = u32::try_from(ino) else {
            return Ok(());
        };
        self.holes.check_size(node.size)?;
        let state = self.state;
        let blocks = state.blocks.range((inode, 0)..=(inode, u32::MAX));
        for ((_, block), at) in blocks {
            let start = u64::from(*block) * BLOCK;
            if start >= node.size {
                break;
            }
            self.holes.zeros(out, start.saturating_sub(out.size()))?;
            let content = data_node(self.data, at.offset, out)?;
            let room = usize::try_from(node.size - start).unwrap_or(usize::MAX);
            out.write(&content[..content.len().min(room)])?;
        }
        self.holes.zeros(out, node.size.saturating_sub(out.size()))
    }
}

/// Decompresses the block that a data node holds.
fn data_node(data: &[u8], offset: usize, out: &mut EntryWriter<'_>) -> Result<Vec<u8>> {
    let node = node::read(data, offset)?;
    let mut reader = node.at(40)?;
    let size = reader.u32_le()?;
    let compression = reader.u16_le()?;
    reader.skip(2)?;
    let payload = reader.rest();
    if u64::from(size) > BLOCK {
        return Err(Error::malformed("a data node holds more than one block"));
    }
    let algo = match compression {
        // Linux accepts an uncompressed node only when its sizes agree.
        0 if payload.len() == size as usize => return Ok(payload.to_vec()),
        0 => {
            return Err(Error::malformed(
                "a data node does not have its stated size",
            ));
        }
        1 => Algo::Lzo,
        2 => Algo::Deflate,
        3 => Algo::Zstd,
        other => {
            return Err(Error::new(
                Code::CompressionUnsupported,
                format!("unknown compression type {other}"),
            ));
        }
    };
    let content = out.decode(algo, payload, BLOCK)?;
    if content.len() != size as usize {
        return Err(Error::malformed(
            "a data node does not decompress to its stated size",
        ));
    }
    Ok(content)
}
