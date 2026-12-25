//! Compact (32-byte) and extended (64-byte) inodes.

use super::superblock::Superblock;
use romi_core::{Code, Error, Reader, Result};

/// Where the data of an inode lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Layout {
    Plain,
    Inline,
    Chunks,
    /// Compressed, with one index of 8 bytes for each logical cluster.
    Full,
    /// Compressed, with indexes packed into bit fields.
    Compact,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Inode {
    pub nid: u64,
    /// Position of the inode in the image.
    pub position: u64,
    pub layout: Layout,
    pub mode: u16,
    pub size: u64,
    /// Start block, device number or chunk format, as the layout says.
    pub word: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    /// Bytes of the inode itself.
    header: u64,
    /// Bytes of the attributes that follow it.
    pub xattr_size: u64,
}

impl Inode {
    pub fn read(data: &[u8], superblock: &Superblock, nid: u64) -> Result<Self> {
        let position = superblock.inode_position(nid);
        let mut r = Reader::at(data, usize::try_from(position).unwrap_or(usize::MAX))?;
        let format = r.u16_le()?;
        let extended = format & 1 != 0;
        let layout = match (format >> 1) & 7 {
            0 => Layout::Plain,
            1 => Layout::Full,
            2 => Layout::Inline,
            3 => Layout::Compact,
            4 => Layout::Chunks,
            other => {
                return Err(Error::new(
                    Code::FilesystemUnsupported,
                    format!("unknown inode data layout {other}"),
                ));
            }
        };
        let attributes = u64::from(r.u16_le()?);
        let mode = r.u16_le()?;
        let links_or_unused = r.u16_le()?;
        let xattr_size = match attributes {
            0 => 0,
            count => 12 + (count - 1) * 4,
        };
        let mut inode = Self {
            nid,
            position,
            layout,
            mode,
            size: 0,
            word: 0,
            uid: 0,
            gid: 0,
            links: u32::from(links_or_unused),
            header: if extended { 64 } else { 32 },
            xattr_size,
        };
        if extended {
            inode.size = r.u64_le()?;
            inode.word = r.u32_le()?;
            r.u32_le()?; // Inode number for stat.
            inode.uid = r.u32_le()?;
            inode.gid = r.u32_le()?;
            r.u64_le()?; // Modification time.
            r.u32_le()?;
            inode.links = r.u32_le()?;
        } else {
            inode.size = u64::from(r.u32_le()?);
            r.u32_le()?; // Modification time.
            inode.word = r.u32_le()?;
            r.u32_le()?; // Inode number for stat.
            inode.uid = u32::from(r.u16_le()?);
            inode.gid = u32::from(r.u16_le()?);
            // The bit says that the only link count is one.
            if format & 0x10 != 0 && mode & 0o170_000 != 0o040_000 {
                inode.links = 1;
            }
        }
        Ok(inode)
    }

    /// The position after the inode and its attributes.
    pub fn end(&self) -> u64 {
        self.position
            .saturating_add(self.header)
            .saturating_add(self.xattr_size)
    }

    /// The position of the attributes.
    pub fn xattr_position(&self) -> u64 {
        self.position.saturating_add(self.header)
    }
}
