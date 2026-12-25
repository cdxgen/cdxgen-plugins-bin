//! The content of inodes: consecutive blocks, a tail beside the inode, chunks
//! or compressed clusters.

use super::compressed;
use super::inode::{Inode, Layout};
use super::superblock::Superblock;
use crate::archive::output::Output;
use romi_core::Bytes;
use romi_core::{Code, Error, Result, slice};

/// The address of a chunk that holds no data.
const HOLE: u32 = u32::MAX;

pub(super) struct Reader {
    pub data: Bytes,
    pub superblock: Superblock,
    /// The decoded packed inode, which holds the fragments of other files.
    pub packed: Option<Result<Bytes>>,
}

impl Reader {
    pub fn new(data: &Bytes, superblock: Superblock) -> Self {
        Self {
            data: data.clone(),
            superblock,
            packed: None,
        }
    }

    pub fn write(&mut self, inode: &Inode, out: &mut dyn Output) -> Result<()> {
        match inode.layout {
            Layout::Plain => self.copy(self.block_position(inode.word), inode.size, out),
            Layout::Inline => self.inline(inode, out),
            Layout::Chunks => self.chunks(inode, out),
            Layout::Full | Layout::Compact => compressed::write(self, inode, out),
        }
    }

    pub fn block_position(&self, block: u32) -> u64 {
        u64::from(block) << self.superblock.block_bits
    }

    pub fn copy(&self, position: u64, size: u64, out: &mut dyn Output) -> Result<()> {
        out.write(&slice(&self.data, position, size)?)
    }

    /// All but the last block are consecutive, and the last one follows the
    /// inode.
    fn inline(&self, inode: &Inode, out: &mut dyn Output) -> Result<()> {
        if inode.size == 0 {
            return Ok(());
        }
        let block = self.superblock.block_size();
        let full = (inode.size - 1) / block * block;
        if full > 0 {
            self.copy(self.block_position(inode.word), full, out)?;
        }
        self.copy(inode.end(), inode.size - full, out)
    }

    fn chunks(&self, inode: &Inode, out: &mut dyn Output) -> Result<()> {
        let format = inode.word as u16;
        if format & !0x3f != 0 {
            return Err(Error::new(
                Code::FilesystemUnsupported,
                "unsupported chunk format",
            ));
        }
        let chunk = 1u64 << (u32::from(self.superblock.block_bits) + u32::from(format & 0x1f));
        let unit = if format & 0x20 != 0 { 8 } else { 4 };
        let table = inode.end().next_multiple_of(unit);
        let mut left = inode.size;
        let mut index = 0u64;
        while left > 0 {
            let part = left.min(chunk);
            let at = table.saturating_add(index.saturating_mul(unit));
            let entry = slice(&self.data, at, unit)?;
            let mut r = romi_core::Reader::new(&entry);
            if unit == 8 {
                r.u16_le()?; // High bits of the 48-bit layout.
                if r.u16_le()? != 0 && self.superblock.extra_devices != 0 {
                    return Err(Error::new(
                        Code::FilesystemUnsupported,
                        "the file is on another device",
                    ));
                }
            }
            match r.u32_le()? {
                HOLE => out.zeros(part)?,
                block => self.copy(self.block_position(block), part, out)?,
            }
            left -= part;
            index += 1;
        }
        Ok(())
    }
}
