//! The 12-byte inode, which packs its fields into bits, and the block
//! pointers of its data.

use super::superblock::Superblock;
use crate::archive::bits::split;
use crate::archive::output::Output;
use romi_core::{Algo, Code, Error, Reader, Result};

/// Bytes of data in one block.
pub(super) const BLOCK: u64 = 4096;
/// The block is stored as it is.
const UNCOMPRESSED: u32 = 1 << 31;
/// The pointer gives the position of the block itself.
const DIRECT: u32 = 1 << 30;

#[derive(Debug, Clone, Copy)]
pub(super) struct Inode {
    pub mode: u16,
    pub uid: u16,
    pub gid: u8,
    /// Size in bytes, or the device number.
    pub size: u32,
    /// Bytes of the name after the inode.
    pub name_length: usize,
    /// Position of the data or of the directory.
    pub offset: u64,
    /// Set when the block pointers may carry flags.
    pub extended: bool,
}

impl Inode {
    pub fn read(r: &mut Reader<'_>, big: bool) -> Result<Self> {
        let mut word = || if big { r.u32_be() } else { r.u32_le() };
        let (mode, uid) = split(u64::from(word()?), 32, 16, big);
        let (size, gid) = split(u64::from(word()?), 32, 24, big);
        let (name_length, offset) = split(u64::from(word()?), 32, 6, big);
        Ok(Self {
            mode: mode as u16,
            uid: uid as u16,
            gid: gid as u8,
            size: size as u32,
            name_length: name_length as usize * 4,
            offset: offset * 4,
            extended: false,
        })
    }

    pub fn with_flags(mut self, superblock: &Superblock) -> Self {
        self.extended = superblock.extended_pointers();
        self
    }

    /// Writes the data: one pointer for each block, giving where it ends, and
    /// the blocks after the pointers.
    pub fn write(&self, data: &[u8], big: bool, out: &mut dyn Output) -> Result<()> {
        let count = u64::from(self.size).div_ceil(BLOCK);
        if count == 0 {
            return Ok(());
        }
        let table = usize::try_from(self.offset).unwrap_or(usize::MAX);
        let mut pointers = Reader::at(data, table)?;
        let mut start = self.offset.saturating_add(count * 4);
        let mut left = u64::from(self.size);
        for _ in 0..count {
            let pointer = if big {
                pointers.u32_be()?
            } else {
                pointers.u32_le()?
            };
            let flags = if self.extended {
                pointer & (UNCOMPRESSED | DIRECT)
            } else {
                0
            };
            if flags & DIRECT != 0 {
                return Err(Error::new(
                    Code::CompressionUnsupported,
                    "direct block pointers are not read",
                ));
            }
            let end = u64::from(pointer & !flags);
            let expected = left.min(BLOCK);
            left -= expected;
            let Some(length) = end.checked_sub(start) else {
                return Err(Error::malformed("the block pointers are not in order"));
            };
            // A hole takes no space.
            if length == 0 {
                out.zeros(expected)?;
                continue;
            }
            let mut r = Reader::at(data, usize::try_from(start).unwrap_or(usize::MAX))?;
            let stored = r.take(length)?;
            start = end;
            if flags & UNCOMPRESSED != 0 {
                if length != expected {
                    return Err(Error::malformed("a block has the wrong size"));
                }
                out.write(stored)?;
            } else {
                let block = out.decode(Algo::Zlib, stored, BLOCK)?;
                if block.len() as u64 != expected {
                    return Err(Error::malformed("a block has the wrong size"));
                }
                out.write(&block)?;
            }
        }
        Ok(())
    }
}
