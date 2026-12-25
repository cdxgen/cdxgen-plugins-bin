//! The fields of an inode that are needed to list it and read its content.

use super::superblock::{Superblock, ro_compat};
use super::xattr::{self, Attribute};
use crate::disk::bytes::{u16_at, u32_at};
use romi_core::Result;

pub(super) mod flags {
    pub const ENCRYPT: u32 = 0x800;
    pub const HUGE_FILE: u32 = 0x4_0000;
    pub const EXTENTS: u32 = 0x8_0000;
    pub const INLINE_DATA: u32 = 0x1000_0000;
}

/// The size of the part of an inode that ext2 defines.
const BASE: usize = 128;

#[derive(Debug, Clone)]
pub(super) struct Inode<'a> {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub links: u16,
    pub flags: u32,
    /// The extended attribute block, or zero.
    pub attribute_block: u64,
    /// Space taken by the file in units of 512 bytes.
    sectors: u64,
    /// The block map, extent tree, symlink target or inline data.
    pub block: [u8; 60],
    /// The space after the fields, which may hold extended attributes.
    body: &'a [u8],
}

impl<'a> Inode<'a> {
    pub fn read(raw: &'a [u8], sb: &Superblock) -> Result<Self> {
        let mode = u16_at(raw, 0)?;
        let flags = u32_at(raw, 0x20)?;
        let linux = sb.linux_inodes();
        let high_id = |offset| -> Result<u16> { if linux { u16_at(raw, offset) } else { Ok(0) } };
        let mut size = u64::from(u32_at(raw, 0x4)?);
        if matches!(mode & 0o170_000, 0o100_000 | 0o040_000) {
            size |= u64::from(u32_at(raw, 0x6c)?) << 32;
        }
        let mut sectors = u64::from(u32_at(raw, 0x1c)?);
        let mut attribute_block = u64::from(u32_at(raw, 0x68)?);
        if linux {
            sectors |= u64::from(u16_at(raw, 0x74)?) << 32;
            attribute_block |= u64::from(u16_at(raw, 0x76)?) << 32;
        }
        if flags & flags::HUGE_FILE != 0 && sb.ro_compat & ro_compat::HUGE_FILE != 0 {
            sectors = sectors.saturating_mul(u64::from(sb.block_size / 512));
        }
        let body = if raw.len() > BASE {
            let extra = usize::from(u16_at(raw, BASE)?);
            raw.get(BASE.saturating_add(extra)..).unwrap_or_default()
        } else {
            &[]
        };
        let block = romi_core::Reader::at(raw, 0x28)?.array()?;
        Ok(Self {
            mode,
            uid: sb.id(high_id(0x78)?, u16_at(raw, 0x2)?),
            gid: sb.id(high_id(0x7a)?, u16_at(raw, 0x18)?),
            size,
            links: u16_at(raw, 0x1a)?,
            flags,
            attribute_block,
            sectors,
            block,
            body,
        })
    }

    pub fn is_encrypted(&self) -> bool {
        self.flags & flags::ENCRYPT != 0
    }

    pub fn is_inline(&self) -> bool {
        self.flags & flags::INLINE_DATA != 0
    }

    /// The device number of a device file.
    pub fn device(&self) -> Option<(u32, u32)> {
        let word = |index: usize| u32_at(&self.block, index * 4).ok();
        let old = word(0)?;
        if old != 0 {
            return Some((old >> 8 & 0xff, old & 0xff));
        }
        // The encoding of "new_decode_dev": the minor number is split around
        // the major one.
        let new = word(1)?;
        Some((new >> 8 & 0xfff, new & 0xff | new >> 12 & 0xf_ff00))
    }

    /// Whether a symbolic link keeps its target in the inode. Such a link has
    /// no blocks apart from one for extended attributes.
    pub fn is_fast_symlink(&self, sb: &Superblock) -> bool {
        let attributes = if self.attribute_block == 0 {
            0
        } else {
            u64::from(sb.cluster_size / 512)
        };
        !self.is_inline() && self.size < 60 && self.sectors.saturating_sub(attributes) == 0
    }

    /// The extended attributes in the inode body.
    pub fn body_attributes(&self) -> Result<Vec<Attribute<'a>>> {
        xattr::in_body(self.body)
    }

    /// The content of a file with inline data: the block field, followed by the
    /// value of the `system.data` attribute.
    pub fn inline_data(&self) -> Result<Vec<u8>> {
        let mut data = self.block.to_vec();
        if let Some(rest) = self
            .body_attributes()?
            .iter()
            .find(|a| a.is(xattr::SYSTEM, b"data"))
        {
            data.extend_from_slice(rest.value);
        }
        Ok(data)
    }
}
