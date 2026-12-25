//! Blocks, block group descriptors and the inode tables.

use super::superblock::{Superblock, compat, incompat, ro_compat};
use crate::disk::bytes::{u16_at, u32_at};
use romi_core::checksum::crc32c_raw;
use romi_core::{Code, Error, Result};
use std::collections::BTreeMap;

pub(super) struct Volume<'a> {
    data: &'a [u8],
    pub sb: Superblock,
    /// First block of the inode table of each group that has been read.
    tables: BTreeMap<u64, u64>,
    /// Groups whose descriptor checksum does not match.
    pub bad_descriptors: u64,
}

impl<'a> Volume<'a> {
    pub fn new(data: &'a [u8], sb: Superblock) -> Self {
        Self {
            data,
            sb,
            tables: BTreeMap::new(),
            bad_descriptors: 0,
        }
    }

    pub fn len(&self) -> u64 {
        self.data.len() as u64
    }

    /// The bytes of `count` blocks from block `first`.
    pub fn blocks(&self, first: u64, count: u64) -> Result<&'a [u8]> {
        let size = u64::from(self.sb.block_size);
        let within = first
            .checked_add(count)
            .is_some_and(|end| end <= self.sb.blocks);
        if !within {
            return Err(Error::malformed(format!(
                "block {first} is outside the filesystem"
            )));
        }
        // Both products fit, because the superblock bounds `blocks * size`.
        usize::try_from(first * size)
            .ok()
            .zip(usize::try_from((first + count) * size).ok())
            .and_then(|(from, to)| self.data.get(from..to))
            .ok_or_else(|| Error::truncated(format!("block {first} is past the end of the data")))
    }

    pub fn block(&self, number: u64) -> Result<&'a [u8]> {
        self.blocks(number, 1)
    }

    /// The raw inode, without the space after the inode size.
    pub fn inode(&mut self, number: u32) -> Result<&'a [u8]> {
        if number == 0 || number > self.sb.inodes {
            return Err(Error::malformed(format!("inode {number} does not exist")));
        }
        let index = number - 1;
        let group = u64::from(index / self.sb.inodes_per_group);
        let table = self.inode_table(group)?;
        let size = u64::from(self.sb.inode_size);
        let offset = u64::from(index % self.sb.inodes_per_group) * size;
        let block_size = u64::from(self.sb.block_size);
        let block = self.block(table.saturating_add(offset / block_size))?;
        let from = (offset % block_size) as usize;
        block
            .get(from..from + usize::from(self.sb.inode_size))
            .ok_or_else(|| Error::malformed("an inode crosses a block boundary"))
    }

    fn inode_table(&mut self, group: u64) -> Result<u64> {
        if let Some(table) = self.tables.get(&group) {
            return Ok(*table);
        }
        if group >= self.sb.groups() {
            return Err(Error::malformed("a block group does not exist"));
        }
        let size = usize::from(self.sb.descriptor_size);
        let per_block = u64::from(self.sb.block_size) / size as u64;
        let block = self.descriptor_block(group / per_block)?;
        let from = (group % per_block) as usize * size;
        let raw = self
            .block(block)?
            .get(from..from + size)
            .ok_or_else(|| Error::malformed("a group descriptor is out of place"))?;
        if !self.descriptor_matches(group, raw)? {
            self.bad_descriptors += 1;
        }
        let mut table = u64::from(u32_at(raw, 0x8)?);
        if size >= 64 {
            table |= u64::from(u32_at(raw, 0x28)?) << 32;
        }
        self.tables.insert(group, table);
        Ok(table)
    }

    /// The block that holds descriptor block `index` ("Layout" and "Meta Block
    /// Groups" in the documentation).
    fn descriptor_block(&self, index: u64) -> Result<u64> {
        let sb = &self.sb;
        let superblock = u64::from(1024 / sb.block_size.max(1024));
        if sb.incompat & incompat::META_BG == 0 || index < u64::from(sb.first_meta_bg) {
            return Ok(superblock + 1 + index);
        }
        let per_block = u64::from(sb.block_size) / u64::from(sb.descriptor_size);
        let group = index
            .checked_mul(per_block)
            .ok_or_else(|| Error::malformed("a group descriptor is out of range"))?;
        let start = u64::from(sb.first_data_block)
            .saturating_add(group.saturating_mul(sb.blocks_per_group.into()));
        // A 1 KiB superblock of group 0 sits in block 1.
        let skip = u64::from(group == 0 && sb.block_size == 1024 && sb.first_data_block == 0);
        Ok(start.saturating_add(u64::from(self.has_superblock(group)) + skip))
    }

    /// Whether a group starts with a copy of the superblock.
    fn has_superblock(&self, group: u64) -> bool {
        let sb = &self.sb;
        if group == 0 {
            return true;
        }
        if sb.compat & compat::SPARSE_SUPER2 != 0 {
            return sb.backup_groups.iter().any(|g| u64::from(*g) == group);
        }
        if sb.ro_compat & ro_compat::SPARSE_SUPER == 0 || group <= 1 {
            return true;
        }
        [3, 5, 7].into_iter().any(|base| {
            let mut power = base;
            while power < group {
                power = power.saturating_mul(base);
            }
            power == group
        })
    }

    /// Checks the CRC-32C of a descriptor, when the filesystem has metadata
    /// checksums.
    fn descriptor_matches(&self, group: u64, raw: &[u8]) -> Result<bool> {
        if self.sb.ro_compat & ro_compat::METADATA_CSUM == 0 {
            return Ok(true);
        }
        let number = u32::try_from(group)
            .map_err(|_| Error::new(Code::Malformed, "a group number is too large"))?;
        let mut crc = crc32c_raw(self.sb.seed, &number.to_le_bytes());
        crc = crc32c_raw(crc, raw.get(..0x1e).unwrap_or_default());
        crc = crc32c_raw(crc, &[0, 0]);
        crc = crc32c_raw(crc, raw.get(0x20..).unwrap_or_default());
        Ok(crc as u16 == u16_at(raw, 0x1e)?)
    }
}
