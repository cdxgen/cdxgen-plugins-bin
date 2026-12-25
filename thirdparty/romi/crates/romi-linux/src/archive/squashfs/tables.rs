//! The lookup tables: owners, fragments and extended attributes. A 4.0 table
//! is a list of pointers to metadata blocks that hold the entries.

use super::blocks::Metadata;
use super::superblock::{Fields, NO_TABLE, Superblock};
use romi_core::Bytes;
use romi_core::{Code, Cx, Error, Result};
use std::collections::HashMap;

/// Entries of 16 bytes in one metadata block.
const PER_BLOCK: u32 = 512;
/// Most extended attributes that are looked at for one inode.
const MAX_XATTRS: u32 = 1024;
/// Most extended attributes that are looked at in one filesystem, where many
/// sets can share their attributes.
const MAX_ALL_XATTRS: u32 = 1 << 22;
/// Bytes of a capability that are reported.
const SHOWN: u32 = 64;
/// The bit of an xattr type whose value is stored elsewhere.
const OUT_OF_LINE: u16 = 0x100;
/// The namespace `security.` of an xattr type.
const SECURITY: u16 = 2;

/// A fragment block: where it is stored and its size word.
#[derive(Debug, Clone, Copy)]
pub(super) struct Fragment {
    pub start: u64,
    pub size: u32,
}

pub(super) struct Tables {
    data: Bytes,
    big: bool,
    major: u16,
    uids: Vec<u32>,
    gids: Vec<u32>,
    fragment_table: u64,
    fragment_count: u32,
    xattr_table: u64,
    /// The capability by where a set of attributes starts and its length, so
    /// that sets with the same attributes are read once.
    capabilities: HashMap<(u64, u32), Option<Vec<u8>>>,
    xattrs_left: u32,
}

impl Tables {
    pub fn new(data: &Bytes, superblock: &Superblock) -> Self {
        Self {
            data: data.clone(),
            big: superblock.big,
            major: superblock.major,
            uids: Vec::new(),
            gids: Vec::new(),
            fragment_table: superblock.fragment_table,
            fragment_count: superblock.fragment_count,
            xattr_table: superblock.xattr_table,
            capabilities: HashMap::new(),
            xattrs_left: MAX_ALL_XATTRS,
        }
    }

    /// The position of the metadata block that holds entry `index` of a table.
    fn block_of(&self, table: u64, index: u64) -> Result<u64> {
        Fields::at(
            &self.data,
            table.saturating_add(index.saturating_mul(8)),
            self.big,
        )?
        .u64()
    }

    /// Reads the owner tables.
    pub fn read_ids(
        &mut self,
        cx: &mut Cx<'_>,
        metadata: &mut Metadata,
        superblock: &Superblock,
    ) -> Result<()> {
        if self.major == 3 {
            // Version 3 stores the two tables as plain arrays.
            self.uids = self.array(superblock.id_table, superblock.id_count)?;
            self.gids = self.array(superblock.gid_table, superblock.gid_count)?;
            return Ok(());
        }
        let count = superblock.id_count;
        for block in 0..count.div_ceil(2048) {
            cx.tick()?;
            let position = self.block_of(superblock.id_table, u64::from(block))?;
            let ids = (count - block * 2048).min(2048);
            let mut cursor = metadata.at(cx, position, 0)?;
            for _ in 0..ids {
                self.uids.push(cursor.u32()?);
            }
        }
        Ok(())
    }

    fn array(&self, table: u64, count: u32) -> Result<Vec<u32>> {
        let mut fields = Fields::at(&self.data, table, self.big)?;
        (0..count).map(|_| fields.u32()).collect()
    }

    /// The owner and group that the indexes of an inode stand for.
    pub fn owner(&self, uid: u16, gid: u16) -> (Option<u32>, Option<u32>) {
        let user = self.uids.get(usize::from(uid)).copied();
        let group = if self.major == 3 {
            // An index that no table can hold says that the group equals the owner.
            if gid == 255 {
                user
            } else {
                self.gids.get(usize::from(gid)).copied()
            }
        } else {
            self.uids.get(usize::from(gid)).copied()
        };
        (user, group)
    }

    pub fn fragment(
        &self,
        cx: &mut Cx<'_>,
        metadata: &mut Metadata,
        index: u32,
    ) -> Result<Fragment> {
        if index >= self.fragment_count || self.fragment_table == NO_TABLE {
            return Err(Error::malformed(
                "a file refers to a fragment that does not exist",
            ));
        }
        let position = self.block_of(self.fragment_table, u64::from(index / PER_BLOCK))?;
        let mut cursor = metadata.at(cx, position, (index % PER_BLOCK) as u16 * 16)?;
        Ok(Fragment {
            start: cursor.u64()?,
            size: cursor.u32()?,
        })
    }

    /// The value of `security.capability` in the attribute set `id`.
    pub fn capability(
        &mut self,
        cx: &mut Cx<'_>,
        metadata: &mut Metadata,
        id: u32,
    ) -> Result<Option<Vec<u8>>> {
        if id == u32::MAX || self.xattr_table == NO_TABLE {
            return Ok(None);
        }
        let mut header = Fields::at(&self.data, self.xattr_table, self.big)?;
        let values = header.u64()?;
        if id >= header.u32()? {
            return Err(Error::malformed(
                "an inode refers to attributes that do not exist",
            ));
        }
        let pointers = self.xattr_table.saturating_add(16);
        let position = self.block_of(pointers, u64::from(id / PER_BLOCK))?;
        let mut cursor = metadata.at(cx, position, (id % PER_BLOCK) as u16 * 16)?;
        let first = cursor.u64()?;
        let count = cursor.u32()?;
        if let Some(found) = self.capabilities.get(&(first, count)) {
            return Ok(found.clone());
        }
        if count > MAX_XATTRS {
            return Err(Error::new(
                Code::ItemLimit,
                "an inode has too many attributes",
            ));
        }
        let found = self.read_capability(cx, metadata, values, first, count)?;
        self.capabilities.insert((first, count), found.clone());
        Ok(found)
    }

    /// Looks for the capability in the `count` attributes at `first`.
    fn read_capability(
        &mut self,
        cx: &mut Cx<'_>,
        metadata: &mut Metadata,
        values: u64,
        first: u64,
        count: u32,
    ) -> Result<Option<Vec<u8>>> {
        let mut cursor = metadata.at(cx, values.saturating_add(first >> 16), first as u16)?;
        for _ in 0..count {
            cursor.cx.tick()?;
            self.xattrs_left = self.xattrs_left.checked_sub(1).ok_or_else(|| {
                Error::new(Code::ItemLimit, "the inodes have too many attributes")
            })?;
            let kind = cursor.u16()?;
            let length = cursor.u16()?;
            let name = cursor.take(usize::from(length))?;
            let size = cursor.u32()?;
            if size > u32::from(u16::MAX) {
                return Err(Error::malformed("an attribute value is too large"));
            }
            let value = cursor.take(size as usize)?;
            if kind & 0xff == SECURITY && name == b"capability" {
                if kind & OUT_OF_LINE == 0 {
                    return Ok(Some(value.into_iter().take(SHOWN as usize).collect()));
                }
                let reference = value
                    .first_chunk()
                    .map(|bytes| {
                        if self.big {
                            u64::from_be_bytes(*bytes)
                        } else {
                            u64::from_le_bytes(*bytes)
                        }
                    })
                    .ok_or_else(|| Error::malformed("an attribute reference is too short"))?;
                let position = values.saturating_add(reference >> 16);
                let mut stored = metadata.at(cx, position, reference as u16)?;
                let size = stored.u32()?.min(SHOWN);
                return stored.take(size as usize).map(Some);
            }
        }
        Ok(None)
    }
}
