//! Metadata blocks: a two-byte header with the stored size, then up to 8 KiB
//! that may be compressed. Structures run across the blocks of one table.

use super::superblock::{Fields, Superblock};
use romi_core::Bytes;
use romi_core::{Algo, Cx, Error, Result, slice};
use std::collections::HashMap;
use std::rc::Rc;

/// Most bytes of metadata after decompression.
const BLOCK: u64 = 8192;
/// Most blocks that are kept decoded.
const CACHED: usize = 4096;

/// Where a metadata block ends and what it holds.
type Block = (Rc<Vec<u8>>, u64);

pub(super) struct Metadata {
    data: Bytes,
    pub big: bool,
    check_byte: bool,
    algo: Result<Algo>,
    cache: HashMap<u64, Block>,
}

impl Metadata {
    pub fn new(data: &Bytes, superblock: &Superblock) -> Self {
        Self {
            data: data.clone(),
            big: superblock.big,
            // The flag of 3.x that puts a byte after each header.
            check_byte: superblock.major == 3 && superblock.flags & 0x04 != 0,
            algo: superblock.algo(),
            cache: HashMap::new(),
        }
    }

    /// The decoded block whose header is at `position`.
    fn block(&mut self, cx: &mut Cx<'_>, position: u64) -> Result<Block> {
        if let Some(block) = self.cache.get(&position) {
            return Ok(block.clone());
        }
        let header = Fields::at(&self.data, position, self.big)?.u16()?;
        let skip = if self.check_byte { 3 } else { 2 };
        let stored = u64::from(header & 0x7fff);
        let start = position.saturating_add(skip);
        let raw = slice(&self.data, start, stored)?;
        let bytes = if header & 0x8000 != 0 {
            if stored > BLOCK {
                return Err(Error::malformed("a metadata block is too large"));
            }
            raw.to_vec()
        } else {
            let algo = self.algo.clone()?;
            cx.decode_up_to(algo, &raw, BLOCK)?.data
        };
        if bytes.is_empty() {
            return Err(Error::malformed("a metadata block is empty"));
        }
        if self.cache.len() >= CACHED {
            self.cache.clear();
        }
        let block = (Rc::new(bytes), start.saturating_add(stored));
        self.cache.insert(position, block.clone());
        Ok(block)
    }

    /// A cursor at `offset` of the decoded block whose header is at `position`.
    pub fn at<'a, 's>(
        &'a mut self,
        cx: &'a mut Cx<'s>,
        position: u64,
        offset: u16,
    ) -> Result<Cursor<'a, 's>> {
        let (bytes, next) = self.block(cx, position)?;
        let at = usize::from(offset);
        if at >= bytes.len() {
            return Err(Error::malformed(
                "a reference points past its metadata block",
            ));
        }
        Ok(Cursor {
            metadata: self,
            cx,
            bytes,
            at,
            next,
        })
    }
}

/// Reads fields from consecutive metadata blocks.
pub(super) struct Cursor<'a, 's> {
    metadata: &'a mut Metadata,
    pub cx: &'a mut Cx<'s>,
    bytes: Rc<Vec<u8>>,
    at: usize,
    next: u64,
}

impl Cursor<'_, '_> {
    pub fn big(&self) -> bool {
        self.metadata.big
    }

    pub fn take(&mut self, count: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while out.len() < count {
            if self.at == self.bytes.len() {
                self.cx.tick()?;
                (self.bytes, self.next) = self.metadata.block(self.cx, self.next)?;
                self.at = 0;
            }
            let rest = self.bytes.get(self.at..).unwrap_or_default();
            let part = rest.len().min(count - out.len());
            out.extend_from_slice(rest.get(..part).unwrap_or_default());
            self.at += part;
        }
        Ok(out)
    }

    fn fields<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        let bytes = self.take(N)?;
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.fields::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        let bytes = self.fields()?;
        Ok(if self.big() {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        })
    }

    pub fn u32(&mut self) -> Result<u32> {
        let bytes = self.fields()?;
        Ok(if self.big() {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    pub fn u64(&mut self) -> Result<u64> {
        let bytes = self.fields()?;
        Ok(if self.big() {
            u64::from_be_bytes(bytes)
        } else {
            u64::from_le_bytes(bytes)
        })
    }
}
