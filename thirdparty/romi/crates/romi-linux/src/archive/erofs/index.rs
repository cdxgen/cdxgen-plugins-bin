//! The cluster index of a compressed inode: for each logical cluster, whether
//! a compressed extent starts in it, where in it, and at which block.

use romi_core::{Code, Error, Reader, Result};

/// The entry type of a cluster that only continues an extent.
const NONHEAD: u8 = 2;
/// Marks a first continuation that holds the number of compressed blocks.
const BLOCK_COUNT: u16 = 1 << 11;

pub(super) enum Entry {
    /// An extent starts in this cluster.
    Head {
        /// 0 is uncompressed data, 1 and 3 name the first and second method.
        kind: u8,
        offset: u16,
        block: u32,
        partial: bool,
    },
    Continuation {
        blocks: Option<u16>,
    },
}

/// How the index is laid out.
pub(super) struct Index<'a> {
    pub data: &'a [u8],
    /// Position of the first entry.
    pub start: u64,
    /// Logical clusters of the file.
    pub count: u64,
    pub cluster_bits: u8,
    pub compact: bool,
    /// Blocks of the file, which size the packs of the compact form.
    pub total: u64,
    /// Packs of 16 two-byte entries are used in the middle.
    pub two_byte: bool,
    pub big: bool,
}

fn invalid(message: &'static str) -> Error {
    Error::malformed(message)
}

impl Index<'_> {
    /// The number of 4-byte entries before the middle of the compact form, and
    /// the number of 2-byte ones in it.
    fn regions(&self) -> (u64, u64) {
        let initial = (((32 - self.start % 32) / 4) & 7).min(self.total);
        let middle = if self.two_byte {
            (self.total - initial) / 16 * 16
        } else {
            0
        };
        (initial, middle)
    }

    /// The position of the pack of entry `index`, the slot in it and its size.
    fn pack(&self, index: u64) -> (u64, usize, usize) {
        let (initial, middle) = self.regions();
        let (position, stride, size) = if index < initial {
            (self.start + index * 4, 4, 8)
        } else if index < initial + middle {
            (self.start + initial * 4 + (index - initial) * 2, 2, 32)
        } else {
            let after = index - initial - middle;
            (self.start + initial * 4 + middle * 2 + after * 4, 4, 8)
        };
        let within = position % size;
        (position - within, (within / stride) as usize, size as usize)
    }

    /// The position after the last entry.
    pub fn end(&self) -> u64 {
        if !self.compact {
            return self.start.saturating_add(self.count.saturating_mul(8));
        }
        match self.count.checked_sub(1) {
            Some(last) => {
                let (position, _, size) = self.pack(last);
                position + size as u64
            }
            None => self.start,
        }
    }

    fn bytes(&self, position: u64, size: usize) -> Result<&[u8]> {
        let mut r = Reader::at(self.data, usize::try_from(position).unwrap_or(usize::MAX))?;
        r.take(size)
    }

    pub fn entry(&self, index: u64) -> Result<Entry> {
        if self.compact {
            self.compact_entry(index)
        } else {
            self.full_entry(index)
        }
    }

    fn full_entry(&self, index: u64) -> Result<Entry> {
        let position = self.start.saturating_add(index.saturating_mul(8));
        let mut r = Reader::new(self.bytes(position, 8)?);
        let advise = r.u16_le()?;
        let offset = r.u16_le()?;
        let block = r.u32_le()?;
        if advise & !0x8003 != 0 {
            return Err(Error::new(
                Code::CompressionUnsupported,
                "unknown compression index advice",
            ));
        }
        let kind = (advise & 3) as u8;
        if kind == NONHEAD {
            return Ok(continuation(block as u16));
        }
        Ok(Entry::Head {
            kind,
            offset,
            block,
            partial: advise & 0x8000 != 0,
        })
    }

    fn compact_entry(&self, index: u64) -> Result<Entry> {
        let (position, slot, size) = self.pack(index);
        let pack = self.bytes(position, size)?;
        let slots = if size == 32 { 16 } else { 2 };
        let low_bits = u32::from(self.cluster_bits.max(12));
        let entry_bits = (size - 4) * 8 / slots;
        let field = |slot: usize| -> Result<(u16, u8)> {
            let bit = slot * entry_bits;
            let mut r = Reader::at(pack, bit / 8)?;
            let word = r.u32_le()? >> (bit % 8);
            Ok((
                (word & ((1 << low_bits) - 1)) as u16,
                ((word >> low_bits) & 3) as u8,
            ))
        };
        let (low, kind) = field(slot)?;
        if kind == NONHEAD {
            return Ok(continuation(low));
        }
        // The pack stores the block of its first extent; the others follow by
        // counting the blocks of the extents before them.
        let mut blocks = u32::from(!self.big);
        let mut previous = slot;
        while previous != 0 {
            previous -= 1;
            let (value, kind) = field(previous)?;
            if kind == NONHEAD {
                let counted = value & BLOCK_COUNT != 0;
                let distance = usize::from(value);
                if self.big {
                    if counted {
                        previous = previous.saturating_sub(1);
                        blocks = blocks.saturating_add(u32::from(value & !BLOCK_COUNT));
                    } else {
                        let back = distance
                            .checked_sub(2)
                            .ok_or_else(|| invalid("an impossible lookback distance"))?;
                        match previous.checked_sub(back) {
                            Some(head) => previous = head,
                            None => break,
                        }
                    }
                    continue;
                }
                match previous.checked_sub(distance) {
                    Some(head) => previous = head,
                    None => break,
                }
            }
            blocks = blocks.saturating_add(1);
        }
        let base = Reader::at(pack, size - 4)?.u32_le()?;
        Ok(Entry::Head {
            kind,
            offset: low,
            block: base.wrapping_add(blocks),
            partial: false,
        })
    }
}

fn continuation(value: u16) -> Entry {
    Entry::Continuation {
        blocks: (value & BLOCK_COUNT != 0).then_some(value & !BLOCK_COUNT),
    }
}
