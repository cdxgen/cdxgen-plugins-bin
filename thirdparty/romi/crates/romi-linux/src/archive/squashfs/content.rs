//! The content of files: data blocks, holes and the shared fragment blocks.

use super::superblock::Superblock;
use super::tables::Fragment;
use crate::archive::output::Output;
use romi_core::Bytes;
use romi_core::{Algo, Error, Result, slice};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

/// The bit of a size word that marks an uncompressed block.
const UNCOMPRESSED: u32 = 1 << 24;
/// Most bytes of decoded fragment blocks that are kept.
const CACHED: usize = 64 << 20;

pub(super) struct File {
    pub start: u64,
    pub size: u64,
    pub blocks: Vec<u32>,
    /// The fragment and the offset of the tail in it.
    pub tail: Option<Result<(Fragment, u32)>>,
}

pub(super) struct Reader {
    data: Bytes,
    algo: Result<Algo>,
    block_size: u64,
    /// Decoded fragment blocks by position, or why one cannot be decoded.
    fragments: HashMap<u64, Result<Rc<Vec<u8>>>>,
    order: VecDeque<u64>,
    cached: usize,
}

impl Reader {
    pub fn new(data: &Bytes, superblock: &Superblock) -> Self {
        Self {
            data: data.clone(),
            algo: superblock.algo(),
            block_size: u64::from(superblock.block_size),
            fragments: HashMap::new(),
            order: VecDeque::new(),
            cached: 0,
        }
    }

    pub fn write(&mut self, file: &File, out: &mut dyn Output) -> Result<()> {
        let mut position = file.start;
        let mut left = file.size;
        for &word in &file.blocks {
            let expected = left.min(self.block_size);
            left -= expected;
            if word == 0 {
                out.zeros(expected)?;
                continue;
            }
            let block = self.block(position, word, out)?;
            position = position.saturating_add(u64::from(word & !UNCOMPRESSED));
            if block.len() as u64 != expected {
                return Err(Error::malformed("a data block has the wrong size"));
            }
            out.write(&block)?;
        }
        let Some(tail) = &file.tail else {
            return Ok(());
        };
        let (fragment, offset) = tail.clone()?;
        let block = self.fragment(fragment, out)?;
        let start = offset as usize;
        let end = usize::try_from(left)
            .ok()
            .and_then(|left| start.checked_add(left));
        match end.and_then(|end| block.get(start..end)) {
            Some(bytes) => out.write(bytes),
            None => Err(Error::malformed("a file extends past its fragment")),
        }
    }

    fn block(&self, position: u64, word: u32, out: &mut dyn Output) -> Result<Vec<u8>> {
        let stored = u64::from(word & !UNCOMPRESSED);
        if stored > self.block_size {
            return Err(Error::malformed("a data block is too large"));
        }
        let raw = slice(&self.data, position, stored)?;
        if word & UNCOMPRESSED != 0 {
            Ok(raw.to_vec())
        } else {
            out.decode(self.algo.clone()?, &raw, self.block_size)
        }
    }

    fn fragment(&mut self, fragment: Fragment, out: &mut dyn Output) -> Result<Rc<Vec<u8>>> {
        if let Some(block) = self.fragments.get(&fragment.start) {
            return block.clone();
        }
        let block = self.block(fragment.start, fragment.size, out).map(Rc::new);
        let size = block.as_ref().map_or(0, |block| block.len());
        self.cached = self.cached.saturating_add(size);
        while self.cached > CACHED {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(Ok(removed)) = self.fragments.remove(&oldest) {
                self.cached = self.cached.saturating_sub(removed.len());
            }
        }
        self.order.push_back(fragment.start);
        self.fragments.insert(fragment.start, block.clone());
        block
    }
}
