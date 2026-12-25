//! The content of files: data blocks, holes and the shared fragment blocks.

use super::superblock::Superblock;
use super::tables::Fragment;
use romi_core::Bytes;
use romi_core::{Algo, EntryWriter, Error, Result, slice};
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
    fragments: HashMap<u64, Rc<Vec<u8>>>,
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

    pub fn write(&mut self, file: &File, out: &mut EntryWriter<'_>) -> Result<()> {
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

    fn block(&self, position: u64, word: u32, out: &mut EntryWriter<'_>) -> Result<Vec<u8>> {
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

    fn fragment(&mut self, fragment: Fragment, out: &mut EntryWriter<'_>) -> Result<Rc<Vec<u8>>> {
        if let Some(block) = self.fragments.get(&fragment.start) {
            return Ok(Rc::clone(block));
        }
        let block = Rc::new(self.block(fragment.start, fragment.size, out)?);
        self.cached = self.cached.saturating_add(block.len());
        while self.cached > CACHED {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.fragments.remove(&oldest) {
                self.cached = self.cached.saturating_sub(removed.len());
            }
        }
        self.order.push_back(fragment.start);
        self.fragments.insert(fragment.start, Rc::clone(&block));
        Ok(block)
    }
}
