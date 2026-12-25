//! Where the blocks of a file are: extent trees and indirect block maps ("The
//! Contents of inode.i_block" in the documentation).

use super::inode::{Inode, flags};
use super::volume::Volume;
use crate::disk::bytes::{u16_at, u32_at};
use romi_core::{Code, Error, Result};
use std::collections::BTreeSet;

const EXTENT_MAGIC: u16 = 0xf30a;
/// The deepest extent tree the kernel accepts.
const MAX_DEPTH: u16 = 5;
/// Extents longer than this are allocated but not written.
const INITIALIZED: u16 = 32768;
const DIRECT: usize = 12;

/// Consecutive blocks of a file. Blocks that no run covers are holes.
#[derive(Debug, Clone, Copy)]
pub(super) struct Run {
    pub logical: u64,
    pub physical: u64,
    pub count: u64,
    /// Allocated blocks that read as zeros.
    pub unwritten: bool,
}

/// Calls `run` for the blocks of the file below block `limit`, in order.
pub(super) fn runs(
    volume: &Volume<'_>,
    inode: &Inode<'_>,
    limit: u64,
    run: &mut dyn FnMut(Run) -> Result<()>,
) -> Result<()> {
    let mut map = Map {
        volume,
        limit,
        next: 0,
        seen: BTreeSet::new(),
        run,
    };
    if inode.flags & flags::EXTENTS != 0 {
        return map.extents(&inode.block, None);
    }
    map.indirect(inode)
}

struct Map<'v, 'a> {
    volume: &'v Volume<'a>,
    limit: u64,
    /// The first block that no run has covered.
    next: u64,
    /// Tree blocks that have been read.
    seen: BTreeSet<u64>,
    run: &'v mut dyn FnMut(Run) -> Result<()>,
}

impl Map<'_, '_> {
    fn emit(&mut self, mut run: Run) -> Result<()> {
        if run.logical < self.next {
            return Err(Error::malformed("the blocks of a file are out of order"));
        }
        if run.logical >= self.limit {
            return Ok(());
        }
        run.count = run.count.min(self.limit - run.logical);
        self.next = run.logical + run.count;
        (self.run)(run)
    }

    fn visit(&mut self, block: u64) -> Result<()> {
        if self.seen.insert(block) {
            Ok(())
        } else {
            Err(Error::new(Code::Cycle, "a block map refers to itself"))
        }
    }

    fn extents(&mut self, node: &[u8], expected_depth: Option<u16>) -> Result<()> {
        if u16_at(node, 0)? != EXTENT_MAGIC {
            return Err(Error::malformed("an extent tree node has no header"));
        }
        let entries = usize::from(u16_at(node, 2)?);
        let depth = u16_at(node, 6)?;
        if depth > MAX_DEPTH || expected_depth.is_some_and(|expected| expected != depth) {
            return Err(Error::malformed("an extent tree has an impossible depth"));
        }
        for index in 0..entries {
            let at = 12 + index * 12;
            let entry = node
                .get(at..at + 12)
                .ok_or_else(|| Error::malformed("an extent tree node has too many entries"))?;
            let logical = u64::from(u32_at(entry, 0)?);
            if logical >= self.limit {
                return Ok(());
            }
            if depth == 0 {
                let length = u16_at(entry, 4)?;
                let unwritten = length > INITIALIZED;
                let count = u64::from(if unwritten {
                    length - INITIALIZED
                } else {
                    length
                });
                let physical = u64::from(u16_at(entry, 6)?) << 32 | u64::from(u32_at(entry, 8)?);
                self.emit(Run {
                    logical,
                    physical,
                    count,
                    unwritten,
                })?;
            } else {
                let child = u64::from(u16_at(entry, 8)?) << 32 | u64::from(u32_at(entry, 4)?);
                self.visit(child)?;
                let block = self.volume.block(child)?;
                self.extents(block, Some(depth - 1))?;
            }
        }
        Ok(())
    }

    fn indirect(&mut self, inode: &Inode<'_>) -> Result<()> {
        let per_block = u64::from(self.volume.sb.block_size / 4);
        for index in 0..DIRECT {
            self.pointer(u32_at(&inode.block, index * 4)?, 0, index as u64)?;
        }
        let mut first = DIRECT as u64;
        let mut span = per_block;
        for level in 1..=3 {
            let pointer = u32_at(&inode.block, (DIRECT + level - 1) * 4)?;
            self.pointer(pointer, level, first)?;
            first = first.saturating_add(span);
            span = span.saturating_mul(per_block);
        }
        Ok(())
    }

    /// Follows a block pointer that covers the blocks from `first`, through
    /// `level` further levels of pointer blocks.
    fn pointer(&mut self, pointer: u32, level: usize, first: u64) -> Result<()> {
        if pointer == 0 || first >= self.limit {
            return Ok(());
        }
        let block = u64::from(pointer);
        if level == 0 {
            return self.emit(Run {
                logical: first,
                physical: block,
                count: 1,
                unwritten: false,
            });
        }
        self.visit(block)?;
        let per_block = u64::from(self.volume.sb.block_size / 4);
        let span = per_block.saturating_pow(level as u32 - 1);
        let pointers = self.volume.block(block)?;
        for (index, raw) in pointers.as_chunks::<4>().0.iter().enumerate() {
            let start = first.saturating_add(span.saturating_mul(index as u64));
            self.pointer(u32::from_le_bytes(*raw), level - 1, start)?;
        }
        Ok(())
    }
}
