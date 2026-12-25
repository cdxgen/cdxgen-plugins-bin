//! The index, a B+ tree on flash whose leaves are the live nodes.

use super::node::{self, DATA, DIRECTORY_ENTRY, INDEX, INODE, Key, XATTR_ENTRY};
use super::state::{self, Located, State};
use super::superblock::{Master, Superblock};
use romi_core::{Code, Cx, Error, Result};
use std::collections::BTreeSet;

/// Deepest index tree that is followed. The fanout is at least three, so this is
/// far more than any volume needs.
const MAX_LEVEL: u16 = 64;
/// The number, level and child count that precede the branches.
const INDEX_HEADER: usize = 28;
/// The position and key of a branch. Authenticated images add a hash.
const BRANCH: usize = 20;

/// The position of a node, as an index branch or the master node states it.
#[derive(Debug, Clone, Copy)]
struct Position {
    leb: u32,
    offset: u32,
}

impl Position {
    fn in_volume(self, leb_size: u32) -> Result<usize> {
        usize::try_from(u64::from(self.leb) * u64::from(leb_size) + u64::from(self.offset))
            .map_err(|_| Error::truncated("a node lies past the end of the volume"))
    }
}

struct Walk<'a> {
    data: &'a [u8],
    leb_size: u32,
    /// Positions that have been visited, to stop loops and repeats.
    seen: BTreeSet<usize>,
    pending: Vec<(usize, Option<u16>)>,
}

pub(super) fn load(
    cx: &mut Cx<'_>,
    data: &[u8],
    superblock: &Superblock,
    master: &Master,
) -> Result<State> {
    let root = Position {
        leb: master.root_leb,
        offset: master.root_offset,
    };
    let mut walk = Walk {
        data,
        leb_size: superblock.leb_size,
        seen: BTreeSet::new(),
        pending: vec![(root.in_volume(superblock.leb_size)?, None)],
    };
    let mut state = State::default();
    while let Some((offset, level)) = walk.pending.pop() {
        cx.tick()?;
        if !walk.seen.insert(offset) {
            cx.diag(Error::new(Code::Cycle, "the index refers to a node twice"));
            continue;
        }
        let result = walk.node(cx, offset, level, &mut state);
        cx.keep(result)?;
    }
    Ok(state)
}

impl Walk<'_> {
    /// Reads an index node. `expected` is the level its parent implies.
    fn node(
        &mut self,
        cx: &mut Cx<'_>,
        offset: usize,
        expected: Option<u16>,
        state: &mut State,
    ) -> Result<()> {
        let node = node::read(self.data, offset)?;
        if node.kind != INDEX {
            return Err(Error::malformed("the index points at another kind of node"));
        }
        let mut reader = node.at(node::COMMON)?;
        let children = usize::from(reader.u16_le()?);
        let level = reader.u16_le()?;
        if level > MAX_LEVEL || expected.is_some_and(|expected| expected != level) {
            return Err(Error::malformed("an index node has an impossible level"));
        }
        let size = node.bytes.len().saturating_sub(INDEX_HEADER);
        if children == 0 || size % children != 0 || size / children < BRANCH {
            return Err(Error::malformed("an index node has a wrong branch count"));
        }
        let mut branches = node.bytes.get(INDEX_HEADER..).unwrap_or_default();
        let mut next = Vec::new();
        while let Some((branch, rest)) = branches.split_at_checked(size / children) {
            branches = rest;
            let mut reader = romi_core::Reader::new(branch);
            let position = Position {
                leb: reader.u32_le()?,
                offset: reader.u32_le()?,
            };
            reader.skip(4)?;
            let key = Key::read(&mut reader)?;
            let position = position.in_volume(self.leb_size)?;
            if level == 0 {
                let result = self.leaf(position, key, state);
                cx.keep(result)?;
            } else {
                next.push((position, Some(level - 1)));
            }
            cx.tick()?;
        }
        // Children are read in the order of their keys.
        self.pending.extend(next.into_iter().rev());
        Ok(())
    }

    fn leaf(&mut self, offset: usize, key: Key, state: &mut State) -> Result<()> {
        if !self.seen.insert(offset) {
            return Err(Error::new(Code::Cycle, "the index refers to a node twice"));
        }
        let node = node::read(self.data, offset)?;
        let found = Key::read(&mut node.at(node::COMMON)?)?;
        if found != key || node.kind != key.kind {
            return Err(Error::malformed(
                "a node does not have the key of its branch",
            ));
        }
        let located = Located {
            offset,
            sequence: node.sequence,
        };
        match node.kind {
            INODE => {
                state.inodes.insert(key.inode, located);
            }
            DATA => {
                state.blocks.insert((key.inode, key.value), located);
            }
            DIRECTORY_ENTRY | XATTR_ENTRY => {
                let (_, name, named) = state::entry(&node)?;
                let entries = if node.kind == XATTR_ENTRY {
                    &mut state.xattrs
                } else {
                    &mut state.names
                };
                entries.insert((key.inode, name), named);
            }
            _ => return Err(Error::malformed("a leaf of the index has an unknown type")),
        }
        Ok(())
    }
}
