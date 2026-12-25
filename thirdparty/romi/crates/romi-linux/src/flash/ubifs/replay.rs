//! The effect of one journal node. A node never replaces a newer one.

use super::journal::Pending;
use super::node::{self, DATA, DIRECTORY_ENTRY, INODE, Key, Node, TRUNCATION, XATTR_ENTRY};
use super::state::{self, Entries, Located, Named, State};
use romi_core::Result;
use std::collections::BTreeMap;
use std::ops::RangeInclusive;

pub(super) const BLOCK: u64 = 4096;

pub(super) fn apply(state: &mut State, at: &Pending, node: &Node<'_>) -> Result<()> {
    let located = Located {
        offset: at.offset,
        sequence: at.sequence,
    };
    match node.kind {
        INODE => {
            let inode = Key::read(&mut node.at(node::COMMON)?)?.inode;
            let links = node.at(92)?.u32_le()?;
            if newer(&state.inodes, &inode, at.sequence) {
                if links == 0 {
                    delete_inode(state, inode, at.sequence)?;
                } else {
                    state.inodes.insert(inode, located);
                }
            }
        }
        DATA => {
            let key = Key::read(&mut node.at(node::COMMON)?)?;
            let block = (key.inode, key.value);
            if newer(&state.blocks, &block, at.sequence) {
                state.blocks.insert(block, located);
            }
        }
        DIRECTORY_ENTRY => {
            let (key, name, named) = state::entry(node)?;
            set_entry(&mut state.names, (key.inode, name), named);
        }
        XATTR_ENTRY => {
            let (key, name, named) = state::entry(node)?;
            set_entry(&mut state.xattrs, (key.inode, name), named);
        }
        TRUNCATION => {
            let inode = node.at(node::COMMON)?.u32_le()?;
            let size = node.at(48)?.u64_le()?;
            let first = u32::try_from(size.div_ceil(BLOCK)).unwrap_or(u32::MAX);
            remove_blocks(state, inode, first..=u32::MAX, at.sequence);
        }
        _ => {}
    }
    Ok(())
}

fn newer<K: Ord>(map: &BTreeMap<K, Located>, key: &K, sequence: u64) -> bool {
    map.get(key).is_none_or(|old| old.sequence < sequence)
}

/// An entry that names inode zero deletes the name.
fn set_entry(entries: &mut Entries, key: (u32, Vec<u8>), named: Named) {
    if entries
        .get(&key)
        .is_some_and(|old| old.sequence >= named.sequence)
    {
        return;
    }
    if named.inode == 0 {
        entries.remove(&key);
    } else {
        entries.insert(key, named);
    }
}

fn remove_blocks(state: &mut State, inode: u32, blocks: RangeInclusive<u32>, sequence: u64) {
    let gone: Vec<(u32, u32)> = state
        .blocks
        .range((inode, *blocks.start())..=(inode, *blocks.end()))
        .filter(|(_, at)| at.sequence < sequence)
        .map(|(key, _)| *key)
        .collect();
    for key in gone {
        state.blocks.remove(&key);
    }
}

/// An inode without links is deleted with its data and extended attributes.
fn delete_inode(state: &mut State, inode: u32, sequence: u64) -> Result<()> {
    state.inodes.remove(&inode);
    remove_blocks(state, inode, 0..=u32::MAX, sequence);
    let gone: Vec<(u32, Vec<u8>)> = state
        .xattrs
        .range((inode, Vec::new())..)
        .take_while(|((host, _), _)| *host == inode)
        .map(|(key, _)| key.clone())
        .collect();
    for key in gone {
        if let Some(named) = state.xattrs.remove(&key)
            && let Ok(value) = u32::try_from(named.inode)
        {
            state.inodes.remove(&value);
        }
    }
    Ok(())
}
