//! The superblock and master nodes.

use super::node::{self, MASTER, SUPERBLOCK};
use romi_core::{Code, Cx, Error, Result};

pub(super) const ENCRYPTED: u32 = 0x10;
pub(super) const AUTHENTICATED: u32 = 0x20;
/// Erase blocks before the log: the superblock and the two master copies.
pub(super) const LOG_FIRST: u32 = 3;
const MASTER_FIRST: u64 = 1;

#[derive(Debug, Clone)]
pub(super) struct Superblock {
    pub key_hash: u8,
    pub key_format: u8,
    pub flags: u32,
    pub min_io: u32,
    pub leb_size: u32,
    pub leb_count: u32,
    pub max_leb_count: u32,
    pub log_lebs: u32,
    pub format_version: u32,
    pub compression: u16,
    pub uuid: [u8; 16],
}

pub(super) fn superblock(data: &[u8]) -> Result<Superblock> {
    let node = node::read(data, 0)?;
    if node.kind != SUPERBLOCK {
        return Err(Error::malformed("the first node is not the superblock"));
    }
    let mut reader = node.at(26)?;
    let [key_hash, key_format] = reader.array()?;
    let flags = reader.u32_le()?;
    let min_io = reader.u32_le()?;
    let leb_size = reader.u32_le()?;
    let leb_count = reader.u32_le()?;
    let max_leb_count = reader.u32_le()?;
    reader.skip(8)?;
    let log_lebs = reader.u32_le()?;
    let mut reader = node.at(80)?;
    let format_version = reader.u32_le()?;
    let compression = reader.u16_le()?;
    let uuid = node.at(108)?.array()?;
    Ok(Superblock {
        key_hash,
        key_format,
        flags,
        min_io,
        leb_size,
        leb_count,
        max_leb_count,
        log_lebs,
        format_version,
        compression,
        uuid,
    })
}

/// Where the committed state of the filesystem starts.
#[derive(Debug, Clone, Copy)]
pub(super) struct Master {
    pub commit: u64,
    pub log_leb: u32,
    pub root_leb: u32,
    pub root_offset: u32,
    pub root_length: u32,
    sequence: u64,
}

fn parse_master(node: &node::Node<'_>) -> Result<Master> {
    let commit = node.at(32)?.u64_le()?;
    let mut reader = node.at(44)?;
    Ok(Master {
        commit,
        log_leb: reader.u32_le()?,
        root_leb: reader.u32_le()?,
        root_offset: reader.u32_le()?,
        root_length: reader.u32_le()?,
        sequence: node.sequence,
    })
}

/// The newest valid master node of the two copies. Master nodes are written one
/// after the other into their erase block, so the last one counts.
pub(super) fn master(cx: &mut Cx<'_>, data: &[u8], leb_size: usize) -> Result<Master> {
    let mut best: Option<Master> = None;
    let mut newest = [None; 2];
    for (copy, newest_of_copy) in newest.iter_mut().enumerate() {
        let start = (MASTER_FIRST + copy as u64).saturating_mul(leb_size as u64);
        let Some(block) = usize::try_from(start)
            .ok()
            .and_then(|start| data.get(start..))
        else {
            continue;
        };
        let block = &block[..block.len().min(leb_size)];
        let mut offset = 0;
        while offset < block.len() {
            cx.tick()?;
            let found = block
                .get(offset..)
                .is_some_and(|rest| rest.starts_with(&node::MAGIC))
                .then(|| node::read(block, offset).ok())
                .flatten();
            match found {
                Some(found) => {
                    if found.kind == MASTER
                        && let Ok(master) = parse_master(&found)
                    {
                        *newest_of_copy = Some(master.sequence);
                        if best.is_none_or(|best| master.sequence >= best.sequence) {
                            best = Some(master);
                        }
                    }
                    offset += found.bytes.len().next_multiple_of(8);
                }
                None => offset += 8,
            }
        }
    }
    if best.is_some() && newest.iter().any(Option::is_none) {
        cx.diag(Error::new(
            Code::ChecksumMismatch,
            "a copy of the master node is missing or damaged",
        ));
    }
    best.ok_or_else(|| Error::malformed("there is no valid master node"))
}
