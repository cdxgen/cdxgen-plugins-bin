//! The journal: writes that are not yet in the index. The log area names the
//! erase blocks ("buds") that hold them. Replaying them in the order of their
//! sequence numbers gives the state the kernel would see after mounting. See
//! the journal section of the UBIFS documentation and the white paper.

use super::node::{self, COMMIT_START, Node, PADDING, REFERENCE};
use super::replay::apply;
use super::state::State;
use super::superblock::{LOG_FIRST, Master, Superblock};
use romi_core::{Code, Cx, Error, Result};
use std::collections::BTreeMap;

/// A node of the journal that is complete.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pending {
    pub offset: usize,
    pub sequence: u64,
}

/// The erase blocks named by the log, with the offset where each starts.
fn buds(
    cx: &mut Cx<'_>,
    data: &[u8],
    superblock: &Superblock,
    master: &Master,
) -> Result<BTreeMap<u32, u32>> {
    let mut buds = BTreeMap::new();
    let leb_size = superblock.leb_size as usize;
    let first = master.log_leb.saturating_sub(LOG_FIRST);
    if superblock.log_lebs == 0 || master.log_leb < LOG_FIRST || first >= superblock.log_lebs {
        cx.diag(Error::malformed(
            "the log does not start inside the log area",
        ));
        return Ok(buds);
    }
    let mut last_sequence = None;
    for step in 0..superblock.log_lebs {
        cx.tick()?;
        // The log wraps around inside its area.
        let index = (u64::from(first) + u64::from(step)) % u64::from(superblock.log_lebs);
        let leb = u32::try_from(index).map_or(u32::MAX, |index| index.saturating_add(LOG_FIRST));
        let Some(block) = block(data, leb, leb_size) else {
            break;
        };
        let mut offset = 0;
        while let Ok(found) = node::read(block, offset) {
            cx.tick()?;
            // Older log blocks that were not erased end the log.
            if last_sequence.is_some_and(|last| found.sequence < last) {
                return Ok(buds);
            }
            match found.kind {
                COMMIT_START => {
                    let commit = found.at(node::COMMON)?.u64_le()?;
                    if last_sequence.is_none() && commit != master.commit {
                        return Ok(buds);
                    }
                }
                REFERENCE if last_sequence.is_some() => {
                    let mut reader = found.at(node::COMMON)?;
                    let (leb, from) = (reader.u32_le()?, reader.u32_le()?);
                    let start = buds.entry(leb).or_insert(from);
                    *start = (*start).min(from);
                }
                PADDING => {}
                _ if last_sequence.is_none() => return Ok(buds),
                _ => cx.diag(Error::malformed("the log holds an unexpected node")),
            }
            last_sequence = Some(found.sequence);
            offset += advance(&found)?;
        }
        if offset == 0 {
            break;
        }
    }
    Ok(buds)
}

fn block(data: &[u8], leb: u32, leb_size: usize) -> Option<&[u8]> {
    let start = (leb as usize).checked_mul(leb_size)?;
    let rest = data.get(start..)?;
    Some(&rest[..rest.len().min(leb_size)])
}

/// Bytes to the next node: a padding node also covers the space it fills.
fn advance(node: &Node<'_>) -> Result<usize> {
    let padding = if node.kind == PADDING {
        node.at(node::COMMON)?.u32_le()? as usize
    } else {
        0
    };
    Ok(node.bytes.len().saturating_add(padding).next_multiple_of(8))
}

/// Collects the complete node groups of one bud.
fn scan_bud(
    cx: &mut Cx<'_>,
    block: &[u8],
    base: usize,
    from: usize,
    out: &mut Vec<Pending>,
) -> Result<()> {
    let mut offset = from;
    let mut group = Vec::new();
    while offset < block.len() {
        cx.tick()?;
        let Ok(found) = node::read(block, offset) else {
            let rest = block.get(offset..).unwrap_or_default();
            if rest.iter().any(|byte| *byte != 0xff) {
                cx.diag(Error::new(
                    Code::ChecksumMismatch,
                    "the journal ends in a damaged node, as after a power cut",
                ));
            }
            break;
        };
        if found.kind != PADDING {
            group.push(Pending {
                offset: base + offset,
                sequence: found.sequence,
            });
            if found.group != 1 {
                out.append(&mut group);
            }
        }
        offset += advance(&found)?;
    }
    if !group.is_empty() {
        cx.diag(Error::truncated(
            "the last group of journal nodes is incomplete",
        ));
    }
    Ok(())
}

/// Applies the journal to the state of the index, and returns the number of
/// nodes applied.
pub(super) fn replay(
    cx: &mut Cx<'_>,
    data: &[u8],
    superblock: &Superblock,
    master: &Master,
    state: &mut State,
) -> Result<usize> {
    let buds = buds(cx, data, superblock, master)?;
    let leb_size = superblock.leb_size as usize;
    let mut pending = Vec::new();
    for (leb, from) in buds {
        let Some(content) = block(data, leb, leb_size) else {
            cx.diag(Error::truncated("a block of the journal is past the end"));
            continue;
        };
        let base = leb as usize * leb_size;
        scan_bud(cx, content, base, from as usize, &mut pending)?;
    }
    pending.sort_by_key(|node| node.sequence);
    for node in &pending {
        cx.tick()?;
        let result = node::read(data, node.offset).and_then(|found| apply(state, node, &found));
        cx.keep(result)?;
    }
    Ok(pending.len())
}
