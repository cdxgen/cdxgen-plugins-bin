//! Gathering the nodes of an area and keeping the newest of each.

use super::node::{self, Endian, Header};
use super::scan::{Scanner, Step};
use romi_core::{Code, Cx, Error, Result};
use std::collections::BTreeMap;

/// An inode node of one file.
#[derive(Debug, Clone, Copy)]
pub(super) struct Version {
    pub version: u32,
    pub offset: usize,
}

/// The newest directory entry of one name in one directory.
#[derive(Debug, Clone, Copy)]
pub(super) struct Name {
    pub version: u32,
    pub inode: u32,
    pub kind: u8,
}

#[derive(Debug, Default)]
pub(super) struct Counts {
    pub nodes: u64,
    pub obsolete: u64,
    pub clean_markers: u64,
    pub summaries: u64,
    /// Offsets of the first two clean markers, which tell the erase block size.
    pub marker_at: Vec<usize>,
}

#[derive(Debug, Default)]
pub(super) struct Nodes {
    pub names: BTreeMap<(u32, Vec<u8>), Name>,
    pub inodes: BTreeMap<u32, Vec<Version>>,
    /// Attribute values by identifier.
    pub values: BTreeMap<u32, (u32, usize)>,
    /// References by inode and attribute identifier.
    pub references: BTreeMap<(u32, u32), u32>,
    pub counts: Counts,
}

impl Nodes {
    fn add(&mut self, bytes: &[u8], offset: usize, header: Header, endian: Endian) -> Result<()> {
        self.counts.nodes += 1;
        if header.obsolete {
            self.counts.obsolete += 1;
            return Ok(());
        }
        match header.kind {
            node::DIRENT => {
                let entry = node::dirent(bytes, endian)?;
                let name = Name {
                    version: entry.version,
                    inode: entry.inode,
                    kind: entry.kind,
                };
                let slot = self
                    .names
                    .entry((entry.parent, entry.name.to_vec()))
                    .or_insert(name);
                if slot.version <= name.version {
                    *slot = name;
                }
            }
            node::INODE => {
                let inode = node::inode(bytes, endian)?;
                self.inodes.entry(inode.inode).or_default().push(Version {
                    version: inode.version,
                    offset,
                });
            }
            node::XATTR => {
                let value = node::xattr(bytes, endian)?;
                let slot = self
                    .values
                    .entry(value.id)
                    .or_insert((value.version, offset));
                if slot.0 <= value.version {
                    *slot = (value.version, offset);
                }
            }
            node::XREF => {
                let link = node::xref(bytes, endian)?;
                let slot = self
                    .references
                    .entry((link.inode, link.id))
                    .or_insert(link.sequence);
                *slot = (*slot).max(link.sequence);
            }
            node::CLEANMARKER => {
                self.counts.clean_markers += 1;
                if self.counts.marker_at.len() < 2 {
                    self.counts.marker_at.push(offset);
                }
            }
            node::SUMMARY => self.counts.summaries += 1,
            node::PADDING => {}
            other => {
                let code = if node::incompatible(other) {
                    Code::FormatUnsupported
                } else {
                    Code::SectionUnsupported
                };
                return Err(Error::new(code, format!("unknown node type {other:#06x}")));
            }
        }
        Ok(())
    }
}

pub(super) fn collect(cx: &mut Cx<'_>, data: &[u8], endian: Endian) -> Result<Nodes> {
    let mut nodes = Nodes::default();
    let mut scanner = Scanner::new(data, endian);
    for step in scanner.by_ref() {
        cx.tick()?;
        match step {
            Step::Node { offset, header } => {
                let bytes = data
                    .get(offset..)
                    .and_then(|rest| rest.get(..header.length))
                    .unwrap_or_default();
                let result = nodes.add(bytes, offset, header, endian);
                cx.keep(result)?;
            }
            Step::Damaged => cx.diag(Error::new(
                Code::ChecksumMismatch,
                "a node header is damaged",
            )),
            Step::Truncated => cx.diag(Error::truncated("a node extends past the end")),
        }
    }
    if scanner.skipped {
        cx.diag(Error::malformed(
            "a long run of bytes that are neither erased nor nodes was skipped",
        ));
    }
    for versions in nodes.inodes.values_mut() {
        versions.sort_by_key(|node| node.version);
    }
    Ok(nodes)
}
