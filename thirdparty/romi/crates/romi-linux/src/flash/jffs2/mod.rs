//! JFFS2, the log-structured filesystem for raw flash, following D. Woodhouse's
//! paper on JFFS and the JFFS2 documentation at linux-mtd.infradead.org.

mod collect;
mod data;
mod files;
mod node;
mod scan;

#[cfg(test)]
mod tests;

use crate::flash::tree::{self, Listing, Names};
use files::Files;
use node::Endian;
use romi_core::{
    Confidence, Cx, EntryKind, Error, Format, Kind, Magic, Match, Origin, Parser, Result,
};
use scan::Scanner;

/// The inode number of the root directory.
const ROOT: u64 = 1;

pub(super) struct Jffs2;

/// The headers that start an image: a clean marker, a directory entry or an
/// inode node, in either byte order.
const MAGICS: &[Magic] = &[
    magic(b"\x85\x19\x03\x20"),
    magic(b"\x85\x19\x01\xe0"),
    magic(b"\x85\x19\x02\xe0"),
    magic(b"\x19\x85\x20\x03"),
    magic(b"\x19\x85\xe0\x01"),
    magic(b"\x19\x85\xe0\x02"),
];

const fn magic(bytes: &'static [u8]) -> Magic {
    Magic {
        bytes,
        offset: 0,
        align: 4,
    }
}

/// End of the last node of the area that starts at the beginning of `data`.
fn extent(data: &[u8], endian: Endian) -> usize {
    let mut scanner = Scanner::until_junk(data, endian);
    for _ in scanner.by_ref() {}
    scanner.end
}

impl Parser for Jffs2 {
    fn format(&self) -> Format {
        Format {
            id: "jffs2",
            kind: Kind::Filesystem,
            version: 1,
            description: "JFFS2 filesystem",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let endian = Endian::of(data)?;
        let first = node::header(data, endian)?;
        if !node::known(first.kind) || first.length > data.len() {
            return None;
        }
        let size = extent(data, endian);
        Some(Match::new(Confidence::High, Some(size as u64)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let endian = Endian::of(&data)
            .ok_or_else(|| Error::malformed("the data does not start with a node"))?;
        cx.attr("byteOrder", endian.as_str());
        let nodes = collect::collect(cx, &data, endian)?;
        let counts = &nodes.counts;
        cx.attr("nodes", counts.nodes);
        for (name, count) in [
            ("obsoleteNodes", counts.obsolete),
            ("cleanMarkers", counts.clean_markers),
            ("summaryNodes", counts.summaries),
        ] {
            if count > 0 {
                cx.attr(name, count);
            }
        }
        if let [first, second] = counts.marker_at[..] {
            cx.attr("eraseBlockSize", second - first);
        }

        let mut names = Names::new();
        let mut linked = std::collections::BTreeSet::from([ROOT]);
        for ((parent, name), entry) in &nodes.names {
            cx.tick()?;
            linked.insert(entry.inode.into());
            // Inode zero is a removed name.
            if entry.inode == 0 {
                continue;
            }
            names
                .entry((*parent).into())
                .or_default()
                .insert(name.clone(), (entry.inode.into(), entry_kind(entry.kind)));
        }
        // Nodes of deleted files stay on flash until their block is erased.
        let unlinked = nodes
            .inodes
            .keys()
            .filter(|ino| !linked.contains(&u64::from(**ino)))
            .count();
        if unlinked > 0 {
            cx.attr("unlinkedInodes", unlinked);
        }
        let listing = Listing::new(cx, &names, ROOT, &[])?;
        tree::emit(cx, &listing, &mut Files::new(&data, endian, &nodes))
    }
}

/// The type that a directory entry states, as in `d_type`.
fn entry_kind(kind: u8) -> EntryKind {
    match kind {
        1 => EntryKind::Fifo,
        2 => EntryKind::CharDevice,
        4 => EntryKind::Directory,
        6 => EntryKind::BlockDevice,
        10 => EntryKind::Symlink,
        12 => EntryKind::Socket,
        _ => EntryKind::File,
    }
}
