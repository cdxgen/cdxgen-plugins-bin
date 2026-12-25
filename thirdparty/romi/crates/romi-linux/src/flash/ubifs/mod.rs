//! UBIFS, the filesystem for UBI volumes, following the white paper "UBIFS file
//! system" (A. Hunter, 2008) and the UBIFS documentation at
//! linux-mtd.infradead.org.

mod files;
mod index;
mod journal;
mod node;
mod replay;
mod state;
mod superblock;

#[cfg(test)]
mod tests;

use crate::flash::tree::{self, Listing, Names};
use files::{Files, InodeNode, entry_kind};
use romi_core::{Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Result};
use state::State;
use std::collections::BTreeMap;
use superblock::{AUTHENTICATED, ENCRYPTED, Superblock};

/// The inode number of the root directory.
const ROOT: u64 = 1;

pub(super) struct Ubifs;

const MAGICS: &[Magic] = &[Magic {
    bytes: &node::MAGIC,
    offset: 0,
    align: 4096,
}];

impl Parser for Ubifs {
    fn format(&self) -> Format {
        Format {
            id: "ubifs",
            kind: Kind::Filesystem,
            version: 1,
            description: "UBIFS filesystem",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let superblock = superblock::superblock(data).ok()?;
        if !(512..=2 << 20).contains(&superblock.leb_size) || superblock.leb_count < 3 {
            return None;
        }
        let size = u64::from(superblock.leb_size) * u64::from(superblock.leb_count);
        Some(Match::new(Confidence::High, Some(size)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let superblock = superblock::superblock(&data)?;
        describe(cx, &superblock);
        if superblock.key_format != 0 {
            return Err(Error::new(
                Code::FormatUnsupported,
                format!("unknown key format {}", superblock.key_format),
            ));
        }
        if superblock.leb_size < 512 {
            return Err(Error::malformed("the erase block size is too small"));
        }
        let master = superblock::master(cx, &data, superblock.leb_size as usize)?;
        cx.attr("commitNumber", master.commit);
        if master.root_length == 0 {
            return Err(Error::malformed("the master node names no index root"));
        }
        let mut state = index::load(cx, &data, &superblock, &master)?;
        let replayed = journal::replay(cx, &data, &superblock, &master, &mut state)?;
        if replayed > 0 {
            cx.attr("journalNodes", replayed);
        }
        report(cx, &data, &state)
    }
}

fn describe(cx: &mut Cx<'_>, superblock: &Superblock) {
    cx.attr("lebSize", superblock.leb_size);
    cx.attr("lebCount", superblock.leb_count);
    cx.attr("maxLebCount", superblock.max_leb_count);
    cx.attr("minIoSize", superblock.min_io);
    cx.attr("formatVersion", superblock.format_version);
    match superblock.compression {
        0 => cx.attr("defaultCompression", "none"),
        1 => cx.attr("defaultCompression", "lzo"),
        2 => cx.attr("defaultCompression", "zlib"),
        3 => cx.attr("defaultCompression", "zstd"),
        other => cx.attr("defaultCompression", other),
    }
    match superblock.key_hash {
        0 => cx.attr("keyHash", "r5"),
        1 => cx.attr("keyHash", "test"),
        other => cx.attr("keyHash", other),
    }
    cx.attr("uuid", uuid(&superblock.uuid));
    if superblock.flags & AUTHENTICATED != 0 {
        cx.attr("authenticated", true);
    }
    if superblock.flags & ENCRYPTED != 0 {
        cx.attr("encrypted", true);
        cx.diag(Error::new(
            Code::Encrypted,
            "the filesystem holds encrypted files and names",
        ));
    }
}

fn uuid(bytes: &[u8; 16]) -> String {
    bytes
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            let hyphen = if matches!(index, 4 | 6 | 8 | 10) {
                "-"
            } else {
                ""
            };
            format!("{hyphen}{byte:02X}")
        })
        .collect()
}

fn report(cx: &mut Cx<'_>, data: &[u8], state: &State) -> Result<()> {
    let mut names = Names::new();
    let mut named = std::collections::BTreeSet::from([ROOT]);
    let mut encrypted = BTreeMap::new();
    let mut hidden = 0u64;
    for ((parent, name), entry) in &state.names {
        cx.tick()?;
        named.insert(entry.inode);
        // The names in an encrypted directory are ciphertext.
        let secret = *encrypted.entry(*parent).or_insert_with(|| {
            state.inodes.get(parent).is_some_and(|at| {
                InodeNode::read(data, at.offset).is_ok_and(|node| node.is_encrypted())
            })
        });
        if secret {
            hidden += 1;
            continue;
        }
        names
            .entry(u64::from(*parent))
            .or_default()
            .insert(name.clone(), (entry.inode, entry_kind(entry.kind)));
    }
    if hidden > 0 {
        cx.attr("encryptedEntries", hidden);
        cx.diag(Error::new(
            Code::Encrypted,
            "the entries of encrypted directories are not listed",
        ));
    }
    let mut unnamed = Vec::new();
    for (ino, at) in &state.inodes {
        cx.tick()?;
        if named.contains(&u64::from(*ino)) {
            continue;
        }
        if let Some(node) = cx.keep(InodeNode::read(data, at.offset))?
            && !node.is_hidden()
        {
            unnamed.push((u64::from(*ino), node.kind()));
        }
    }
    let listing = Listing::new(cx, &names, ROOT, &unnamed)?;
    tree::emit(cx, &listing, &mut Files { data, state })
}
