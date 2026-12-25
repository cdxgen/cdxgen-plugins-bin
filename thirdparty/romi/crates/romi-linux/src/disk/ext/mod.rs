//! The ext2, ext3 and ext4 filesystems, as described by the Linux kernel
//! documentation (Documentation/filesystems/ext4,
//! <https://docs.kernel.org/filesystems/ext4/>). The volume is only read. The
//! journal is not replayed.

mod dir;
mod inode;
mod map;
mod superblock;
mod volume;
mod walk;
mod xattr;

use romi_core::{
    Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Result, lossy,
};
use superblock::Superblock;
use volume::Volume;

const MAGICS: &[Magic] = &[Magic {
    bytes: &[0x53, 0xef],
    offset: superblock::OFFSET + 56,
    align: 512,
}];

pub(super) struct Ext;

impl Parser for Ext {
    fn format(&self) -> Format {
        Format {
            id: "ext",
            kind: Kind::Filesystem,
            version: 1,
            description: "ext2, ext3 and ext4 filesystem (Linux kernel documentation)",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let sb = Superblock::read(data).ok()?;
        // Backup superblocks name their block group and are not a filesystem of
        // their own.
        if sb.block_group != 0 {
            return None;
        }
        let confidence = if sb.checksum == Some(true) {
            Confidence::High
        } else {
            Confidence::Medium
        };
        Some(Match::new(confidence, Some(sb.size())))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let sb = Superblock::read(&data)?;
        describe(cx, &sb);
        if sb.checksum == Some(false) {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "the superblock checksum does not match",
            ));
        }
        if let Some(reason) = sb.unsupported() {
            return Err(Error::new(Code::FilesystemUnsupported, reason));
        }
        if sb.size() > data.len() as u64 {
            cx.diag(Error::truncated(
                "the filesystem is larger than the data that holds it",
            ));
        }
        let mut volume = Volume::new(&data, sb);
        walk::list(cx, &mut volume)
    }
}

fn describe(cx: &mut Cx<'_>, sb: &Superblock) {
    cx.attr("variant", sb.variant());
    cx.attr("blockSize", sb.block_size);
    cx.attr("blocks", sb.blocks);
    cx.attr("inodes", sb.inodes);
    cx.attr("inodeSize", sb.inode_size);
    cx.attr("uuid", sb.uuid_text());
    cx.attr("features", sb.feature_names());
    let label = lossy(&sb.label);
    if !label.is_empty() {
        cx.attr("label", label);
    }
    let mounted = lossy(&sb.last_mounted);
    if !mounted.is_empty() {
        cx.attr("lastMounted", mounted);
    }
    if sb.created != 0 {
        cx.attr("createdTime", sb.created);
    }
    if sb.needs_recovery() {
        cx.attr("needsRecovery", true);
    }
}

#[cfg(test)]
mod tests;
