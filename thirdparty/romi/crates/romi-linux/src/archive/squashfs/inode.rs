//! Inodes of 4.0 and 3.x. Both describe the same things with other layouts.

use super::blocks::Cursor;
use crate::archive::bits::split;
use romi_core::{Code, Error, Result};

/// Fragment index of a file without a fragment.
const NO_FRAGMENT: u32 = u32::MAX;
/// Most data blocks of one file: 4 TiB in blocks of 1 MiB.
const MAX_BLOCKS: u64 = 1 << 22;
/// Longest link target.
const MAX_TARGET: u32 = 4096;

/// The data of a regular file.
pub(super) struct FileBlocks {
    pub start: u64,
    pub size: u64,
    /// The size word of each full or last block.
    pub blocks: Vec<u32>,
    /// The fragment that holds the tail, and the offset in it.
    pub fragment: Option<(u32, u32)>,
}

pub(super) enum Body {
    Directory {
        /// Position of the listing in the directory table.
        block: u64,
        offset: u16,
        size: u32,
    },
    File(FileBlocks),
    Symlink(Vec<u8>),
    BlockDevice(u32, u32),
    CharDevice(u32, u32),
    Fifo,
    Socket,
}

pub(super) struct Inode {
    pub mode: u16,
    pub uid: u16,
    pub gid: u16,
    pub links: u32,
    /// The inode number, which hard links share.
    pub number: u32,
    /// Index of the extended attributes, `u32::MAX` for none.
    pub xattr: u32,
    pub body: Body,
}

fn unknown(kind: u16) -> Error {
    Error::new(
        Code::FilesystemUnsupported,
        format!("unknown inode type {kind}"),
    )
}

/// The major and minor numbers of the 32-bit device number of 4.0.
fn device_v4(number: u32) -> (u32, u32) {
    (
        (number & 0x000f_ff00) >> 8,
        (number & 0xff) | ((number >> 12) & 0x000f_ff00),
    )
}

/// Reads the size words of one file. `budget` is what all files together may
/// still have, and each word that is read is taken from it.
fn blocks(cursor: &mut Cursor<'_, '_>, count: u64, budget: &mut u64) -> Result<Vec<u32>> {
    if count > MAX_BLOCKS {
        return Err(Error::new(Code::ItemLimit, "a file has too many blocks"));
    }
    if count > *budget {
        return Err(Error::new(
            Code::ItemLimit,
            "the files have too many blocks",
        ));
    }
    let mut blocks = Vec::new();
    for _ in 0..count {
        cursor.cx.tick()?;
        *budget -= 1;
        blocks.push(cursor.u32()?);
    }
    Ok(blocks)
}

fn file(
    cursor: &mut Cursor<'_, '_>,
    block_size: u32,
    start: u64,
    size: u64,
    fragment: u32,
    offset: u32,
    budget: &mut u64,
) -> Result<Body> {
    let block_size = u64::from(block_size.max(1));
    let (fragment, count) = if fragment == NO_FRAGMENT {
        (None, size.div_ceil(block_size))
    } else {
        (Some((fragment, offset)), size / block_size)
    };
    Ok(Body::File(FileBlocks {
        start,
        size,
        blocks: blocks(cursor, count, budget)?,
        fragment,
    }))
}

fn target(cursor: &mut Cursor<'_, '_>, length: u32) -> Result<Vec<u8>> {
    if length > MAX_TARGET {
        return Err(Error::malformed("a link target is too long"));
    }
    cursor.take(length as usize)
}

/// Reads an inode of 4.0. Extended types are the basic ones plus seven.
pub(super) fn read_v4(
    cursor: &mut Cursor<'_, '_>,
    block_size: u32,
    budget: &mut u64,
) -> Result<Inode> {
    let kind = cursor.u16()?;
    let mut inode = Inode {
        mode: cursor.u16()?,
        uid: cursor.u16()?,
        gid: cursor.u16()?,
        links: 1,
        number: 0,
        xattr: u32::MAX,
        body: Body::Fifo,
    };
    cursor.u32()?; // Modification time.
    inode.number = cursor.u32()?;
    inode.body = match kind {
        1 => {
            let block = u64::from(cursor.u32()?);
            inode.links = cursor.u32()?;
            let size = u32::from(cursor.u16()?);
            let offset = cursor.u16()?;
            cursor.u32()?; // Parent.
            Body::Directory {
                block,
                offset,
                size,
            }
        }
        8 => {
            inode.links = cursor.u32()?;
            let size = cursor.u32()?;
            let block = u64::from(cursor.u32()?);
            cursor.u32()?; // Parent.
            cursor.u16()?; // Number of index entries, which only help lookups.
            let offset = cursor.u16()?;
            inode.xattr = cursor.u32()?;
            Body::Directory {
                block,
                offset,
                size,
            }
        }
        2 => {
            let start = u64::from(cursor.u32()?);
            let fragment = cursor.u32()?;
            let offset = cursor.u32()?;
            let size = u64::from(cursor.u32()?);
            file(cursor, block_size, start, size, fragment, offset, budget)?
        }
        9 => {
            let start = cursor.u64()?;
            let size = cursor.u64()?;
            cursor.u64()?; // Bytes saved by holes.
            inode.links = cursor.u32()?;
            let fragment = cursor.u32()?;
            let offset = cursor.u32()?;
            inode.xattr = cursor.u32()?;
            file(cursor, block_size, start, size, fragment, offset, budget)?
        }
        3 | 10 => {
            inode.links = cursor.u32()?;
            let length = cursor.u32()?;
            let target = target(cursor, length)?;
            if kind == 10 {
                inode.xattr = cursor.u32()?;
            }
            Body::Symlink(target)
        }
        4 | 5 | 11 | 12 => {
            inode.links = cursor.u32()?;
            let (major, minor) = device_v4(cursor.u32()?);
            if kind > 7 {
                inode.xattr = cursor.u32()?;
            }
            if kind == 4 || kind == 11 {
                Body::BlockDevice(major, minor)
            } else {
                Body::CharDevice(major, minor)
            }
        }
        6 | 7 | 13 | 14 => {
            inode.links = cursor.u32()?;
            if kind > 7 {
                inode.xattr = cursor.u32()?;
            }
            if kind == 6 || kind == 13 {
                Body::Fifo
            } else {
                Body::Socket
            }
        }
        other => return Err(unknown(other)),
    };
    Ok(inode)
}

/// Reads an inode of 3.x.
pub(super) fn read_v3(
    cursor: &mut Cursor<'_, '_>,
    block_size: u32,
    budget: &mut u64,
) -> Result<Inode> {
    let big = cursor.big();
    let (kind, mode) = split(u64::from(cursor.u16()?), 16, 4, big);
    let uid = u16::from(cursor.u8()?);
    let gid = u16::from(cursor.u8()?);
    cursor.u32()?; // Modification time.
    let number = cursor.u32()?;
    let mut inode = Inode {
        mode: mode as u16,
        uid,
        gid,
        number,
        links: 1,
        xattr: u32::MAX,
        body: Body::Fifo,
    };
    inode.body = match kind {
        1 => {
            inode.links = cursor.u32()?;
            let (size, offset) = split(u64::from(cursor.u32()?), 32, 19, big);
            let block = u64::from(cursor.u32()?);
            cursor.u32()?; // Parent.
            Body::Directory {
                block,
                offset: offset as u16,
                size: size as u32,
            }
        }
        8 => {
            inode.links = cursor.u32()?;
            let mut packed = [0; 8];
            let bytes = cursor.take(5)?;
            let at = if big { 3 } else { 0 };
            if let Some(target) = packed.get_mut(at..at + 5) {
                target.copy_from_slice(&bytes);
            }
            let word = if big {
                u64::from_be_bytes(packed)
            } else {
                u64::from_le_bytes(packed)
            };
            let (size, offset) = split(word, 40, 27, big);
            let block = u64::from(cursor.u32()?);
            cursor.u16()?; // Number of index entries.
            cursor.u32()?; // Parent.
            Body::Directory {
                block,
                offset: offset as u16,
                size: size as u32,
            }
        }
        2 => {
            let start = cursor.u64()?;
            let fragment = cursor.u32()?;
            let offset = cursor.u32()?;
            let size = u64::from(cursor.u32()?);
            file(cursor, block_size, start, size, fragment, offset, budget)?
        }
        9 => {
            inode.links = cursor.u32()?;
            let start = cursor.u64()?;
            let fragment = cursor.u32()?;
            let offset = cursor.u32()?;
            let size = cursor.u64()?;
            file(cursor, block_size, start, size, fragment, offset, budget)?
        }
        3 => {
            inode.links = cursor.u32()?;
            let length = u32::from(cursor.u16()?);
            Body::Symlink(target(cursor, length)?)
        }
        4 | 5 => {
            inode.links = cursor.u32()?;
            let number = u32::from(cursor.u16()?);
            let (major, minor) = (number >> 8, number & 0xff);
            if kind == 4 {
                Body::BlockDevice(major, minor)
            } else {
                Body::CharDevice(major, minor)
            }
        }
        6 | 7 => {
            inode.links = cursor.u32()?;
            if kind == 6 { Body::Fifo } else { Body::Socket }
        }
        other => return Err(unknown(other as u16)),
    };
    Ok(inode)
}
