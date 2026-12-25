//! Follows the chains of file headers. Each header belongs to one chain, so a
//! header that is reached twice is a loop.

use super::header::{FileHeader, FileType, Volume};
use crate::archive::tree::{Item, Listing, child_path, device, target_fits};
use romi_core::{Code, Cx, EntryKind, Error, Result};
use std::collections::HashSet;

/// The data of a file.
#[derive(Debug, Clone, Copy)]
pub(super) struct Span {
    pub offset: u64,
    pub size: u64,
}

/// Most hard links that lead to one another. `genromfs` points each link at
/// the file itself.
const MAX_CHAIN: usize = 64;

fn cycle(message: &'static str) -> Error {
    Error::new(Code::Cycle, message)
}

pub(super) fn walk(
    cx: &mut Cx<'_>,
    data: &[u8],
    volume: &Volume,
    listing: &mut Listing<Span>,
) -> Result<()> {
    listing.push(cx, Item::new(Vec::new(), EntryKind::Directory))?;
    let mut seen = HashSet::new();
    let mut pending = vec![(Vec::new(), volume.first)];
    while let Some((path, first)) = pending.pop() {
        let mut offset = first;
        while offset != 0 {
            cx.tick()?;
            if offset >= volume.size {
                cx.diag(Error::malformed(
                    "a file header lies past the end of the filesystem",
                ));
                break;
            }
            if !seen.insert(offset) {
                cx.diag(cycle("a chain of file headers loops"));
                break;
            }
            let header = FileHeader::read(data, offset);
            let Some(header) = cx.keep(header)? else {
                break;
            };
            offset = header.next;
            if header.name == b"." || header.name == b".." {
                // Linux never looks these up, so anything but a link to a
                // directory above would be out of reach.
                let own = header.file_type == FileType::Directory && start_of(&header) == first;
                if header.file_type != FileType::HardLink && !own {
                    cx.diag(Error::malformed("a directory holds an impossible name"));
                }
                continue;
            }
            let Some(child) = child_path(cx, &path, &header.name) else {
                continue;
            };
            if !header.checksum_matches {
                cx.diag(Error::new(
                    Code::ChecksumMismatch,
                    format!(
                        "the header of {} does not match its checksum",
                        String::from_utf8_lossy(&child)
                    ),
                ));
            }
            let executable = header.executable;
            let linked = header.file_type == FileType::HardLink;
            let target = resolve(cx, data, header);
            let Some(header) = cx.keep(target)? else {
                continue;
            };
            if header.file_type == FileType::Directory {
                if linked {
                    cx.diag(cycle("a hard link names a directory"));
                    continue;
                }
                pending.push((child.clone(), start_of(&header)));
            }
            let mut item = item(data, child, &header)?;
            if header.file_type == FileType::Symlink
                && target_fits(cx, item.size)
                && item.target.is_none()
            {
                cx.diag(Error::truncated("a link target extends past the image"));
            }
            if executable {
                item.attributes.push(("executable", true.into()));
            }
            listing.push(cx, item)?;
        }
    }
    Ok(())
}

/// The first header of a directory, or the header that a link names. Linux
/// drops the low bits of the field.
fn start_of(header: &FileHeader) -> u64 {
    u64::from(header.special & !15)
}

/// The header that a chain of hard links leads to.
fn resolve(cx: &mut Cx<'_>, data: &[u8], mut header: FileHeader) -> Result<FileHeader> {
    let mut seen = HashSet::new();
    while header.file_type == FileType::HardLink {
        cx.tick()?;
        let target = start_of(&header);
        if !seen.insert(target) {
            return Err(cycle("hard links refer to each other"));
        }
        if seen.len() > MAX_CHAIN {
            return Err(Error::new(
                Code::ItemLimit,
                "too many hard links lead to one another",
            ));
        }
        header = FileHeader::read(data, target)?;
    }
    Ok(header)
}

fn item(data: &[u8], path: Vec<u8>, header: &FileHeader) -> Result<Item<Span>> {
    let kind = match header.file_type {
        FileType::Directory => EntryKind::Directory,
        FileType::File | FileType::HardLink => EntryKind::File,
        FileType::Symlink => EntryKind::Symlink,
        FileType::BlockDevice => EntryKind::BlockDevice,
        FileType::CharDevice => EntryKind::CharDevice,
        FileType::Socket => EntryKind::Socket,
        FileType::Fifo => EntryKind::Fifo,
    };
    let mut item = Item::new(path, kind);
    let size = u64::from(header.size);
    match kind {
        EntryKind::File => {
            item.size = size;
            item.content = Some(Span {
                offset: header.data,
                size,
            });
        }
        EntryKind::Symlink => {
            item.size = size;
            item.target = usize::try_from(header.data)
                .ok()
                .filter(|_| size <= 4096)
                .and_then(|start| data.get(start..start.checked_add(header.size as usize)?))
                .map(<[u8]>::to_vec);
        }
        EntryKind::CharDevice | EntryKind::BlockDevice => {
            item.attributes = device(header.special >> 16, header.special & 0xffff);
        }
        _ => {}
    }
    Ok(item)
}
