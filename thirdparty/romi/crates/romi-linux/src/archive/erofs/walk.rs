//! Reads the directory tree from the root, without recursion.

use super::data::Reader;
use super::directory;
use super::inode::Inode;
use super::superblock::Superblock;
use super::xattr;
use crate::archive::output::{Buffer, MAX_BUFFER};
use crate::archive::tree::{Item, Listing, Members, capability, child_path, device, target_fits};
use romi_core::Bytes;
use romi_core::{Code, Cx, EntryKind, Error, Result};
use std::collections::{HashMap, HashSet};

/// Most bytes of all directories of one filesystem. Many inodes can share the
/// data of one.
const MAX_DIRECTORIES: u64 = 256 << 20;

fn read(cx: &mut Cx<'_>, reader: &mut Reader, inode: &Inode) -> Result<Vec<u8>> {
    if inode.size > MAX_BUFFER {
        return Err(Error::new(Code::SectionBudget, "a directory is too large"));
    }
    let mut buffer = Buffer::new(cx);
    reader.write(inode, &mut buffer)?;
    Ok(buffer.bytes)
}

/// The `security.capability` of the inodes that were read, by their number.
type Capabilities = HashMap<u64, Option<Vec<u8>>>;

pub(super) fn walk(
    cx: &mut Cx<'_>,
    data: &Bytes,
    superblock: &Superblock,
    listing: &mut Listing<Inode>,
) -> Result<()> {
    let mut reader = Reader::new(data, superblock.clone());
    let root = Inode::read(data, superblock, superblock.root)?;
    if EntryKind::from_mode(u32::from(root.mode)) != Some(EntryKind::Directory) {
        return Err(Error::malformed("the root inode is not a directory"));
    }
    let mut capabilities = Capabilities::new();
    add(
        cx,
        &mut reader,
        listing,
        &mut capabilities,
        Vec::new(),
        root,
    )?;
    let mut pending = vec![(Vec::new(), root)];
    let mut seen = HashSet::from([root.nid]);
    let block = (superblock.block_size() as usize) << superblock.directory_bits;
    let mut members = Members::default();
    let mut directories = 0u64;
    while let Some((path, inode)) = pending.pop() {
        directories = directories.saturating_add(inode.size);
        if directories > MAX_DIRECTORIES {
            cx.diag(Error::new(
                Code::ItemLimit,
                "the directories are too large together",
            ));
            break;
        }
        let bytes = read(cx, &mut reader, &inode);
        let Some(bytes) = cx.keep(bytes)? else {
            continue;
        };
        for chunk in bytes.chunks(block) {
            cx.tick()?;
            let entries = directory::entries(chunk);
            let Some(entries) = cx.keep(entries)? else {
                continue;
            };
            for (name, nid) in entries {
                let counted = members.count(cx);
                if cx.keep(counted)?.is_none() {
                    return Ok(());
                }
                let Some(child) = child_path(cx, &path, name) else {
                    continue;
                };
                let found = Inode::read(data, superblock, nid);
                let Some(found) = cx.keep(found)? else {
                    continue;
                };
                if EntryKind::from_mode(u32::from(found.mode)) == Some(EntryKind::Directory) {
                    if seen.insert(nid) {
                        pending.push((child.clone(), found));
                    } else {
                        cx.diag(Error::new(Code::Cycle, "a directory is linked twice"));
                        continue;
                    }
                }
                add(cx, &mut reader, listing, &mut capabilities, child, found)?;
            }
        }
    }
    Ok(())
}

fn add(
    cx: &mut Cx<'_>,
    reader: &mut Reader,
    listing: &mut Listing<Inode>,
    capabilities: &mut Capabilities,
    path: Vec<u8>,
    inode: Inode,
) -> Result<()> {
    let Some(kind) = EntryKind::from_mode(u32::from(inode.mode)) else {
        cx.diag(Error::malformed(format!(
            "an inode has the unknown file type {:o}",
            inode.mode & 0o170_000
        )));
        return Ok(());
    };
    let mut item = Item::new(path, kind);
    item.mode = Some(u32::from(inode.mode));
    item.uid = Some(inode.uid);
    item.gid = Some(inode.gid);
    match kind {
        EntryKind::File => {
            item.size = inode.size;
            item.content = Some(inode);
        }
        EntryKind::Symlink => {
            if target_fits(cx, inode.size) {
                let target = read(cx, reader, &inode);
                item.target = cx.keep(target)?;
            }
            item.size = inode.size;
        }
        EntryKind::CharDevice | EntryKind::BlockDevice => {
            // The encoding of `new_encode_dev`: minor bits around the major.
            let number = inode.word;
            let major = (number & 0x000f_ff00) >> 8;
            let minor = (number & 0xff) | ((number >> 12) & 0x000f_ff00);
            item.attributes = device(major, minor);
        }
        _ => {}
    }
    // Many paths can name one inode, whose attributes are then read once.
    let value = match capabilities.get(&inode.nid) {
        Some(value) => value.clone(),
        None => {
            let found = xattr::capability(&reader.data, &reader.superblock, &inode);
            let found = cx.keep(found)?.flatten();
            capabilities.insert(inode.nid, found.clone());
            found
        }
    };
    if let Some(value) = value {
        item.attributes.push(capability(&value));
    }
    item.attributes.push(("inode", inode.nid.into()));
    if inode.links > 1 && kind != EntryKind::Directory {
        item.attributes.push(("links", inode.links.into()));
    }
    listing.push(cx, item)
}
