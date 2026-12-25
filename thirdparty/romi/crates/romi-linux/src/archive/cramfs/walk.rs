//! Reads the directory tree from the root inode, without recursion. A
//! directory is the sequence of its inodes, each followed by its name.

use super::inode::Inode;
use super::superblock::Superblock;
use crate::archive::output::Buffer;
use crate::archive::tree::{Item, Listing, Members, child_path, device, target_fits};
use romi_core::{Code, Cx, EntryKind, Error, Reader, Result};
use std::collections::HashSet;

pub(super) fn walk(
    cx: &mut Cx<'_>,
    data: &[u8],
    superblock: &Superblock,
    listing: &mut Listing<Inode>,
) -> Result<()> {
    let root = superblock.root.with_flags(superblock);
    if EntryKind::from_mode(u32::from(root.mode)) != Some(EntryKind::Directory) {
        return Err(Error::malformed("the root inode is not a directory"));
    }
    add(cx, data, superblock, listing, Vec::new(), root)?;
    let mut pending = vec![(Vec::new(), root)];
    let mut seen = HashSet::from([root.offset]);
    let mut counted = Members::default();
    while let Some((path, directory)) = pending.pop() {
        let members = members(cx, data, superblock, &directory, &mut counted);
        let Some(members) = cx.keep(members)? else {
            continue;
        };
        for (name, inode) in members {
            cx.tick()?;
            let Some(child) = child_path(cx, &path, &name) else {
                continue;
            };
            if EntryKind::from_mode(u32::from(inode.mode)) == Some(EntryKind::Directory)
                && inode.size > 0
            {
                if !seen.insert(inode.offset) {
                    cx.diag(Error::new(Code::Cycle, "a directory is linked twice"));
                    continue;
                }
                pending.push((child.clone(), inode));
            }
            add(cx, data, superblock, listing, child, inode)?;
        }
    }
    Ok(())
}

fn members(
    cx: &mut Cx<'_>,
    data: &[u8],
    superblock: &Superblock,
    directory: &Inode,
    counted: &mut Members,
) -> Result<Vec<(Vec<u8>, Inode)>> {
    let start = usize::try_from(directory.offset).unwrap_or(usize::MAX);
    let end = start.saturating_add(directory.size as usize);
    let listing = data
        .get(start..end)
        .ok_or_else(|| Error::truncated("a directory extends past the image"))?;
    let mut r = Reader::new(listing);
    let mut members = Vec::new();
    while !r.is_empty() {
        counted.count(cx)?;
        let inode = Inode::read(&mut r, superblock.big)?.with_flags(superblock);
        let name = r.take(inode.name_length)?;
        let length = name.iter().position(|b| *b == 0).unwrap_or(name.len());
        members.push((name.get(..length).unwrap_or_default().to_vec(), inode));
    }
    Ok(members)
}

fn add(
    cx: &mut Cx<'_>,
    data: &[u8],
    superblock: &Superblock,
    listing: &mut Listing<Inode>,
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
    item.uid = Some(u32::from(inode.uid));
    item.gid = Some(u32::from(inode.gid));
    match kind {
        EntryKind::File => {
            item.size = u64::from(inode.size);
            item.content = Some(inode);
        }
        EntryKind::Symlink => {
            item.size = u64::from(inode.size);
            if target_fits(cx, item.size) {
                let mut buffer = Buffer::new(cx);
                let written = inode.write(data, superblock.big, &mut buffer);
                let target = buffer.bytes;
                item.target = cx.keep(written.map(|()| target))?;
            }
        }
        EntryKind::CharDevice | EntryKind::BlockDevice => {
            // The old encoding of a device number, in the size field.
            item.attributes = device((inode.size >> 8) & 0xff, inode.size & 0xff);
        }
        _ => {}
    }
    listing.push(cx, item)
}
