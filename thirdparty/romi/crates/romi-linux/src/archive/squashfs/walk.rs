//! Reads the directory tree from the root, without recursion.

use super::blocks::Metadata;
use super::content::File;
use super::inode::{Body, FileBlocks, Inode, read_v3, read_v4};
use super::superblock::Superblock;
use super::tables::Tables;
use crate::archive::bits::split;
use crate::archive::tree::{Item, Listing, capability, child_path, device};
use romi_core::Bytes;
use romi_core::{Code, Cx, EntryKind, Error, Result};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// Most block sizes of all files together, which a small image could
/// otherwise repeat without end by pointing many inodes at the same data.
const MAX_ALL_BLOCKS: usize = 1 << 24;
/// Most entries of one directory.
const MAX_MEMBERS: usize = 1 << 20;

/// A name of a directory and the reference of its inode.
type Member = (Vec<u8>, u64);

struct Walker<'a> {
    superblock: &'a Superblock,
    metadata: Metadata,
    tables: Tables,
    /// Inodes by reference, so that hard links share one.
    inodes: HashMap<u64, Rc<Parsed>>,
    block_count: usize,
}

struct Parsed {
    inode: Inode,
    file: Option<Rc<File>>,
}

pub(super) fn walk(
    cx: &mut Cx<'_>,
    data: &Bytes,
    superblock: &Superblock,
    listing: &mut Listing<Rc<File>>,
) -> Result<()> {
    let mut walker = Walker {
        superblock,
        metadata: Metadata::new(data, superblock),
        tables: Tables::new(data, superblock),
        inodes: HashMap::new(),
        block_count: 0,
    };
    walker
        .tables
        .read_ids(cx, &mut walker.metadata, superblock)?;
    walker.walk(cx, listing)
}

impl Walker<'_> {
    fn inode(&mut self, cx: &mut Cx<'_>, reference: u64) -> Result<Rc<Parsed>> {
        if let Some(found) = self.inodes.get(&reference) {
            return Ok(Rc::clone(found));
        }
        let position = self.superblock.inode_table.saturating_add(reference >> 16);
        let mut cursor = self.metadata.at(cx, position, reference as u16)?;
        let block_size = self.superblock.block_size;
        let mut inode = if self.superblock.major == 3 {
            read_v3(&mut cursor, block_size)?
        } else {
            read_v4(&mut cursor, block_size)?
        };
        if let Body::File(file) = &inode.body {
            self.block_count = self.block_count.saturating_add(file.blocks.len());
            if self.block_count > MAX_ALL_BLOCKS {
                return Err(Error::new(
                    Code::SectionBudget,
                    "the files have too many blocks",
                ));
            }
        }
        let file = match &mut inode.body {
            Body::File(data) => {
                let blocks = std::mem::replace(
                    data,
                    FileBlocks {
                        start: 0,
                        size: data.size,
                        blocks: Vec::new(),
                        fragment: None,
                    },
                );
                let tail = blocks.fragment.map(|(index, offset)| {
                    self.tables
                        .fragment(cx, &mut self.metadata, index)
                        .map(|fragment| (fragment, offset))
                });
                Some(Rc::new(File {
                    start: blocks.start,
                    size: blocks.size,
                    blocks: blocks.blocks,
                    tail,
                }))
            }
            _ => None,
        };
        let parsed = Rc::new(Parsed { inode, file });
        self.inodes.insert(reference, Rc::clone(&parsed));
        Ok(parsed)
    }

    fn walk(&mut self, cx: &mut Cx<'_>, listing: &mut Listing<Rc<File>>) -> Result<()> {
        let root = self.superblock.root;
        let parsed = self.inode(cx, root)?;
        if !matches!(parsed.inode.body, Body::Directory { .. }) {
            return Err(Error::malformed("the root inode is not a directory"));
        }
        self.add(cx, listing, Vec::new(), &parsed)?;
        let mut pending = vec![(Vec::new(), root)];
        let mut seen = HashSet::from([root]);
        while let Some((path, reference)) = pending.pop() {
            let parsed = self.inode(cx, reference)?;
            let members = self.members(cx, &parsed.inode);
            let Some(members) = cx.keep(members)? else {
                continue;
            };
            for (name, reference) in members {
                cx.tick()?;
                let Some(child) = child_path(cx, &path, &name) else {
                    continue;
                };
                let found = self.inode(cx, reference);
                let Some(found) = cx.keep(found)? else {
                    continue;
                };
                if matches!(found.inode.body, Body::Directory { .. }) {
                    if seen.insert(reference) {
                        pending.push((child.clone(), reference));
                    } else {
                        cx.diag(Error::new(Code::Cycle, "a directory is linked twice"));
                        continue;
                    }
                }
                self.add(cx, listing, child, &found)?;
            }
        }
        Ok(())
    }

    fn add(
        &mut self,
        cx: &mut Cx<'_>,
        listing: &mut Listing<Rc<File>>,
        path: Vec<u8>,
        parsed: &Parsed,
    ) -> Result<()> {
        let inode = &parsed.inode;
        let kind = match &inode.body {
            Body::Directory { .. } => EntryKind::Directory,
            Body::File(_) => EntryKind::File,
            Body::Symlink(_) => EntryKind::Symlink,
            Body::BlockDevice(..) => EntryKind::BlockDevice,
            Body::CharDevice(..) => EntryKind::CharDevice,
            Body::Fifo => EntryKind::Fifo,
            Body::Socket => EntryKind::Socket,
        };
        let mut item = Item::new(path, kind);
        item.mode = Some(u32::from(inode.mode));
        (item.uid, item.gid) = self.tables.owner(inode.uid, inode.gid);
        if item.uid.is_none() || item.gid.is_none() {
            cx.diag(Error::malformed(
                "an inode refers to an owner that does not exist",
            ));
        }
        match &inode.body {
            Body::Symlink(target) => {
                item.size = target.len() as u64;
                item.target = Some(target.clone());
            }
            Body::BlockDevice(major, minor) | Body::CharDevice(major, minor) => {
                item.attributes = device(*major, *minor);
            }
            _ => {}
        }
        if let Some(file) = &parsed.file {
            item.size = file.size;
            item.content = Some(Rc::clone(file));
        }
        let value = self.tables.capability(cx, &mut self.metadata, inode.xattr);
        if let Some(Some(value)) = cx.keep(value)? {
            item.attributes.push(capability(&value));
        }
        if inode.links > 1 && !matches!(inode.body, Body::Directory { .. }) {
            item.attributes.push(("linkCount", inode.links.into()));
        }
        listing.push(cx, item)
    }

    /// The entries of one directory.
    fn members(&mut self, cx: &mut Cx<'_>, inode: &Inode) -> Result<Vec<Member>> {
        let Body::Directory {
            block,
            offset,
            size,
        } = inode.body
        else {
            return Ok(Vec::new());
        };
        // The size counts three bytes more than the listing, for `.` and `..`.
        let size = size.saturating_sub(3);
        if size == 0 {
            return Ok(Vec::new());
        }
        let major = self.superblock.major;
        let position = self.superblock.directory_table.saturating_add(block);
        let mut cursor = self.metadata.at(cx, position, offset)?;
        let big = cursor.big();
        let mut members = Vec::new();
        let mut read = 0u32;
        while read < size {
            cursor.cx.tick()?;
            let count = if major == 3 {
                u32::from(cursor.u8()?)
            } else {
                cursor.u32()?
            };
            let start = u64::from(cursor.u32()?);
            cursor.u32()?; // Inode number of the first entry.
            read = read.saturating_add(if major == 3 { 9 } else { 12 });
            // Each header is followed by at most 256 entries.
            if count > 255 {
                return Err(Error::malformed("a directory header has too many entries"));
            }
            for _ in 0..=count {
                let (offset, name_size, fixed) = if major == 3 {
                    let (offset, _) = split(u64::from(cursor.u16()?), 16, 13, big);
                    let name_size = u32::from(cursor.u8()?);
                    cursor.u16()?; // Inode number.
                    (offset as u16, name_size, 5)
                } else {
                    let offset = cursor.u16()?;
                    cursor.u16()?; // Inode number.
                    cursor.u16()?; // Type, which the inode repeats.
                    (offset, u32::from(cursor.u16()?), 8)
                };
                // Names are at most 256 bytes, and the size is stored less one.
                if name_size > 255 {
                    return Err(Error::malformed("a name is too long"));
                }
                let name = cursor.take(name_size as usize + 1)?;
                read = read.saturating_add(fixed + name_size + 1);
                members.push((name, (start << 16) | u64::from(offset)));
                if members.len() > MAX_MEMBERS {
                    return Err(Error::malformed("a directory has too many entries"));
                }
            }
        }
        Ok(members)
    }
}
