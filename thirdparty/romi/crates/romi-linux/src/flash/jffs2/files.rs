//! The state of each inode, built from its versions.

use super::collect::{Nodes, Version};
use super::data::{self, Fragments};
use super::node::{self, Endian};
use crate::flash::tree::{self, Inode, Source};
use crate::holes::Holes;
use romi_core::{Code, Cx, EntryKind, EntryWriter, Error, Result};
use std::rc::Rc;

/// The name spaces of extended attributes, by their index.
const PREFIXES: [&str; 6] = [
    "",
    "user.",
    "security.",
    "system.posix_acl_access",
    "system.posix_acl_default",
    "trusted.",
];

pub(super) struct Files<'a> {
    pub data: &'a [u8],
    pub endian: Endian,
    pub nodes: &'a Nodes,
    /// Attributes of each inode: name and offset of the value node.
    attributes: std::collections::BTreeMap<u32, Vec<usize>>,
    /// Inodes that have been put together, so that a file with many names is
    /// not read once for each. The data stays in the image.
    files: std::collections::BTreeMap<u32, Rc<File<'a>>>,
    holes: Holes,
}

/// A file as its newest node describes it, with the ranges its nodes wrote.
struct File<'a> {
    latest: node::Inode<'a>,
    size: u64,
    fragments: Fragments,
}

impl<'a> Files<'a> {
    pub fn new(data: &'a [u8], endian: Endian, nodes: &'a Nodes) -> Self {
        let mut attributes: std::collections::BTreeMap<u32, Vec<usize>> = Default::default();
        for ((inode, id), sequence) in &nodes.references {
            // An odd number marks a removed reference.
            if sequence % 2 == 1 {
                continue;
            }
            if let Some((_, offset)) = nodes.values.get(id) {
                attributes.entry(*inode).or_default().push(*offset);
            }
        }
        Self {
            data,
            endian,
            nodes,
            attributes,
            files: Default::default(),
            holes: Holes::new(data.len()),
        }
    }

    fn inode_node(&self, offset: usize) -> Result<node::Inode<'a>> {
        let bytes = self
            .data
            .get(offset..)
            .ok_or_else(|| Error::truncated("a node is past the end"))?;
        node::inode(bytes, self.endian)
    }

    fn versions(&self, ino: u64) -> Option<&'a [Version]> {
        let ino = u32::try_from(ino).ok()?;
        self.nodes.inodes.get(&ino).map(Vec::as_slice)
    }

    fn file(&mut self, ino: u64) -> Result<Option<Rc<File<'a>>>> {
        let (Ok(number), Some(versions)) = (u32::try_from(ino), self.versions(ino)) else {
            return Ok(None);
        };
        if let Some(file) = self.files.get(&number) {
            return Ok(Some(Rc::clone(file)));
        }
        let mut file: Option<File<'a>> = None;
        for version in versions {
            let node = self.inode_node(version.offset)?;
            let (mut size, mut fragments) = match file.take() {
                Some(file) => (file.size, file.fragments),
                None => (0, Fragments::default()),
            };
            let new_size = u64::from(node.file_size);
            if new_size < size {
                fragments.truncate(new_size);
            }
            size = new_size;
            let start = u64::from(node.offset);
            let end = start.saturating_add(node.size.into()).min(size);
            fragments.write(start, end, version.offset);
            file = Some(File {
                latest: node,
                size,
                fragments,
            });
        }
        let file = file.map(Rc::new);
        if let Some(file) = &file {
            self.files.insert(number, Rc::clone(file));
        }
        Ok(file)
    }

    fn xattrs(&self, cx: &mut Cx<'_>, ino: u64) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let offsets = u32::try_from(ino)
            .ok()
            .and_then(|ino| self.attributes.get(&ino));
        let mut out = Vec::new();
        for offset in offsets.into_iter().flatten() {
            cx.tick()?;
            let bytes = self.data.get(*offset..).unwrap_or_default();
            let Some(value) = cx.keep(node::xattr(bytes, self.endian))? else {
                continue;
            };
            let prefix = PREFIXES.get(usize::from(value.prefix)).copied();
            let Some(prefix) = prefix.filter(|prefix| !prefix.is_empty()) else {
                cx.diag(Error::new(
                    Code::SectionUnsupported,
                    format!("unknown attribute name space {}", value.prefix),
                ));
                continue;
            };
            let mut name = prefix.as_bytes().to_vec();
            name.extend_from_slice(value.name);
            out.push((name, value.value.to_vec()));
        }
        Ok(out)
    }
}

impl Source for Files<'_> {
    fn inode(&mut self, cx: &mut Cx<'_>, ino: u64) -> Result<Option<Inode>> {
        let xattrs = self.xattrs(cx, ino)?;
        let Some(file) = self.file(ino)? else {
            return Ok(None);
        };
        let node = file.latest;
        let kind = EntryKind::from_mode(node.mode).unwrap_or(EntryKind::File);
        // Devices and links keep their number or target as data.
        let stored = match kind {
            EntryKind::Symlink | EntryKind::CharDevice | EntryKind::BlockDevice => node.data,
            _ => &[],
        };
        Ok(Some(Inode {
            mode: Some(node.mode),
            uid: Some(node.uid.into()),
            gid: Some(node.gid.into()),
            size: file.size,
            target: (kind == EntryKind::Symlink).then(|| stored.to_vec()),
            device: match kind {
                EntryKind::CharDevice | EntryKind::BlockDevice => self.device(stored),
                _ => None,
            },
            xattrs,
        }))
    }

    fn content(&mut self, ino: u64, out: &mut EntryWriter<'_>) -> Result<()> {
        let Some(file) = self.file(ino)? else {
            return Err(Error::malformed("the inode has no node"));
        };
        self.holes.check_size(file.size)?;
        data::write(
            self.data,
            self.endian,
            &file.fragments,
            file.size,
            &mut self.holes,
            out,
        )
    }
}

impl Files<'_> {
    /// A device number in the byte order of the filesystem.
    fn device(&self, bytes: &[u8]) -> Option<(u32, u32)> {
        match (self.endian, bytes) {
            (Endian::Big, [major, minor]) => tree::device_number(&[*minor, *major]),
            (Endian::Big, [a, b, c, d]) => tree::device_number(&[*d, *c, *b, *a]),
            _ => tree::device_number(bytes),
        }
    }
}
