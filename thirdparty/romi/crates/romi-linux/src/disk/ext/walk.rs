//! Lists the directory tree from the root inode.

use super::dir;
use super::inode::Inode;
use super::map::{self, Run};
use super::superblock::incompat;
use super::volume::Volume;
use super::xattr;
use romi_core::{Code, Cx, Entry, EntryKind, EntryWriter, Error, Result};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const ROOT: u32 = 2;
const MAX_ENTRIES: usize = 1 << 20;
const MAX_PATH: usize = 4096;
/// Bytes of all paths together, so that a deep tree cannot fill memory.
const MAX_PATHS: usize = 64 << 20;
/// Directory bytes that may be read beyond the size of the data.
const DIRECTORY_SPARE: u64 = 64 << 20;
/// A file may be this much larger than the data, which sparse files often are.
const SPARSE_SPARE: u64 = 1 << 30;
/// Content is passed on in pieces of this size.
const PIECE: u64 = 1 << 20;

struct Found {
    path: Vec<u8>,
    inode: u32,
}

struct Tree {
    found: Vec<Found>,
    path_bytes: usize,
    directory_bytes: u64,
    seen: BTreeSet<u32>,
}

pub(super) fn list(cx: &mut Cx<'_>, volume: &mut Volume<'_>) -> Result<()> {
    let mut tree = Tree {
        found: Vec::new(),
        path_bytes: 0,
        directory_bytes: volume.len().saturating_mul(2) + DIRECTORY_SPARE,
        seen: BTreeSet::from([ROOT]),
    };
    let mut pending = vec![(ROOT, Vec::new())];
    while let Some((inode, path)) = pending.pop() {
        cx.tick()?;
        let result = directory(cx, volume, &mut tree, inode, &path, &mut pending);
        cx.keep(result)?;
    }
    tree.found.sort_by(|a, b| a.path.cmp(&b.path));
    for found in &tree.found {
        cx.tick()?;
        let result = emit(cx, volume, found);
        cx.keep(result)?;
    }
    for _ in 0..volume.bad_descriptors {
        cx.diag(Error::new(
            Code::ChecksumMismatch,
            "a block group descriptor checksum does not match",
        ));
    }
    Ok(())
}

/// Reads one directory, and queues the directories in it.
fn directory(
    cx: &mut Cx<'_>,
    volume: &mut Volume<'_>,
    tree: &mut Tree,
    number: u32,
    path: &[u8],
    pending: &mut Vec<(u32, Vec<u8>)>,
) -> Result<()> {
    let raw = volume.inode(number)?;
    let inode = Inode::read(raw, &volume.sb)?;
    let mut names = Vec::new();
    let read = names_of(volume, &inode, tree, &mut names);
    cx.keep(read)?;
    if inode.is_encrypted() {
        for _ in &names {
            cx.diag(Error::new(
                Code::Encrypted,
                "a name in an encrypted directory is not listed",
            ));
        }
        return Ok(());
    }
    for (child, mut name) in names {
        cx.tick()?;
        if name == b"." || name == b".." {
            continue;
        }
        if name.is_empty() || name.contains(&b'/') || name.contains(&0) {
            cx.diag(Error::malformed(
                "a file name holds bytes that names cannot",
            ));
            name = String::from_utf8_lossy(&name)
                .replace(['/', '\0'], "\u{fffd}")
                .into_bytes();
        }
        let mut full = path.to_vec();
        if !full.is_empty() {
            full.push(b'/');
        }
        full.append(&mut name);
        tree.path_bytes += full.len();
        if tree.found.len() >= MAX_ENTRIES || tree.path_bytes > MAX_PATHS {
            cx.diag(Error::new(
                Code::NodeLimit,
                "the filesystem has too many paths",
            ));
            pending.clear();
            break;
        }
        if full.len() > MAX_PATH {
            cx.diag(Error::malformed("a path is too long"));
            continue;
        }
        let Some(mode) = mode_of(cx, volume, child)? else {
            continue;
        };
        if mode == EntryKind::Directory {
            if tree.seen.insert(child) {
                pending.push((child, full.clone()));
            } else {
                cx.diag(Error::new(Code::Cycle, "a directory appears twice"));
            }
        }
        tree.found.push(Found {
            path: full,
            inode: child,
        });
    }
    Ok(())
}

/// The type of an inode, or `None` after a diagnostic.
fn mode_of(cx: &mut Cx<'_>, volume: &mut Volume<'_>, number: u32) -> Result<Option<EntryKind>> {
    let read = volume.inode(number).and_then(|raw| {
        let mode = Inode::read(raw, &volume.sb)?.mode;
        EntryKind::from_mode(mode.into())
            .ok_or_else(|| Error::malformed(format!("inode {number} has no file type")))
    });
    cx.keep(read)
}

fn names_of(
    volume: &Volume<'_>,
    inode: &Inode<'_>,
    tree: &mut Tree,
    names: &mut Vec<(u32, Vec<u8>)>,
) -> Result<()> {
    let typed = volume.sb.incompat & incompat::FILETYPE != 0;
    let mut add = |child: u32, name: &[u8]| {
        // A few more than the limit, so that reaching it is noticed.
        if names.len() < MAX_ENTRIES + 4 {
            names.push((child, name.to_vec()));
        }
    };
    if inode.is_inline() {
        let data = inode.inline_data()?;
        // The first four bytes name the parent directory.
        let in_block = data.get(4..60).unwrap_or_default();
        dir::entries(in_block, typed, &mut add)?;
        return dir::entries(data.get(60..).unwrap_or_default(), typed, &mut add);
    }
    let block_size = u64::from(volume.sb.block_size);
    let size = inode.size.min(volume.sb.size());
    let mut failed = None;
    map::runs(volume, inode, size.div_ceil(block_size), &mut |run| {
        if run.unwritten {
            return Ok(());
        }
        for block in 0..run.count {
            tree.directory_bytes =
                tree.directory_bytes
                    .checked_sub(block_size)
                    .ok_or_else(|| {
                        Error::new(Code::Malformed, "the directories are too large to be read")
                    })?;
            let data = volume.block(run.physical.saturating_add(block))?;
            if let Err(error) = dir::entries(data, typed, &mut add) {
                failed = Some(error);
            }
        }
        Ok(())
    })?;
    failed.map_or(Ok(()), Err)
}

fn emit(cx: &mut Cx<'_>, volume: &mut Volume<'_>, found: &Found) -> Result<()> {
    let raw = volume.inode(found.inode)?;
    let inode = Inode::read(raw, &volume.sb)?;
    let Some(kind) = EntryKind::from_mode(inode.mode.into()) else {
        return Err(Error::malformed("an inode has no file type"));
    };
    let mut attributes: Vec<(&'static str, Value)> = vec![("inode", json!(found.inode))];
    if inode.links > 1 && kind != EntryKind::Directory {
        attributes.push(("links", json!(inode.links)));
    }
    if inode.is_encrypted() {
        attributes.push(("encrypted", json!(true)));
    }
    if matches!(kind, EntryKind::CharDevice | EntryKind::BlockDevice)
        && let Some((major, minor)) = inode.device()
    {
        attributes.push(("device", json!(format!("{major},{minor}"))));
    }
    let capability = capability(volume, &inode);
    if let Some(Some(value)) = cx.keep(capability)? {
        attributes.push(("capability", json!(value)));
    }

    let target = if kind == EntryKind::Symlink && !inode.is_encrypted() {
        let target = link_target(volume, &inode);
        cx.keep(target)?
    } else {
        None
    };
    let entry = Entry {
        mode: Some(u32::from(inode.mode) & 0o7777),
        uid: Some(inode.uid),
        gid: Some(inode.gid),
        size: match kind {
            EntryKind::File | EntryKind::Symlink => inode.size,
            _ => 0,
        },
        target: target.as_deref(),
        attributes,
        ..Entry::new(&found.path, kind)
    };
    let volume = &*volume;
    cx.entry(entry, |out| content(volume, &inode, out))
}

/// The `security.capability` attribute as a hexadecimal string.
fn capability(volume: &Volume<'_>, inode: &Inode<'_>) -> Result<Option<String>> {
    const MAX: usize = 64;
    let mut attributes = inode.body_attributes()?;
    if inode.attribute_block != 0 {
        attributes.extend(xattr::in_block(volume.block(inode.attribute_block)?)?);
    }
    let found = attributes
        .iter()
        .find(|a| a.is(xattr::SECURITY, b"capability"));
    Ok(found.map(|a| {
        a.value
            .iter()
            .take(MAX)
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }))
}

fn link_target(volume: &Volume<'_>, inode: &Inode<'_>) -> Result<Vec<u8>> {
    let size = usize::try_from(inode.size)
        .ok()
        .filter(|size| *size <= volume.sb.block_size as usize)
        .ok_or_else(|| Error::malformed("a symbolic link target is too long"))?;
    let mut target = if inode.is_fast_symlink(&volume.sb) {
        inode.block.to_vec()
    } else if inode.is_inline() {
        inode.inline_data()?
    } else {
        let mut data = vec![0; size];
        let block_size = u64::from(volume.sb.block_size);
        map::runs(volume, inode, inode.size.div_ceil(block_size), &mut |run| {
            let from = (run.logical * block_size) as usize;
            let blocks = volume.blocks(run.physical, run.count)?;
            if let Some(rest) = data.get_mut(from..) {
                let length = rest.len().min(blocks.len());
                rest[..length].copy_from_slice(&blocks[..length]);
            }
            Ok(())
        })?;
        data
    };
    if target.len() < size {
        return Err(Error::malformed("a symbolic link target is cut short"));
    }
    target.truncate(size);
    Ok(target)
}

/// Writes the content of a regular file.
fn content(volume: &Volume<'_>, inode: &Inode<'_>, out: &mut EntryWriter<'_>) -> Result<()> {
    if inode.is_encrypted() {
        return Err(Error::new(Code::Encrypted, "the file is encrypted"));
    }
    if inode.size > volume.sb.size().saturating_add(SPARSE_SPARE) {
        return Err(Error::new(
            Code::SectionBudget,
            "the file is far larger than the filesystem",
        ));
    }
    if inode.is_inline() {
        let data = inode.inline_data()?;
        let data = usize::try_from(inode.size)
            .ok()
            .and_then(|size| data.get(..size))
            .ok_or_else(|| Error::malformed("inline data is shorter than the file"))?;
        return out.write(data);
    }
    let block_size = u64::from(volume.sb.block_size);
    map::runs(volume, inode, inode.size.div_ceil(block_size), &mut |run| {
        write_run(volume, inode.size, run, out)
    })?;
    out.zeros(inode.size.saturating_sub(out.size()))
}

fn write_run(volume: &Volume<'_>, size: u64, run: Run, out: &mut EntryWriter<'_>) -> Result<()> {
    let block_size = u64::from(volume.sb.block_size);
    // The map keeps runs below the size, in order.
    let start = run.logical * block_size;
    out.zeros(start.saturating_sub(out.size()))?;
    let length = (run.count * block_size).min(size - start);
    if run.unwritten {
        return out.zeros(length);
    }
    let step = PIECE / block_size;
    let mut block = 0;
    while block < run.count && out.size() < size {
        let count = step.min(run.count - block);
        let data = volume.blocks(run.physical.saturating_add(block), count)?;
        let left = usize::try_from(size - out.size()).unwrap_or(usize::MAX);
        out.write(data.get(..left).unwrap_or(data))?;
        block += count;
    }
    Ok(())
}
