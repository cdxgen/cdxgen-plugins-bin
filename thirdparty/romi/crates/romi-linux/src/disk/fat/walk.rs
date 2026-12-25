//! Lists the directory tree.

use super::boot::{BootSector, Variant};
use super::chain::Table;
use super::dir::{Contents, Decoder, Record, attribute};
use romi_core::{Code, Cx, Entry, EntryKind, EntryWriter, Error, Result, slice};
use serde_json::json;
use std::collections::BTreeSet;

const MAX_ENTRIES: usize = 1 << 20;
const MAX_PATH: usize = 4096;
/// Bytes of all paths together, so that a deep tree cannot fill memory.
const MAX_PATHS: usize = 64 << 20;
/// Directory bytes that may be read beyond the size of the data.
const DIRECTORY_SPARE: u64 = 64 << 20;

/// Where a directory starts.
enum Start {
    /// The fixed root directory of FAT12 and FAT16.
    Root,
    Cluster(u32),
}

struct Found {
    path: String,
    record: Record,
}

struct Tree {
    found: Vec<Found>,
    path_bytes: usize,
    directory_bytes: u64,
    seen: BTreeSet<u32>,
    label: Option<String>,
}

pub(super) fn list(cx: &mut Cx<'_>, data: &romi_core::Bytes, boot: &BootSector) -> Result<()> {
    let table = Table::new(data, boot);
    let mut tree = Tree {
        found: Vec::new(),
        path_bytes: 0,
        directory_bytes: (data.len() as u64).saturating_mul(2) + DIRECTORY_SPARE,
        seen: BTreeSet::new(),
        label: None,
    };
    let root = if boot.variant == Variant::Fat32 {
        tree.seen.insert(boot.root_cluster);
        Start::Cluster(boot.root_cluster)
    } else {
        Start::Root
    };
    let mut pending = vec![(root, String::new())];
    while let Some((start, path)) = pending.pop() {
        cx.tick()?;
        let result = directory(cx, &table, data, &mut tree, start, &path, &mut pending);
        cx.keep(result)?;
    }
    cx.attr_opt("label", tree.label.clone().or_else(|| boot.label.clone()));
    tree.found.sort_by(|a, b| a.path.cmp(&b.path));
    for found in &tree.found {
        cx.tick()?;
        let result = emit(cx, &table, found);
        cx.keep(result)?;
    }
    Ok(())
}

fn read(
    table: &Table<'_>,
    data: &romi_core::Bytes,
    tree: &mut Tree,
    start: Start,
) -> (Contents, Result<()>) {
    let mut decoder = Decoder::new(table.boot.variant == Variant::Fat32);
    let result = match start {
        Start::Root => {
            let size = u64::from(table.boot.root_entries) * 32;
            slice(data, table.boot.root_start(), size).and_then(|root| decoder.read(&root))
        }
        Start::Cluster(first) => table.follow(first, &mut |cluster| {
            tree.directory_bytes = tree
                .directory_bytes
                .checked_sub(cluster.len() as u64)
                .ok_or_else(|| {
                    Error::new(Code::ItemLimit, "the directories are too large to be read")
                })?;
            decoder.read(cluster)?;
            Ok(!decoder.contents.ended)
        }),
    };
    (decoder.contents, result)
}

fn directory(
    cx: &mut Cx<'_>,
    table: &Table<'_>,
    data: &romi_core::Bytes,
    tree: &mut Tree,
    start: Start,
    path: &str,
    pending: &mut Vec<(Start, String)>,
) -> Result<()> {
    let (contents, result) = read(table, data, tree, start);
    cx.keep(result)?;
    for _ in 0..contents.broken_names {
        cx.diag(Error::new(
            Code::ChecksumMismatch,
            "a long name does not belong to its entry, so the short name is used",
        ));
    }
    if path.is_empty() {
        tree.label = contents.label;
    }
    for mut record in contents.records {
        cx.tick()?;
        if record.name.contains('/') || record.name.contains('\0') {
            cx.diag(Error::malformed(
                "a file name holds bytes that names cannot",
            ));
            record.name = record.name.replace(['/', '\0'], "\u{fffd}");
        }
        let full = if path.is_empty() {
            record.name.clone()
        } else {
            format!("{path}/{}", record.name)
        };
        tree.path_bytes += full.len();
        if tree.found.len() >= MAX_ENTRIES || tree.path_bytes > MAX_PATHS {
            cx.diag(Error::new(
                Code::ItemLimit,
                "the filesystem has too many paths",
            ));
            pending.clear();
            break;
        }
        if full.len() > MAX_PATH {
            cx.diag(Error::malformed("a path is too long"));
            continue;
        }
        if record.attributes & attribute::DIRECTORY != 0 {
            if tree.seen.insert(record.cluster) {
                pending.push((Start::Cluster(record.cluster), full.clone()));
            } else {
                cx.diag(Error::new(Code::Cycle, "a directory appears twice"));
            }
        }
        tree.found.push(Found { path: full, record });
    }
    Ok(())
}

fn emit(cx: &mut Cx<'_>, table: &Table<'_>, found: &Found) -> Result<()> {
    const NAMES: [(u8, &str); 4] = [
        (attribute::READ_ONLY, "readOnly"),
        (attribute::HIDDEN, "hidden"),
        (attribute::SYSTEM, "system"),
        (attribute::ARCHIVE, "archive"),
    ];
    let record = &found.record;
    let kind = if record.attributes & attribute::DIRECTORY != 0 {
        EntryKind::Directory
    } else {
        EntryKind::File
    };
    let names: Vec<&str> = NAMES
        .iter()
        .filter(|(bit, _)| record.attributes & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    let mut attributes = Vec::new();
    if !names.is_empty() {
        attributes.push(("fatAttributes", json!(names)));
    }
    let entry = Entry {
        size: match kind {
            EntryKind::File => record.size.into(),
            _ => 0,
        },
        attributes,
        ..Entry::new(found.path.as_bytes(), kind)
    };
    cx.entry(entry, |out| content(table, record, out))
}

fn content(table: &Table<'_>, record: &Record, out: &mut EntryWriter<'_>) -> Result<()> {
    let size = u64::from(record.size);
    if size == 0 {
        return Ok(());
    }
    table.follow(record.cluster, &mut |cluster| {
        let left = usize::try_from(size - out.size()).unwrap_or(usize::MAX);
        out.write(cluster.get(..left).unwrap_or(cluster))?;
        Ok(out.size() < size)
    })?;
    if out.size() < size {
        return Err(Error::truncated(
            "the cluster chain ends before the file does",
        ));
    }
    Ok(())
}
