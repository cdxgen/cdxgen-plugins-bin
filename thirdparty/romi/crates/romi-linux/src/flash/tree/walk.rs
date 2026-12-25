//! Builds paths from directory entries.

use romi_core::{Code, Cx, EntryKind, Error, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Longest path, as on Linux.
const MAX_PATH: usize = 4096;
/// Most bytes of all paths together.
const MAX_PATH_BYTES: usize = 64 << 20;

/// The entries of all directories: for each directory inode, the names in it
/// with the inode that each names and the type that the entry states.
pub(crate) type Names = BTreeMap<u64, BTreeMap<Vec<u8>, (u64, EntryKind)>>;

/// One path.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Found {
    pub path: Vec<u8>,
    pub ino: u64,
    pub kind: EntryKind,
    /// Number of names of this inode.
    pub links: u64,
    /// True when no path from the root reaches the entry.
    pub orphan: bool,
}

/// All paths of a filesystem, sorted by their bytes.
#[derive(Debug, Default)]
pub(crate) struct Listing {
    pub paths: Vec<Found>,
}

struct Walk<'a> {
    names: &'a Names,
    links: BTreeMap<u64, u64>,
    /// Directories that have been listed, or are being listed.
    visited: BTreeSet<u64>,
    paths: Vec<Found>,
    bytes: usize,
    /// Set when the paths take all the space there is for them.
    full: bool,
}

impl Listing {
    /// Lists `names` from the root directory `root`. The inodes in `unnamed`
    /// have no name although the filesystem holds them.
    pub fn new(
        cx: &mut Cx<'_>,
        names: &Names,
        root: u64,
        unnamed: &[(u64, EntryKind)],
    ) -> Result<Self> {
        let mut links = BTreeMap::new();
        for (ino, _) in names.values().flat_map(BTreeMap::values) {
            *links.entry(*ino).or_insert(0) += 1;
        }
        let mut walk = Walk {
            names,
            links,
            visited: BTreeSet::new(),
            paths: Vec::new(),
            bytes: 0,
            full: false,
        };
        walk.directory(cx, root, Vec::new(), false)?;
        walk.orphans(cx)?;
        let mut paths = walk.paths;
        for (ino, kind) in unnamed {
            if walk.full {
                break;
            }
            cx.tick()?;
            cx.diag(Error::malformed("an inode has no directory entry"));
            paths.push(Found {
                path: format!(".orphan-inode-{ino}").into_bytes(),
                ino: *ino,
                kind: *kind,
                links: 0,
                orphan: true,
            });
        }
        paths.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Self { paths })
    }
}

impl Walk<'_> {
    fn directory(
        &mut self,
        cx: &mut Cx<'_>,
        root: u64,
        prefix: Vec<u8>,
        orphan: bool,
    ) -> Result<()> {
        if self.full || !self.visited.insert(root) {
            return Ok(());
        }
        let mut pending = vec![(root, prefix)];
        while let Some((directory, prefix)) = pending.pop() {
            let Some(entries) = self.names.get(&directory) else {
                continue;
            };
            for (name, (ino, kind)) in entries {
                cx.tick()?;
                let mut path = prefix.clone();
                if !path.is_empty() {
                    path.push(b'/');
                }
                if name.is_empty() || name.contains(&b'/') {
                    cx.diag(Error::malformed("a name is empty or holds a slash"));
                }
                path.extend_from_slice(name);
                if path.len() > MAX_PATH {
                    cx.diag(Error::malformed("a path is longer than 4096 bytes"));
                    continue;
                }
                self.bytes += path.len();
                if self.bytes > MAX_PATH_BYTES {
                    cx.diag(Error::new(Code::ItemLimit, "the paths take too much space"));
                    self.full = true;
                    return Ok(());
                }
                if *kind == EntryKind::Directory {
                    if self.visited.insert(*ino) {
                        pending.push((*ino, path.clone()));
                    } else {
                        cx.diag(Error::new(
                            Code::Cycle,
                            "a directory has more than one name",
                        ));
                    }
                }
                self.paths.push(Found {
                    path,
                    ino: *ino,
                    kind: *kind,
                    links: self.links.get(ino).copied().unwrap_or(1),
                    orphan,
                });
            }
        }
        Ok(())
    }

    /// Lists directories whose entries were not reached from the root.
    fn orphans(&mut self, cx: &mut Cx<'_>) -> Result<()> {
        let unreached: Vec<u64> = self
            .names
            .keys()
            .filter(|ino| !self.visited.contains(ino))
            .copied()
            .collect();
        if unreached.is_empty() {
            return Ok(());
        }
        // Start at the tops of the detached trees, so that they stay whole.
        let named: BTreeSet<u64> = unreached
            .iter()
            .filter_map(|ino| self.names.get(ino))
            .flat_map(BTreeMap::values)
            .map(|(ino, _)| *ino)
            .collect();
        for top in unreached.iter().filter(|ino| !named.contains(ino)) {
            let why = Error::malformed("entries belong to a directory that is missing");
            self.orphan(cx, *top, why)?;
        }
        for ino in unreached {
            if !self.visited.contains(&ino) {
                let why = Error::new(Code::Cycle, "directories are each other's parents");
                self.orphan(cx, ino, why)?;
            }
        }
        Ok(())
    }

    fn orphan(&mut self, cx: &mut Cx<'_>, ino: u64, why: Error) -> Result<()> {
        cx.diag(why);
        self.directory(cx, ino, format!(".orphan-{ino}").into_bytes(), true)
    }
}
