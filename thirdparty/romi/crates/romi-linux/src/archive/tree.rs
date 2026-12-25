//! The paths of one filesystem, collected while its metadata is read and then
//! reported sorted by path, so that the order does not depend on the layout.
//! A parent directory sorts before its children.

use romi_core::{Child, Code, Cx, Entry, EntryKind, EntryWriter, Error, Kind, Mode, Result, hex};
use serde_json::Value;

/// Most paths of one filesystem, which is also the most nodes of a report.
const MAX_ITEMS: usize = 1 << 20;
/// Longest path, the usual `PATH_MAX`.
const MAX_PATH: usize = 4096;
/// Most bytes of all paths, link targets and text attributes of one filesystem.
const MAX_TEXT: usize = 64 << 20;
/// Most directory entries read from one filesystem, counting those that are
/// not listed. Many directories can share the same entries.
const MAX_MEMBERS: usize = 2 << 20;
/// Longest target of a symbolic link, which is what Linux follows.
const MAX_TARGET: u64 = 4096;

/// One path, with what is needed to read its content later.
pub(super) struct Item<C> {
    pub path: Vec<u8>,
    pub kind: EntryKind,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: u64,
    pub target: Option<Vec<u8>>,
    pub attributes: Vec<(&'static str, Value)>,
    /// Set for files.
    pub content: Option<C>,
    /// Why the content of a file cannot be given.
    pub missing: Option<Error>,
}

impl<C> Item<C> {
    pub fn new(path: Vec<u8>, kind: EntryKind) -> Self {
        Self {
            path,
            kind,
            mode: None,
            uid: None,
            gid: None,
            size: 0,
            target: None,
            attributes: Vec::new(),
            content: None,
            missing: None,
        }
    }
}

pub(super) struct Listing<C> {
    items: Vec<Item<C>>,
    text: usize,
}

impl<C> Default for Listing<C> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            text: 0,
        }
    }
}

impl<C> Listing<C> {
    pub fn push(&mut self, cx: &mut Cx<'_>, item: Item<C>) -> Result<()> {
        cx.tick()?;
        let attributes = item
            .attributes
            .iter()
            .filter_map(|(_, value)| value.as_str());
        let text = item.path.len()
            + item.target.as_ref().map_or(0, Vec::len)
            + attributes.map(str::len).sum::<usize>();
        if self.items.len() >= MAX_ITEMS || !self.charge(text) {
            return Err(Error::new(
                Code::ItemLimit,
                "the filesystem has too many paths",
            ));
        }
        self.items.push(item);
        Ok(())
    }

    /// Counts `length` more bytes of text, and tells whether they still fit.
    pub fn charge(&mut self, length: usize) -> bool {
        self.text = self.text.saturating_add(length);
        self.text <= MAX_TEXT
    }

    /// The item that was pushed as number `index`, before the listing is sorted.
    pub fn item_mut(&mut self, index: usize) -> Option<&mut Item<C>> {
        self.items.get_mut(index)
    }

    /// Reports every path, and hands the content of each file to `content`.
    pub fn emit(
        mut self,
        cx: &mut Cx<'_>,
        mut content: impl FnMut(&C, &mut EntryWriter<'_>) -> Result<()>,
    ) -> Result<()> {
        // The sort is stable: paths that occur twice keep the order of the image.
        self.items
            .sort_by(|a, b| sort_key(&a.path).cmp(sort_key(&b.path)));
        for item in self.items {
            let entry = Entry {
                path: &item.path,
                kind: item.kind,
                mode: item.mode,
                uid: item.uid,
                gid: item.gid,
                size: item.size,
                target: item.target.as_deref(),
                attributes: item.attributes,
            };
            cx.entry(entry, |out| match (&item.content, item.missing) {
                (_, Some(error)) => Err(error),
                (Some(data), None) => content(data, out),
                (None, None) => Ok(()),
            })?;
        }
        Ok(())
    }
}

/// Counts the directory entries of one filesystem.
#[derive(Default)]
pub(super) struct Members(usize);

impl Members {
    pub fn count(&mut self, cx: &mut Cx<'_>) -> Result<()> {
        cx.tick()?;
        self.0 += 1;
        if self.0 > MAX_MEMBERS {
            return Err(Error::new(
                Code::ItemLimit,
                "the directories have too many entries",
            ));
        }
        Ok(())
    }
}

/// Whether a symbolic link of `size` bytes can be followed. A longer one is
/// reported and listed without its target.
pub(super) fn target_fits(cx: &mut Cx<'_>, size: u64) -> bool {
    let fits = size <= MAX_TARGET;
    if !fits {
        cx.diag(Error::malformed("a link target is longer than 4096 bytes"));
    }
    fits
}

/// A path without the leading `./` and `/` and the trailing `/` that
/// archives may put on it.
fn sort_key(mut path: &[u8]) -> &[u8] {
    loop {
        path = match path {
            [b'/', rest @ ..] => rest,
            [b'.', b'/', rest @ ..] => rest,
            [rest @ .., b'/'] => rest,
            b"." => b"",
            _ => return path,
        };
    }
}

/// The path of `name` in the directory `parent`, where the root is empty. A
/// name that cannot be a file name is reported and gives nothing.
pub(super) fn child_path(cx: &mut Cx<'_>, parent: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    if name.is_empty() || name == b"." || name.contains(&b'/') {
        cx.diag(Error::malformed("a directory holds an impossible name"));
        return None;
    }
    let mut path = Vec::with_capacity(parent.len() + name.len() + 1);
    path.extend_from_slice(parent);
    if !parent.is_empty() {
        path.push(b'/');
    }
    path.extend_from_slice(name);
    if path.len() > MAX_PATH {
        cx.diag(Error::malformed("a path is longer than 4096 bytes"));
        return None;
    }
    Some(path)
}

/// Describes the data after an archive as a child, and searches it.
pub(super) fn describe_tail(cx: &mut Cx<'_>, offset: usize) -> Result<()> {
    let rest = cx.data().len().saturating_sub(offset);
    let child = Child::new(Kind::Blob, "unknown");
    cx.child(child, offset as u64, rest as u64, |cx| {
        cx.descend(Mode::Search)
    })
}

/// The attributes of a device node.
pub(super) fn device(major: u32, minor: u32) -> Vec<(&'static str, Value)> {
    vec![("deviceMajor", major.into()), ("deviceMinor", minor.into())]
}

/// The `security.capability` extended attribute as it is stored.
pub(super) fn capability(value: &[u8]) -> (&'static str, Value) {
    let shown = value.get(..64).unwrap_or(value);
    ("securityCapability", hex(shown).into())
}
