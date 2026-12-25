//! Turns the directory entries of a filesystem into paths and reports them.
//!
//! Parents come before their children, and otherwise entries are sorted by the
//! bytes of their paths. Entries that no path from the root reaches are kept
//! below a made up directory, so that nothing is dropped.

mod walk;

#[cfg(test)]
mod tests;

use romi_core::{Code, Cx, Entry, EntryKind, EntryWriter, Error, Result};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub(super) use walk::{Listing, Names};

/// Longest extended attribute value that is reported.
const MAX_XATTR_VALUE: usize = 1024;
/// Most extended attributes reported for one path.
const MAX_XATTRS: usize = 64;

/// The metadata of one inode.
#[derive(Debug, Clone, Default)]
pub(super) struct Inode {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: u64,
    pub target: Option<Vec<u8>>,
    /// Major and minor number of a device.
    pub device: Option<(u32, u32)>,
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

/// What a filesystem knows about its inodes.
pub(super) trait Source {
    /// The metadata of an inode, or `None` when the filesystem has no node for it.
    fn inode(&mut self, cx: &mut Cx<'_>, ino: u64) -> Result<Option<Inode>>;

    /// Writes the content of a regular file.
    fn content(&mut self, ino: u64, out: &mut EntryWriter<'_>) -> Result<()>;
}

/// Reports every path of `listing`.
pub(super) fn emit(cx: &mut Cx<'_>, listing: &Listing, source: &mut dyn Source) -> Result<()> {
    for found in &listing.paths {
        cx.tick()?;
        let inode = source.inode(cx, found.ino);
        let inode = cx.keep(inode)?.flatten();
        if inode.is_none() {
            cx.diag(Error::malformed(
                "a directory entry names an inode that has no node",
            ));
        }
        let missing = inode.is_none();
        let inode = inode.unwrap_or_default();
        let kind = inode
            .mode
            .and_then(EntryKind::from_mode)
            .unwrap_or(found.kind);
        let mut attributes = vec![("inode", Value::from(found.ino))];
        if found.links > 1 {
            attributes.push(("links", found.links.into()));
        }
        if found.orphan {
            attributes.push(("orphan", true.into()));
        }
        if let Some((major, minor)) = inode.device {
            attributes.push(("deviceMajor", major.into()));
            attributes.push(("deviceMinor", minor.into()));
        }
        xattr_attributes(cx, &inode, &mut attributes);
        let entry = Entry {
            mode: inode.mode,
            uid: inode.uid,
            gid: inode.gid,
            size: if kind == EntryKind::File {
                inode.size
            } else {
                0
            },
            target: inode.target.as_deref(),
            attributes,
            ..Entry::new(&found.path, kind)
        };
        cx.entry(entry, |out| {
            if missing {
                return Err(Error::malformed("the inode has no node"));
            }
            source.content(found.ino, out)
        })?;
    }
    Ok(())
}

fn xattr_attributes(cx: &mut Cx<'_>, inode: &Inode, attributes: &mut Vec<(&'static str, Value)>) {
    let mut sorted = BTreeMap::new();
    for (name, value) in &inode.xattrs {
        if sorted.len() == MAX_XATTRS {
            cx.diag(Error::new(
                Code::NodeLimit,
                "a path has more extended attributes than are reported",
            ));
            break;
        }
        if value.len() > MAX_XATTR_VALUE {
            cx.diag(Error::new(
                Code::SectionBudget,
                "an extended attribute value is longer than is reported",
            ));
        }
        let shown = &value[..value.len().min(MAX_XATTR_VALUE)];
        if name == b"security.capability" {
            attributes.push(("securityCapability", hex(shown).into()));
        }
        sorted.insert(
            String::from_utf8_lossy(name).into_owned(),
            text_or_hex(shown),
        );
    }
    if !sorted.is_empty() {
        let map: Map<String, Value> = sorted.into_iter().collect();
        attributes.push(("xattrs", Value::Object(map)));
    }
}

/// A string when the bytes are printable text, or an object with hex digits.
fn text_or_hex(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.chars().any(|c| c.is_control()) => text.into(),
        _ => serde_json::json!({ "hex": hex(bytes) }),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Splits a device number as stored by Linux: two bytes hold the old 8-bit
/// major and minor, four bytes the new encoding with 12-bit major and 20-bit
/// minor.
pub(super) fn device_number(bytes: &[u8]) -> Option<(u32, u32)> {
    match *bytes {
        [minor, major] => Some((major.into(), minor.into())),
        [a, b, c, d] => Some(new_device(u32::from_le_bytes([a, b, c, d]))),
        _ => None,
    }
}

/// The new encoding of a device number, from a value in native order.
pub(super) fn new_device(value: u32) -> (u32, u32) {
    let major = (value & 0x000f_ff00) >> 8;
    let minor = (value & 0xff) | ((value >> 12) & 0x000f_ff00);
    (major, minor)
}

/// Refuses a file that claims to be far larger than the image could hold, so
/// that one inode cannot use up the budget for all other files. Holes make
/// files larger than their storage, but not without bound.
pub(super) fn check_size(size: u64, image: usize) -> Result<()> {
    let allowed = (image as u64).saturating_mul(1024).max(1 << 30);
    if size > allowed {
        return Err(Error::new(
            Code::RatioLimit,
            "the file is far larger than the image that holds it",
        ));
    }
    Ok(())
}
