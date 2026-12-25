//! The paths of filesystems, their contents, and extracted payloads.

use super::{Budget, Cx, Mode};
use crate::codec::Algo;
use crate::diag::{Code, Error, Result};
use crate::extract::{Extractor, OutFile, Select, components};
use crate::report::{Kind, Node};
use crate::text::{clip, hex, lossy};
use bytes::Bytes;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Type of a path in a filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

impl EntryKind {
    /// The type in the upper bits of a Unix mode.
    pub fn from_mode(mode: u32) -> Option<Self> {
        Some(match mode & 0o170_000 {
            0o100_000 => EntryKind::File,
            0o040_000 => EntryKind::Directory,
            0o120_000 => EntryKind::Symlink,
            0o020_000 => EntryKind::CharDevice,
            0o060_000 => EntryKind::BlockDevice,
            0o010_000 => EntryKind::Fifo,
            0o140_000 => EntryKind::Socket,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            EntryKind::File => "file",
            EntryKind::Directory => "directory",
            EntryKind::Symlink => "symlink",
            EntryKind::CharDevice => "char-device",
            EntryKind::BlockDevice => "block-device",
            EntryKind::Fifo => "fifo",
            EntryKind::Socket => "socket",
        }
    }
}

/// A path in a filesystem, as its metadata describes it.
#[derive(Debug, Clone)]
pub struct Entry<'a> {
    pub path: &'a [u8],
    pub kind: EntryKind,
    /// Permission bits. Type bits are ignored.
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// Size according to the metadata, which is checked against the content.
    pub size: u64,
    /// Target of a symbolic link.
    pub target: Option<&'a [u8]>,
    /// Further attributes.
    pub attributes: Vec<(&'static str, Value)>,
}

impl<'a> Entry<'a> {
    pub fn new(path: &'a [u8], kind: EntryKind) -> Self {
        Self {
            path,
            kind,
            mode: None,
            uid: None,
            gid: None,
            size: 0,
            target: None,
            attributes: Vec::new(),
        }
    }
}

impl Cx<'_> {
    /// Adds a path of the filesystem that this node describes. For files,
    /// `content` writes the content in order. An error from it becomes a
    /// diagnostic on the entry.
    pub fn entry(
        &mut self,
        entry: Entry<'_>,
        content: impl FnOnce(&mut EntryWriter<'_>) -> Result<()>,
    ) -> Result<()> {
        let is_file = entry.kind == EntryKind::File;
        let parts = components(entry.path);
        let path = match &parts {
            Ok(parts) => lossy_path(&parts.join(&b'/')),
            Err(_) => lossy_path(entry.path),
        };
        let path = if path.is_empty() {
            "/".to_owned()
        } else {
            path
        };
        let mut attributes: BTreeMap<_, _> = entry.attributes.iter().cloned().collect();
        attributes.insert("type", entry.kind.as_str().into());
        attributes.insert("path", clip(path.clone()).into());
        if let Some(mode) = entry.mode {
            attributes.insert("mode", format!("{:04o}", mode & 0o7777).into());
        }
        if let Some(uid) = entry.uid {
            attributes.insert("uid", uid.into());
        }
        if let Some(gid) = entry.gid {
            attributes.insert("gid", gid.into());
        }
        if let Some(target) = entry.target {
            attributes.insert("target", clip(lossy(target)).into());
        }
        if std::str::from_utf8(entry.path).is_err() {
            attributes.insert("pathHex", clip(hex(entry.path)).into());
        }
        let node = self.push(Node {
            id: String::new(),
            parent: None,
            kind: Kind::Entry,
            format: "entry".into(),
            name: None,
            offset: None,
            size: 0,
            sha256: None,
            compression: None,
            decoded_size: None,
            decoded_sha256: None,
            carved: None,
            extracted_to: None,
            attributes,
        })?;

        let out = match &parts {
            Ok(parts) => self.create(node, &entry, parts),
            Err(error) => {
                self.state.diag(node, error);
                None
            }
        };
        if !is_file {
            return Ok(());
        }

        let mut writer = EntryWriter {
            budget: &mut self.state.budget,
            extractor: self.state.extractor.as_mut(),
            hasher: Sha256::new(),
            size: 0,
            kept: Some(Vec::new()),
            out,
            out_error: None,
        };
        let result = content(&mut writer);
        let EntryWriter {
            hasher,
            size,
            kept,
            out,
            out_error,
            ..
        } = writer;
        self.state.nodes[node].size = size;
        let failed = result.is_err() || out_error.is_some();
        if failed && let Some(out) = out {
            if let Some(extractor) = &mut self.state.extractor {
                extractor.discard(out);
            }
            self.state.nodes[node].extracted_to = None;
        }
        if let Some(error) = out_error {
            self.state.diag(node, &error);
        }
        if let Err(error) = result {
            self.state.diag(node, &error);
            self.state.nodes[node]
                .attributes
                .insert("declaredSize", entry.size.into());
            return if error.code.ends_walk() {
                Err(error)
            } else {
                Ok(())
            };
        }
        self.state.nodes[node].sha256 = Some(hex(&hasher.finalize()));
        if size != entry.size {
            self.state.nodes[node]
                .attributes
                .insert("declaredSize", entry.size.into());
            let message = "the content does not have the size that the metadata states";
            self.state.diag(node, &Error::malformed(message));
        }
        let mut cx = Cx {
            state: &mut *self.state,
            node,
            depth: self.depth + 1,
            data: Bytes::new(),
            path: Some(path),
            carved: false,
        };
        let result = match kept {
            Some(data) => {
                cx.data = data.into();
                cx.descend(Mode::Exact)
            }
            None => Err(Error::new(
                Code::SectionBudget,
                "the file is too large to look inside",
            )),
        };
        cx.keep(result).map(|_| ())
    }

    /// Creates the path when filesystems are extracted. Returns the file that
    /// the content goes to.
    fn create(&mut self, node: usize, entry: &Entry<'_>, parts: &[&[u8]]) -> Option<OutFile> {
        let filesystem = self.id().to_owned();
        let base = [Select::Filesystems.as_str(), filesystem.as_str()];
        let extractor = self.state.extractor.as_mut()?;
        if !extractor.wants(Select::Filesystems) {
            return None;
        }
        let mut out = None;
        let mut escaped = false;
        let made = match entry.kind {
            EntryKind::Directory => extractor.directory(&base, parts),
            _ if parts.is_empty() => Err(Error::new(Code::UnsafePath, "the path is empty")),
            EntryKind::File => extractor
                .file(&base, parts, entry.mode.unwrap_or(0o644))
                .map(|file| out.insert(file).path.clone()),
            EntryKind::Symlink => extractor
                .link(node, &base, parts, entry.target.unwrap_or_default())
                .map(|(path, outside)| {
                    escaped = outside;
                    path
                }),
            _ => {
                let message = "devices and pipes are not created";
                Err(Error::new(Code::SpecialFile, message))
            }
        };
        match made {
            Ok(path) => self.state.nodes[node].extracted_to = Some(path),
            Err(error) => self.state.diag(node, &error),
        }
        if escaped {
            let message = "the link pointed outside the filesystem";
            self.state
                .diag(node, &Error::new(Code::UnsafeLink, message));
        }
        out
    }

    /// Offers a payload for extraction. `extension` is added to the file name.
    pub fn artifact(&mut self, select: Select, extension: &str, data: &[u8]) {
        let node = &self.state.nodes[self.node];
        let label: String = node
            .name
            .iter()
            .flat_map(|name| name.chars())
            .map(|c| {
                if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .take(64)
            .collect();
        let name = if label.is_empty() {
            format!("{}.{extension}", node.id)
        } else {
            format!("{}-{label}.{extension}", node.id)
        };
        let Some(extractor) = &mut self.state.extractor else {
            return;
        };
        if !extractor.wants(select) {
            return;
        }
        let written = extractor
            .file(&[select.as_str()], &[name.as_bytes()], 0o644)
            .and_then(|mut out| match extractor.write(&mut out, data) {
                Ok(()) => Ok(out.path),
                Err(error) => {
                    extractor.discard(out);
                    Err(error)
                }
            });
        match written {
            Ok(path) => self.state.nodes[self.node].extracted_to = Some(path),
            Err(error) => self.state.diag(self.node, &error),
        }
    }
}

/// Receives the content of one file from a filesystem.
pub struct EntryWriter<'a> {
    budget: &'a mut Budget,
    extractor: Option<&'a mut Extractor>,
    hasher: Sha256,
    size: u64,
    /// The content so far, until it is too large to be inspected.
    kept: Option<Vec<u8>>,
    out: Option<OutFile>,
    out_error: Option<Error>,
}

impl EntryWriter<'_> {
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        self.budget.entries = self.budget.entries.saturating_add(data.len() as u64);
        if self.budget.entries > self.budget.limits.max_total {
            return Err(Error::new(
                Code::InputBudget,
                "too much file content was read",
            ));
        }
        self.budget.tick()?;
        self.size += data.len() as u64;
        self.hasher.update(data);
        if self.size > self.budget.limits.max_section {
            self.kept = None;
        } else if let Some(kept) = &mut self.kept {
            kept.extend_from_slice(data);
        }
        if self.out_error.is_none()
            && let (Some(out), Some(extractor)) = (&mut self.out, &mut self.extractor)
        {
            self.out_error = extractor.write(out, data).err();
        }
        Ok(())
    }

    /// Writes a hole in a sparse file.
    pub fn zeros(&mut self, mut count: u64) -> Result<()> {
        static ZEROS: [u8; 64 << 10] = [0; 64 << 10];
        while count > 0 {
            let size = count.min(ZEROS.len() as u64);
            self.write(&ZEROS[..size as usize])?;
            count -= size;
        }
        Ok(())
    }

    /// Fails when the walk has run out of time, like [`Cx::tick`].
    pub fn tick(&mut self) -> Result<()> {
        self.budget.tick()
    }

    /// Bytes written so far.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Decompresses one block, which may not exceed `cap` bytes.
    pub fn decode(&mut self, algo: Algo, input: &[u8], cap: u64) -> Result<Vec<u8>> {
        self.budget
            .decode(algo, input, cap)
            .map(|decoded| decoded.data)
    }
}

fn lossy_path(path: &[u8]) -> String {
    String::from_utf8_lossy(path).into_owned()
}
