//! Writing payloads to disk without trusting any name, size or link in them.
//!
//! The destination is a directory that did not exist, or was empty, before the
//! run, and everything below it is created here. Files and directories are
//! written first and links last, so nothing can be written through a link.

use crate::diag::{Code, Error, Result};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Groups of payloads that extraction can write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Select {
    /// Executables from firmware volumes and similar containers.
    Modules,
    Filesystems,
    Sboms,
}

impl Select {
    pub const ALL: [Select; 3] = [Select::Modules, Select::Filesystems, Select::Sboms];

    pub fn as_str(self) -> &'static str {
        match self {
            Select::Modules => "modules",
            Select::Filesystems => "filesystems",
            Select::Sboms => "sboms",
        }
    }
}

/// Splits a path from an image into components. Leading slashes and `.` are
/// dropped. A `..` or a NUL is refused.
pub(crate) fn components(path: &[u8]) -> Result<Vec<&[u8]>> {
    let mut parts = Vec::new();
    for part in path.split(|byte| *byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." => return Err(Error::new(Code::UnsafePath, "the path contains `..`")),
            part if part.contains(&0) => {
                return Err(Error::new(Code::UnsafePath, "the path contains a NUL byte"));
            }
            part => parts.push(part),
        }
    }
    Ok(parts)
}

/// A name that is valid on this system and stays in its directory.
fn os_name(part: &[u8]) -> Result<String> {
    let name = String::from_utf8(part.to_vec())
        .map_err(|_| Error::new(Code::ExtractFailed, "the name is not UTF-8"))?;
    if cfg!(windows) {
        let stem = name
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_uppercase();
        let device = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.chars().count() == 4);
        let odd = name.contains(['\\', ':', '<', '>', '"', '|', '?', '*'])
            || name.contains(|c: char| c < ' ')
            || name.ends_with(['.', ' ']);
        if device || odd {
            return Err(Error::new(
                Code::ExtractFailed,
                "the name is not valid on Windows",
            ));
        }
    }
    Ok(name)
}

/// Rewrites a link target so that following it cannot leave the filesystem:
/// absolute targets become relative, and `..` stops at the top, as it does for
/// a process whose root is the filesystem. Leading `..` components are counted
/// from the link's own directory, which is never a link.
fn confine(link: &[&[u8]], target: &[u8]) -> (Vec<u8>, bool) {
    let absolute = target.starts_with(b"/");
    let parent = &link[..link.len().saturating_sub(1)];
    let mut path: Vec<&[u8]> = if absolute {
        Vec::new()
    } else {
        parent.to_vec()
    };
    let mut escaped = false;
    for part in target.split(|byte| *byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." => escaped |= path.pop().is_none(),
            part => path.push(part),
        }
    }
    let common = parent.iter().zip(&path).take_while(|(a, b)| a == b).count();
    let mut parts = vec![&b".."[..]; parent.len() - common];
    parts.extend(&path[common..]);
    let result = if parts.is_empty() {
        b".".to_vec()
    } else {
        parts.join(&b'/')
    };
    (result, escaped)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Made {
    Dir,
    Other,
}

/// The destination of `romi extract`.
#[derive(Debug)]
pub struct Extractor {
    root: PathBuf,
    select: Vec<Select>,
    left: u64,
    made: BTreeMap<String, Made>,
    links: Vec<(usize, String, Vec<u8>)>,
}

impl Extractor {
    /// Creates `root`, which must not exist or be an empty directory.
    pub fn create(root: &Path, select: &[Select], max_bytes: u64) -> io::Result<Self> {
        match fs::create_dir(root) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if !fs::symlink_metadata(root)?.is_dir() || fs::read_dir(root)?.next().is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "the destination exists and is not an empty directory",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
        Ok(Self {
            root: root.to_owned(),
            select: select.to_vec(),
            left: max_bytes,
            made: BTreeMap::new(),
            links: Vec::new(),
        })
    }

    pub(crate) fn wants(&self, select: Select) -> bool {
        self.select.contains(&select)
    }

    fn dir(&mut self, parts: &[String]) -> Result<()> {
        let mut path = String::new();
        for part in parts {
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(part);
            match self.made.get(&path) {
                Some(Made::Dir) => continue,
                Some(Made::Other) => {
                    return Err(Error::new(
                        Code::DuplicateEntry,
                        "a parent is not a directory",
                    ));
                }
                None => {}
            }
            let full = self.root.join(&path);
            match fs::create_dir(&full) {
                Ok(()) => {}
                // Two names that differ only in case on some systems. Links do
                // not exist yet, so a directory here is a real directory.
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    if !fs::symlink_metadata(&full).is_ok_and(|meta| meta.is_dir()) {
                        return Err(Error::new(Code::DuplicateEntry, "the path already exists"));
                    }
                }
                Err(error) => return Err(io_error(&error)),
            }
            self.made.insert(path.clone(), Made::Dir);
        }
        Ok(())
    }

    fn place(&mut self, base: &[&str], path: &[&[u8]]) -> Result<(Vec<String>, String)> {
        let mut parts: Vec<String> = base.iter().map(|part| (*part).to_owned()).collect();
        for part in path {
            parts.push(os_name(part)?);
        }
        let full = parts.join("/");
        Ok((parts, full))
    }

    pub(crate) fn directory(&mut self, base: &[&str], path: &[&[u8]]) -> Result<String> {
        let (parts, full) = self.place(base, path)?;
        self.dir(&parts)?;
        Ok(full)
    }

    pub(crate) fn file(&mut self, base: &[&str], path: &[&[u8]], mode: u32) -> Result<OutFile> {
        let (parts, full) = self.place(base, path)?;
        self.dir(&parts[..parts.len() - 1])?;
        if self.made.contains_key(&full) {
            return Err(Error::new(Code::DuplicateEntry, "the path already exists"));
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // The owner can always read the file. Set-id bits are dropped.
            options.mode((mode & 0o755) | 0o600);
        }
        #[cfg(not(unix))]
        let _ = mode;
        let file = options
            .open(self.root.join(&full))
            .map_err(|error| match error.kind() {
                io::ErrorKind::AlreadyExists => {
                    Error::new(Code::DuplicateEntry, "the path already exists")
                }
                _ => io_error(&error),
            })?;
        self.made.insert(full.clone(), Made::Other);
        Ok(OutFile { file, path: full })
    }

    pub(crate) fn write(&mut self, out: &mut OutFile, data: &[u8]) -> Result<()> {
        self.left = self.left.checked_sub(data.len() as u64).ok_or_else(|| {
            Error::new(
                Code::ExtractBudget,
                "extraction wrote as many bytes as allowed",
            )
        })?;
        out.file.write_all(data).map_err(|error| io_error(&error))
    }

    /// Removes a file whose content turned out to be unreadable.
    pub(crate) fn discard(&mut self, out: OutFile) {
        let OutFile { file, path } = out;
        drop(file);
        let _ = fs::remove_file(self.root.join(&path));
        self.made.remove(&path);
    }

    /// Remembers a link for [`Extractor::finish`]. Returns the path and true
    /// when the target pointed outside the filesystem.
    pub(crate) fn link(
        &mut self,
        node: usize,
        base: &[&str],
        path: &[&[u8]],
        target: &[u8],
    ) -> Result<(String, bool)> {
        let (parts, full) = self.place(base, path)?;
        self.dir(&parts[..parts.len() - 1])?;
        if self.made.contains_key(&full) {
            return Err(Error::new(Code::DuplicateEntry, "the path already exists"));
        }
        let (target, escaped) = confine(path, target);
        self.made.insert(full.clone(), Made::Other);
        self.links.push((node, full.clone(), target));
        Ok((full, escaped))
    }

    /// Creates the links. Returns the nodes whose link could not be created.
    pub(crate) fn finish(&mut self) -> Vec<(usize, Error)> {
        let mut failures = Vec::new();
        for (node, path, target) in std::mem::take(&mut self.links) {
            if let Err(error) = symlink(&target, &self.root.join(path)) {
                failures.push((node, error));
            }
        }
        failures
    }
}

#[derive(Debug)]
pub(crate) struct OutFile {
    file: File,
    pub(crate) path: String,
}

#[cfg(unix)]
fn symlink(target: &[u8], path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(target), path)
        .map_err(|error| io_error(&error))
}

#[cfg(not(unix))]
fn symlink(_target: &[u8], _path: &Path) -> Result<()> {
    Err(Error::new(
        Code::ExtractFailed,
        "links are not created on this system",
    ))
}

fn io_error(error: &io::Error) -> Error {
    // Only the kind, because the text can differ between systems.
    Error::new(Code::ExtractFailed, format!("{:?}", error.kind()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn confined(link: &str, target: &str) -> (String, bool) {
        let link = components(link.as_bytes()).unwrap();
        let (target, escaped) = confine(&link, target.as_bytes());
        (String::from_utf8(target).unwrap(), escaped)
    }

    #[test]
    fn links_stay_inside() {
        assert_eq!(confined("bin/sh", "busybox"), ("busybox".into(), false));
        assert_eq!(
            confined("bin/sh", "/bin/busybox"),
            ("busybox".into(), false)
        );
        assert_eq!(
            confined("usr/bin/sh", "/bin/busybox"),
            ("../../bin/busybox".into(), false)
        );
        assert_eq!(
            confined("a/b", "../../../etc/passwd"),
            ("../etc/passwd".into(), true)
        );
        assert_eq!(confined("a", "/"), (".".into(), false));
        // `c` could itself be a link, so no `..` may follow it.
        assert_eq!(confined("a/b", "c/../../d"), ("../d".into(), false));
    }

    #[test]
    fn unsafe_paths_are_refused() {
        assert!(components(b"../etc/passwd").is_err());
        assert!(components(b"a/../../b").is_err());
        assert!(components(b"a\0b").is_err());
        assert_eq!(
            components(b"/./etc//passwd").unwrap(),
            [&b"etc"[..], b"passwd"]
        );
    }
}
