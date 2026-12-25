//! The extended records of PAX: lines of the form `length name=value`.

use romi_core::{Error, Result};

/// Largest block of records, or long name.
pub(super) const MAX_EXTENSION: u64 = 1 << 20;
/// Largest text of the global records. Each entry gets a copy of it.
pub(super) const MAX_GLOBAL_TEXT: usize = 8192;

/// The records that change how an entry is read.
#[derive(Default, Clone)]
pub(super) struct Records {
    pub path: Option<Vec<u8>>,
    pub link: Option<Vec<u8>>,
    pub size: Option<u64>,
    pub uid: Option<u64>,
    pub gid: Option<u64>,
    pub capability: Option<Vec<u8>>,
    pub sparse_major: Option<u64>,
    pub sparse_minor: Option<u64>,
    pub sparse_name: Option<Vec<u8>>,
    pub sparse_size: Option<u64>,
    /// Sparse records of the versions 0.0 and 0.1.
    pub sparse_old: bool,
}

fn decimal(value: &[u8]) -> Result<u64> {
    std::str::from_utf8(value)
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| Error::malformed("an extended record is not a number"))
}

impl Records {
    /// Bytes held by the records that are copied to every later entry when
    /// they are global.
    pub fn text_length(&self) -> usize {
        [&self.path, &self.link, &self.capability, &self.sparse_name]
            .into_iter()
            .flatten()
            .map(Vec::len)
            .sum()
    }

    /// Adds the records of `data`, which replace earlier values.
    pub fn read(&mut self, mut data: &[u8]) -> Result<()> {
        let bad = || Error::malformed("an extended record is damaged");
        while !data.is_empty() && data.first() != Some(&0) {
            let space = data.iter().position(|b| *b == b' ').ok_or_else(bad)?;
            let length =
                usize::try_from(decimal(data.get(..space).ok_or_else(bad)?)?).map_err(|_| bad())?;
            // The length counts the whole record with its newline.
            let record = data.get(space + 1..length).ok_or_else(bad)?;
            let record = record.strip_suffix(b"\n").ok_or_else(bad)?;
            data = data.get(length..).ok_or_else(bad)?;
            let equals = record.iter().position(|b| *b == b'=').ok_or_else(bad)?;
            let value = record.get(equals + 1..).ok_or_else(bad)?;
            match record.get(..equals).ok_or_else(bad)? {
                b"path" => self.path = Some(value.to_vec()),
                b"linkpath" => self.link = Some(value.to_vec()),
                b"size" => self.size = Some(decimal(value)?),
                b"uid" => self.uid = Some(decimal(value)?),
                b"gid" => self.gid = Some(decimal(value)?),
                b"SCHILY.xattr.security.capability" => self.capability = Some(value.to_vec()),
                b"GNU.sparse.major" => self.sparse_major = Some(decimal(value)?),
                b"GNU.sparse.minor" => self.sparse_minor = Some(decimal(value)?),
                b"GNU.sparse.name" => self.sparse_name = Some(value.to_vec()),
                b"GNU.sparse.realsize" => self.sparse_size = Some(decimal(value)?),
                b"GNU.sparse.map" | b"GNU.sparse.numblocks" | b"GNU.sparse.offset" => {
                    self.sparse_old = true;
                }
                _ => {}
            }
        }
        Ok(())
    }
}
