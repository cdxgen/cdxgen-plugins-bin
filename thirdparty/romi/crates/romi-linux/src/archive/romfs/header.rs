//! The volume header and the header of each file.

use romi_core::{Error, Reader, Result, lossy};

pub(super) const MAGIC: &[u8; 8] = b"-rom1fs-";
/// The volume checksum covers at most this many bytes.
const CHECKED: u64 = 512;
/// Longest name.
const MAX_NAME: usize = 4096;

pub(super) struct Volume {
    pub size: u64,
    pub name: String,
    pub checksum_matches: bool,
    /// Position of the first file header.
    pub first: u64,
}

/// The name that starts at `offset`, and the position after its padding.
fn name(data: &[u8], offset: u64) -> Result<(&[u8], u64)> {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let mut r = Reader::at(data, start)?;
    let rest = r.rest();
    let length = rest
        .iter()
        .take(MAX_NAME)
        .position(|b| *b == 0)
        .ok_or_else(|| Error::malformed("a name is not terminated"))?;
    let end = offset + (length as u64 + 1).next_multiple_of(16);
    Ok((rest.get(..length).unwrap_or_default(), end))
}

/// The words of `data` as a sum, which is zero for a correct checksum.
fn sum(data: &[u8]) -> u32 {
    data.as_chunks::<4>()
        .0
        .iter()
        .fold(0, |sum, word| sum.wrapping_add(u32::from_be_bytes(*word)))
}

impl Volume {
    pub fn read(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        if r.array()? != *MAGIC {
            return Err(Error::malformed("no RomFS magic"));
        }
        let size = u64::from(r.u32_be()?);
        let (label, first) = name(data, 16)?;
        if size < first {
            return Err(Error::malformed("the size is too small"));
        }
        let checked = usize::try_from(size.min(CHECKED)).unwrap_or(0);
        Ok(Self {
            size,
            name: lossy(label),
            checksum_matches: data.get(..checked).is_some_and(|data| sum(data) == 0),
            first,
        })
    }
}

/// The type in the low bits of the next pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FileType {
    HardLink,
    Directory,
    File,
    Symlink,
    BlockDevice,
    CharDevice,
    Socket,
    Fifo,
}

pub(super) struct FileHeader {
    /// Position of the next header of the directory, zero for none.
    pub next: u64,
    pub file_type: FileType,
    pub executable: bool,
    /// First header of a directory, target of a link or device number.
    pub special: u32,
    pub size: u32,
    pub name: Vec<u8>,
    /// Position of the data.
    pub data: u64,
    pub checksum_matches: bool,
}

impl FileHeader {
    pub fn read(data: &[u8], offset: u64) -> Result<Self> {
        let mut r = Reader::at(data, usize::try_from(offset).unwrap_or(usize::MAX))?;
        let next = r.u32_be()?;
        let special = r.u32_be()?;
        let size = r.u32_be()?;
        r.u32_be()?;
        let (name, end) = name(data, offset.saturating_add(16))?;
        let file_type = match next & 7 {
            0 => FileType::HardLink,
            1 => FileType::Directory,
            2 => FileType::File,
            3 => FileType::Symlink,
            4 => FileType::BlockDevice,
            5 => FileType::CharDevice,
            6 => FileType::Socket,
            _ => FileType::Fifo,
        };
        let covered = usize::try_from(offset)
            .ok()
            .zip(usize::try_from(end).ok())
            .and_then(|(start, end)| data.get(start..end));
        Ok(Self {
            next: u64::from(next & !15),
            file_type,
            executable: next & 8 != 0,
            special,
            size,
            name: name.to_vec(),
            data: end,
            checksum_matches: covered.is_some_and(|covered| sum(covered) == 0),
        })
    }
}
