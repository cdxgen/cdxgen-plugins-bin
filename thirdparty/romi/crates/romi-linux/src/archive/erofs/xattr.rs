//! The `security.capability` extended attribute, inline or shared.

use super::inode::Inode;
use super::superblock::Superblock;
use romi_core::{Error, Reader, Result};

/// The name index of the `security.` namespace.
const SECURITY: u8 = 6;

/// One record: its whole size, and the value when it is the capability.
fn record(data: &[u8], at: u64) -> Result<(u64, Option<Vec<u8>>)> {
    let mut r = Reader::at(data, usize::try_from(at).unwrap_or(usize::MAX))?;
    let name_length = r.u8()?;
    let index = r.u8()?;
    let value_length = r.u16_le()?;
    let name = r.take(name_length)?;
    let value = r.take(value_length)?;
    let size = (4 + u64::from(name_length) + u64::from(value_length)).next_multiple_of(4);
    // Only the first 64 bytes of a capability are reported.
    let found = (index == SECURITY && name == b"capability")
        .then(|| value.iter().take(64).copied().collect());
    Ok((size, found))
}

pub(super) fn capability(
    data: &[u8],
    superblock: &Superblock,
    inode: &Inode,
) -> Result<Option<Vec<u8>>> {
    if inode.xattr_size == 0 {
        return Ok(None);
    }
    let start = inode.xattr_position();
    let end = inode.end();
    let mut r = Reader::at(data, usize::try_from(start).unwrap_or(usize::MAX))?;
    r.skip(4)?; // Name filter.
    let shared = u64::from(r.u8()?);
    r.skip(7)?;
    let inline = start + 12 + shared * 4;
    if inline > end {
        return Err(Error::malformed("the attributes of an inode are damaged"));
    }
    let area = u64::from(superblock.xattr_block) << superblock.block_bits;
    for _ in 0..shared {
        let id = u64::from(r.u32_le()?);
        if let (_, Some(value)) = record(data, area.saturating_add(id * 4))? {
            return Ok(Some(value));
        }
    }
    let mut at = inline;
    while at + 4 <= end {
        let (size, found) = record(data, at)?;
        if found.is_some() {
            return Ok(found);
        }
        at = at.saturating_add(size);
    }
    Ok(None)
}
