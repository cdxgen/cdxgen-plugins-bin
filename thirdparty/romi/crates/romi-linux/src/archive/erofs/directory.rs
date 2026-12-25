//! Directory blocks: fixed records at the start and their names after them.

use romi_core::{Error, Reader, Result};

const RECORD: usize = 12;

/// The names and inode numbers of one directory block, without `.` and `..`.
pub(super) fn entries(block: &[u8]) -> Result<Vec<(&[u8], u64)>> {
    let bad = || Error::malformed("a directory block is damaged");
    let mut records = Vec::new();
    let first = usize::from(Reader::at(block, 8)?.u16_le()?);
    // The first name starts where the records end, which gives their number.
    if first < RECORD || first % RECORD != 0 || first > block.len() {
        return Err(bad());
    }
    for index in 0..first / RECORD {
        let mut r = Reader::at(block, index * RECORD)?;
        let nid = r.u64_le()?;
        records.push((usize::from(r.u16_le()?), nid));
    }
    let mut entries = Vec::new();
    for (index, &(start, nid)) in records.iter().enumerate() {
        let name = match records.get(index + 1) {
            Some(&(end, _)) => block.get(start..end).ok_or_else(bad)?,
            None => {
                // The last name ends with the block or at a NUL.
                let rest = block.get(start..).ok_or_else(bad)?;
                let length = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
                rest.get(..length).ok_or_else(bad)?
            }
        };
        if name != b"." && name != b".." {
            entries.push((name, nid));
        }
    }
    Ok(entries)
}
