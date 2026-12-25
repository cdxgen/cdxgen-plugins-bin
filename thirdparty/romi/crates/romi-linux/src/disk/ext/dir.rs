//! Directory entries ("Directory Entries" in the documentation). Hashed
//! directories hide their index in entries with inode zero, so reading every
//! block as a linear directory finds all names.

use crate::disk::bytes::{u16_at, u32_at};
use romi_core::{Error, Result};

const HEADER: usize = 8;

/// Calls `found` with the inode and name of every entry in `area`.
pub(super) fn entries(area: &[u8], typed: bool, found: &mut dyn FnMut(u32, &[u8])) -> Result<()> {
    let mut at = 0;
    while let Some(rest) = area.get(at..).filter(|rest| rest.len() >= HEADER) {
        let inode = u32_at(rest, 0)?;
        let mut length = usize::from(u16_at(rest, 4)?);
        // A 64 KiB block cannot write its own size as a record length.
        if area.len() >= 1 << 16 && (length == 0 || length == 0xffff) {
            length = rest.len();
        }
        if length < HEADER || length % 4 != 0 || length > rest.len() {
            return Err(Error::malformed(
                "a directory entry has an impossible length",
            ));
        }
        let mut name_length = usize::from(u16_at(rest, 6)?);
        if typed {
            name_length &= 0xff;
        }
        if inode != 0 {
            let name = rest
                .get(HEADER..HEADER + name_length)
                .filter(|_| HEADER + name_length <= length)
                .ok_or_else(|| Error::malformed("a directory name is out of place"))?;
            found(inode, name);
        }
        at += length;
    }
    Ok(())
}
