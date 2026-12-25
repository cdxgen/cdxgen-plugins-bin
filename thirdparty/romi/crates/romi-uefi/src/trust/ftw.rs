//! The fault tolerant write area that follows an EDK II variable store: the
//! working block (`SystemNvDataGuid.h`) and the spare area where a block is
//! kept while it is written again.

use crate::trust::guid::Guid;
use crate::trust::variable_store;
use romi_core::{Child, Code, Cx, Error, Kind, Reader, Result};

/// `gEdkiiWorkingBlockSignatureGuid`.
const WORKING_BLOCK: Guid = Guid::new(
    0x9e58292b,
    0x7c68,
    0x497d,
    [0xa0, 0xce, 0x65, 0x00, 0xfd, 0x9f, 0x1b, 0x95],
);
/// Older firmware used `gEfiSystemNvDataFvGuid` as the signature.
const OLD_WORKING_BLOCK: Guid = Guid::new(
    0xfff12b8d,
    0x7696,
    0x4c8b,
    [0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50],
);
/// `sizeof (EFI_FAULT_TOLERANT_WORKING_BLOCK_HEADER)`.
const HEADER: usize = 32;

/// Describes what follows the variable store, which ends at `end`.
pub(crate) fn describe(cx: &mut Cx<'_>, end: usize) -> Result<()> {
    let data = cx.data().clone();
    let Some(start) = find(cx, &data, end)? else {
        return cx.gap(end..data.len());
    };
    cx.gap(end..start)?;
    let block = data.get(start..).unwrap_or_default();
    let mut reader = Reader::at(block, 16_u32)?;
    let crc = reader.u32_le()?;
    let flags = reader.u8()?;
    reader.skip(3_u32)?;
    let queue = reader.u64_le()?;
    let size = usize::try_from(queue)
        .ok()
        .and_then(|queue| queue.checked_add(HEADER))
        .filter(|size| *size <= block.len());
    let child = Child::new(Kind::Region, "ftw-working-block");
    let length = size.unwrap_or(block.len());
    cx.child(child, start as u64, length as u64, |cx| {
        // The bits are cleared to set them, as flash allows.
        cx.attr("valid", flags & 0x01 == 0);
        cx.attr("invalidated", flags & 0x02 == 0);
        cx.attr("writeQueueSize", queue);
        cx.attr("crc32", format!("0x{crc:08x}"));
        let stored_matches = checksum(cx.data()) == Some(crc);
        cx.attr("crc32Matches", stored_matches);
        if !stored_matches {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "the checksum of the working block header does not match",
            ));
        }
        if size.is_none() {
            cx.diag(Error::truncated("the write queue extends past the data"));
        }
        Ok(())
    })?;
    spare(cx, &data, start.saturating_add(length))
}

/// The CRC-32 of the header with its checksum and state bytes erased.
fn checksum(block: &[u8]) -> Option<u32> {
    let mut header = [0; HEADER];
    header.copy_from_slice(block.get(..HEADER)?);
    for byte in header.get_mut(16..24)? {
        *byte = 0xff;
    }
    Some(crc32(&header))
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = crc >> 1 ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// Finds the working block, which starts at a multiple of eight bytes.
fn find(cx: &mut Cx<'_>, data: &[u8], from: usize) -> Result<Option<usize>> {
    let mut offset = from.checked_next_multiple_of(8).unwrap_or(usize::MAX);
    while let Some(found) = data.get(offset..).and_then(|rest| rest.get(..HEADER)) {
        let signature = found.get(..16).unwrap_or_default();
        if signature == WORKING_BLOCK.0 || signature == OLD_WORKING_BLOCK.0 {
            return Ok(Some(offset));
        }
        cx.tick()?;
        offset = offset.saturating_add(8);
    }
    Ok(None)
}

/// The rest of the volume is the spare area when it is erased or holds a copy
/// of a volume or store.
fn spare(cx: &mut Cx<'_>, data: &[u8], start: usize) -> Result<()> {
    let rest = data.get(start..).unwrap_or_default();
    if rest.is_empty() {
        return Ok(());
    }
    let erased = rest.iter().all(|byte| *byte == 0xff);
    // A volume header has `_FVH` at offset 40.
    let copy = variable_store::is_store(rest) || rest.get(40..44) == Some(b"_FVH".as_slice());
    if !erased && !copy {
        return cx.gap(start..data.len());
    }
    let child = Child::new(Kind::Region, "ftw-spare");
    cx.child(child, start as u64, rest.len() as u64, |cx| {
        cx.attr("erased", erased);
        Ok(())
    })
}
