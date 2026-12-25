//! AMI's NVAR variable store. AMI publishes no specification; the layout
//! follows the NVRAM parsers of UEFITool (BSD-2-Clause) and fiano
//! (BSD-3-Clause).
//!
//! Entries follow each other from the start. The GUIDs that entries name by
//! index are stored in reverse order at the end. An update appends an entry and
//! sets the older one's `next` to the distance to it. Such a data-only entry
//! takes its name and GUID from the older one.

use crate::trust::variables;
use romi_core::{
    Child, Confidence, Cx, Error, Guid, Kind, Match, Mode, Reader, Result, lossy, utf16le,
};
use std::collections::BTreeMap;

pub(crate) const SIGNATURE: &[u8] = b"NVAR";
const HEADER: usize = 10;
/// A `next` of erased flash means that there is no newer entry.
const NO_NEXT: u32 = 0x00ff_ffff;

const RUNTIME: u8 = 0x01;
const ASCII_NAME: u8 = 0x02;
const LOCAL_GUID: u8 = 0x04;
const DATA_ONLY: u8 = 0x08;
const EXTENDED_HEADER: u8 = 0x10;
const HARDWARE_ERROR: u8 = 0x20;
const AUTHENTICATED_WRITE: u8 = 0x40;
const VALID: u8 = 0x80;
/// The extended header ends with a checksum.
const EXTENDED_CHECKSUM: u8 = 0x01;

struct Entry {
    size: usize,
    next: u32,
    attributes: u8,
}

fn entry(data: &[u8]) -> Option<Entry> {
    let mut reader = Reader::new(data);
    if reader.take(4_u32).ok()? != SIGNATURE {
        return None;
    }
    let size = usize::from(reader.u16_le().ok()?);
    let next = reader.u24_le().ok()?;
    let attributes = reader.u8().ok()?;
    (size >= HEADER).then_some(Entry {
        size,
        next,
        attributes,
    })
}

pub(crate) fn probe(data: &[u8]) -> Option<Match> {
    let first = entry(data)?;
    let fits = first.size <= data.len();
    let next = first.next == NO_NEXT
        || usize::try_from(first.next).is_ok_and(|next| next >= first.size && next < data.len());
    (fits && next).then(|| Match::new(Confidence::Medium, None))
}

#[derive(Clone)]
struct Identity {
    name: String,
    vendor: Guid,
}

#[derive(Default)]
struct Store {
    /// GUIDs at the end of the store that entries have named.
    guids: usize,
    /// Which identity the entry at an offset takes over.
    links: BTreeMap<usize, Identity>,
    count: u64,
}

pub(crate) fn parse(cx: &mut Cx<'_>) -> Result<()> {
    let data = cx.data().clone();
    cx.attr("storeType", "ami-nvar");
    let mut store = Store::default();
    let mut offset = 0;
    loop {
        cx.tick()?;
        let limit = data.len().saturating_sub(store.guids.saturating_mul(16));
        let rest = data.get(offset..limit).unwrap_or_default();
        let Some(found) = entry(rest) else {
            break;
        };
        let Some(bytes) = rest.get(..found.size) else {
            cx.diag(Error::truncated(
                "an entry extends past the end of the store",
            ));
            break;
        };
        store.open(cx, &data, offset, bytes, &found)?;
        offset = offset.saturating_add(found.size);
    }
    cx.attr("variableCount", store.count);
    cx.attr("guidCount", store.guids);
    // GUIDs that only invalid entries name are not counted, so bytes before
    // the GUID store that are not erased are shown, not judged.
    let end = data.len().saturating_sub(store.guids.saturating_mul(16));
    let free = data.get(offset..end).unwrap_or_default();
    if free.iter().any(|byte| *byte != 0xff) {
        cx.gap(offset..end)?;
    }
    Ok(())
}

/// What one entry holds.
struct Parsed {
    identity: Option<Identity>,
    state: &'static str,
    /// Range of the content in the entry.
    content: std::ops::Range<usize>,
    checksum: Option<bool>,
}

impl Store {
    fn open(
        &mut self,
        cx: &mut Cx<'_>,
        data: &[u8],
        offset: usize,
        bytes: &[u8],
        found: &Entry,
    ) -> Result<()> {
        let parsed = self.read(data, offset, bytes, found);
        let name = parsed
            .as_ref()
            .ok()
            .and_then(|parsed| parsed.identity.as_ref())
            .map(|identity| identity.name.clone())
            .unwrap_or_default();
        let child = Child::new(Kind::Variable, "uefi-variable").name(name);
        self.count += 1;
        cx.child(child, offset as u64, bytes.len() as u64, |cx| {
            cx.attr("nvarAttributes", format!("0x{:02x}", found.attributes));
            cx.attr("attributeNames", attribute_names(found.attributes));
            describe(cx, parsed?)
        })
    }

    fn read(&mut self, data: &[u8], offset: usize, bytes: &[u8], found: &Entry) -> Result<Parsed> {
        let attributes = found.attributes;
        if attributes & VALID == 0 {
            return Ok(Parsed {
                identity: None,
                state: "invalid",
                content: HEADER..bytes.len(),
                checksum: None,
            });
        }
        let (body, checksum) = extended_header(bytes, attributes)?;
        let mut reader = Reader::at(body, HEADER)?;
        let identity = if attributes & DATA_ONLY != 0 {
            self.links.remove(&offset)
        } else {
            let vendor = if attributes & LOCAL_GUID != 0 {
                Guid(reader.array()?)
            } else {
                let index = usize::from(reader.u8()?);
                self.indexed_guid(data, offset.saturating_add(bytes.len()), index)?
            };
            let name = read_name(&mut reader, attributes)?;
            Some(Identity { name, vendor })
        };
        let superseded = found.next != NO_NEXT;
        if superseded && let Some(identity) = &identity {
            let next = usize::try_from(found.next).unwrap_or(usize::MAX);
            let target = offset.saturating_add(next);
            self.links.insert(target, identity.clone());
        }
        let state = match (&identity, superseded) {
            (None, _) => "invalid-link",
            (_, true) => "superseded",
            _ => "added",
        };
        Ok(Parsed {
            identity,
            state,
            content: reader.pos()..body.len(),
            checksum,
        })
    }

    /// The GUID with this index, counted back from the end of the store.
    fn indexed_guid(&mut self, data: &[u8], used: usize, index: usize) -> Result<Guid> {
        let start = (index + 1)
            .checked_mul(16)
            .and_then(|size| data.len().checked_sub(size))
            .filter(|start| *start >= used)
            .ok_or_else(|| Error::malformed("a GUID index points into the entries"))?;
        self.guids = self.guids.max(index + 1);
        Reader::at(data, start)?.array().map(Guid)
    }
}

/// The entry without its extended header, and whether the checksum holds.
fn extended_header(bytes: &[u8], attributes: u8) -> Result<(&[u8], Option<bool>)> {
    if attributes & EXTENDED_HEADER == 0 {
        return Ok((bytes, None));
    }
    let too_small = || Error::malformed("the extended header has an impossible size");
    let size_at = bytes.len().checked_sub(2).ok_or_else(too_small)?;
    let size = usize::from(Reader::at(bytes, size_at)?.u16_le()?);
    let start = bytes
        .len()
        .checked_sub(size)
        .filter(|start| *start >= HEADER && size >= 3)
        .ok_or_else(too_small)?;
    let body = bytes.get(..start).ok_or_else(too_small)?;
    let flags = Reader::at(bytes, start)?.u8()?;
    let checksum = (flags & EXTENDED_CHECKSUM != 0).then(|| {
        // The signature and `next` are not covered, so that linking an entry
        // does not change the sum.
        let covered = bytes.iter().enumerate().skip(4);
        let sum = covered
            .filter(|(index, _)| !(6..9).contains(index))
            .fold(0_u8, |sum, (_, byte)| sum.wrapping_add(*byte));
        sum == 0
    });
    Ok((body, checksum))
}

fn read_name(reader: &mut Reader<'_>, attributes: u8) -> Result<String> {
    let cut = || Error::malformed("the name of an entry is not terminated");
    let mut rest = reader.clone();
    let rest = rest.rest();
    if attributes & ASCII_NAME != 0 {
        let end = rest.iter().position(|byte| *byte == 0).ok_or_else(cut)?;
        Ok(lossy(reader.take(end + 1)?))
    } else {
        let units = rest.as_chunks::<2>().0;
        let end = units
            .iter()
            .position(|unit| *unit == [0, 0])
            .ok_or_else(cut)?;
        Ok(utf16le(reader.take(end * 2 + 2)?))
    }
}

fn describe(cx: &mut Cx<'_>, parsed: Parsed) -> Result<()> {
    cx.attr("state", parsed.state);
    if let Some(matches) = parsed.checksum {
        cx.attr("checksumValid", matches);
        if !matches {
            cx.diag(Error::new(
                romi_core::Code::ChecksumMismatch,
                "the checksum of an entry does not match",
            ));
        }
    }
    let database = parsed.identity.as_ref().is_some_and(|identity| {
        cx.attr("vendorGuid", identity.vendor.to_string());
        variables::is_signature_database(&identity.name, identity.vendor)
    });
    let content = parsed.content;
    let (offset, size) = (content.start, content.len());
    variables::describe_data(cx, offset, size, database, parsed.state != "added")?;
    // AMI keeps the default variables in a store inside a variable.
    let data = cx.data().clone();
    if data.get(content).is_some_and(|c| c.starts_with(SIGNATURE)) {
        let child = Child::new(Kind::Region, "uefi-variables");
        cx.child(child, offset as u64, size as u64, |cx| {
            cx.descend(Mode::As("uefi-variables"))
        })?;
    }
    Ok(())
}

fn attribute_names(attributes: u8) -> Vec<&'static str> {
    [
        (RUNTIME, "runtime"),
        (ASCII_NAME, "asciiName"),
        (LOCAL_GUID, "guid"),
        (DATA_ONLY, "dataOnly"),
        (EXTENDED_HEADER, "extendedHeader"),
        (HARDWARE_ERROR, "hardwareErrorRecord"),
        (AUTHENTICATED_WRITE, "authenticatedWrite"),
        (VALID, "valid"),
    ]
    .iter()
    .filter(|(bit, _)| attributes & bit != 0)
    .map(|(_, name)| *name)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every entry that inherits a name holds a copy of it, so the name is
    // bounded where it is read.
    #[test]
    fn a_long_name_is_bounded_when_it_is_read() {
        let ascii = [vec![b'N'; 60_000], vec![0]].concat();
        let wide = [b"N\0".repeat(30_000), vec![0, 0]].concat();
        for (attributes, stored) in [(ASCII_NAME, ascii), (0, wide)] {
            let name = read_name(&mut Reader::new(&stored), attributes).unwrap();
            // 4096 bytes and the three of the ellipsis.
            assert_eq!(name.len(), 4099);
            assert!(name.capacity() < 8192);
        }
    }
}
