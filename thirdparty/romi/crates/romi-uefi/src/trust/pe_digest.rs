//! The Authenticode digest of a PE image, as "Calculating the PE Image Hash" in
//! the Authenticode PE signature format and appendix A of the PE/COFF
//! specification describe it.

use romi_core::{Code, Error, Reader, Result};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::ops::Range;

/// The parts of an image that the digest covers, in the order of hashing.
struct Layout {
    ranges: Vec<Range<usize>>,
}

/// Computes the digest of `pe` with `sha1`, `sha256`, `sha384` or `sha512`.
/// The checksum, the certificate table entry and the certificate table are not
/// part of it.
pub fn authenticode_digest(pe: &[u8], algorithm: &str) -> Result<Vec<u8>> {
    let layout = layout(pe)?;
    Ok(match algorithm {
        "sha1" => hash::<Sha1>(pe, &layout),
        "sha256" => hash::<Sha256>(pe, &layout),
        "sha384" => hash::<Sha384>(pe, &layout),
        "sha512" => hash::<Sha512>(pe, &layout),
        _ => {
            return Err(Error::new(
                Code::FormatUnsupported,
                format!("the digest algorithm {algorithm} is not supported"),
            ));
        }
    })
}

fn hash<D: Digest>(pe: &[u8], layout: &Layout) -> Vec<u8> {
    let mut hasher = D::new();
    for range in &layout.ranges {
        if let Some(part) = pe.get(range.clone()) {
            hasher.update(part);
        }
    }
    hasher.finalize().to_vec()
}

fn malformed(message: &'static str) -> Error {
    Error::new(Code::Malformed, message)
}

fn layout(pe: &[u8]) -> Result<Layout> {
    if !pe.starts_with(b"MZ") {
        return Err(malformed("the image has no MZ signature"));
    }
    let header = Reader::at(pe, 0x3c_u32)?.u32_le()?;
    let mut reader = Reader::at(pe, header)?;
    if reader.array::<4>()? != *b"PE\0\0" {
        return Err(malformed("the image has no PE signature"));
    }
    reader.skip(2_u32)?;
    let section_count = reader.u16_le()?;
    reader.skip(12_u32)?;
    let optional_size = usize::from(reader.u16_le()?);
    reader.skip(2_u32)?;
    let optional = reader.pos();
    let magic = reader.u16_le()?;
    let (count_at, directories_at) = match magic {
        0x10b => (92, 96),
        0x20b => (108, 112),
        _ => return Err(malformed("the optional header has an unknown magic")),
    };
    let at = |offset: usize| optional.saturating_add(offset);
    let headers = Reader::at(pe, at(60))?.u32_le()?;
    let checksum = at(64);
    let directories = Reader::at(pe, at(count_at))?.u32_le()?;
    let headers = usize::try_from(headers).unwrap_or(usize::MAX);

    // The certificate table is the fifth data directory.
    let entry = (directories > 4).then(|| at(directories_at + 4 * 8));
    let (table_offset, table_size) = match entry {
        Some(entry) => {
            let mut entry = Reader::at(pe, entry)?;
            (entry.u32_le()?, entry.u32_le()?)
        }
        None => (0, 0),
    };
    let table_start = usize::try_from(table_offset).unwrap_or(usize::MAX);
    let table_end = table_start.saturating_add(usize::try_from(table_size).unwrap_or(usize::MAX));

    let after_checksum = checksum.saturating_add(4);
    if headers > pe.len() || headers < entry.map_or(after_checksum, |e| e.saturating_add(8)) {
        return Err(malformed("the size of the headers is impossible"));
    }
    let mut ranges = match entry {
        Some(entry) => vec![
            0..checksum,
            after_checksum..entry,
            entry.saturating_add(8)..headers,
        ],
        None => vec![0..checksum, after_checksum..headers],
    };

    let mut sections = Vec::new();
    let mut table = Reader::at(pe, at(optional_size))?;
    for _ in 0..section_count {
        let section = table.take(40_u32)?;
        let mut fields = Reader::at(section, 16_u32)?;
        let size = usize::try_from(fields.u32_le()?).unwrap_or(usize::MAX);
        let start = usize::try_from(fields.u32_le()?).unwrap_or(usize::MAX);
        if size == 0 {
            continue;
        }
        let end = start.saturating_add(size);
        if end > pe.len() {
            return Err(Error::truncated(
                "a section extends past the end of the image",
            ));
        }
        sections.push(start..end);
    }
    sections.sort_by_key(|range| range.start);
    let mut hashed = headers;
    for range in sections {
        hashed = hashed.saturating_add(range.len());
        // Overlapping sections would hash the same bytes again and again.
        if hashed > pe.len().saturating_add(headers) {
            return Err(malformed("the sections overlap"));
        }
        ranges.push(range);
    }
    // Data after the sections is hashed, but not the certificate table.
    if hashed < pe.len() {
        ranges.push(hashed..table_start.clamp(hashed, pe.len()));
        ranges.push(table_end.clamp(hashed, pe.len())..pe.len());
    }
    Ok(Layout { ranges })
}
