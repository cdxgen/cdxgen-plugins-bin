//! Intel processor microcode updates, described in volume 3A of the Intel 64
//! and IA-32 Architectures Software Developer's Manual, section "Microcode
//! Update Facilities". Several updates may follow each other.

#[cfg(test)]
mod tests;

use super::util::{bcd_date, word_sum};
use romi_core::*;
use serde_json::json;

const HEADER_SIZE: u64 = 48;
/// The data and total size of an update whose header states neither.
const DEFAULT_DATA_SIZE: u32 = 2000;
const DEFAULT_TOTAL_SIZE: u32 = 2048;
const MAX_TOTAL_SIZE: u32 = 0x100_0000;
const EXTENDED_HEADER: usize = 20;
const EXTENDED_ENTRY: usize = 12;
/// Most updates in one payload, and most extended signatures of one update.
const MAX_UPDATES: usize = 4096;
const MAX_SIGNATURES: u32 = 256;

struct Header {
    revision: u32,
    date: String,
    signature: u32,
    checksum: u32,
    platforms: u32,
    data_size: u32,
    total_size: u32,
}

fn header(data: &[u8]) -> Option<Header> {
    let mut reader = Reader::new(data.get(..HEADER_SIZE as usize)?);
    let version = reader.u32_le().ok()?;
    let revision = reader.u32_le().ok()?;
    let [low, high, day, month] = reader.array::<4>().ok()?;
    let date = bcd_date(u16::from_le_bytes([low, high]), month, day)?;
    let signature = reader.u32_le().ok()?;
    let checksum = reader.u32_le().ok()?;
    let loader = reader.u32_le().ok()?;
    let platforms = reader.u32_le().ok()?;
    let data_size = reader.u32_le().ok()?;
    let total_size = reader.u32_le().ok()?;
    reader.skip(8).ok()?;
    let reserved = reader.u32_le().ok()?;
    if version != 1 || loader != 1 || reserved != 0 {
        return None;
    }
    let (data_size, total_size) = if data_size == 0 {
        (DEFAULT_DATA_SIZE, DEFAULT_TOTAL_SIZE)
    } else {
        (data_size, total_size)
    };
    let smallest = data_size.checked_add(HEADER_SIZE as u32)?;
    let sized = data_size.is_multiple_of(4)
        && total_size.is_multiple_of(1024)
        && total_size >= smallest
        && total_size <= MAX_TOTAL_SIZE;
    sized.then_some(Header {
        revision,
        date,
        signature,
        checksum,
        platforms,
        data_size,
        total_size,
    })
}

/// The updates that follow each other from the start: their number, where the
/// last one starts and where it ends.
fn chain(data: &[u8]) -> (usize, u64, u64) {
    let mut count = 0;
    let mut last = 0u64;
    let mut end = 0u64;
    while count < MAX_UPDATES {
        let Some(found) = usize::try_from(end)
            .ok()
            .and_then(|at| data.get(at..))
            .and_then(header)
        else {
            break;
        };
        last = end;
        end += u64::from(found.total_size);
        count += 1;
    }
    (count, last, end)
}

/// The family, model and stepping in the form of the microcode file names.
fn processor(signature: u32) -> String {
    let base = (signature >> 8) & 0xf;
    let extended_family = if base == 0xf {
        (signature >> 20) & 0xff
    } else {
        0
    };
    let model = (signature >> 4) & 0xf;
    let extended_model = if base == 6 || base == 0xf {
        (signature >> 16) & 0xf
    } else {
        0
    };
    format!(
        "{:02x}-{:02x}-{:02x}",
        base + extended_family,
        (extended_model << 4) | model,
        signature & 0xf
    )
}

pub(super) struct IntelMicrocode;

const MAGICS: &[Magic] = &[Magic {
    bytes: &[1, 0, 0, 0],
    offset: 0,
    align: 16,
}];

impl Parser for IntelMicrocode {
    fn format(&self) -> Format {
        Format {
            id: "intel-microcode",
            kind: Kind::Blob,
            version: 1,
            description: "Intel processor microcode updates",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let first = header(data)?;
        if u64::from(first.total_size) > data.len() as u64 {
            return None;
        }
        // Of an update that reaches past the data only the header is claimed,
        // so that it is reported and what follows it is still searched.
        let (_, last, mut end) = chain(data);
        if end > data.len() as u64 {
            end = last + HEADER_SIZE;
        }
        Some(Match::new(Confidence::Medium, Some(end)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let (count, _, end) = chain(&data);
        if count == 0 {
            return Err(Error::malformed("no microcode update header"));
        }
        if count == 1 {
            describe(cx)?;
        } else {
            cx.attr("updateCount", count);
            let mut at = 0u64;
            for _ in 0..count {
                cx.tick()?;
                let start = usize::try_from(at)
                    .map_err(|_| Error::truncated("an update lies past the data"))?;
                let Some(found) = data.get(start..).and_then(header) else {
                    break;
                };
                let size = u64::from(found.total_size).min(data.len() as u64 - at);
                let child =
                    Child::new(Kind::Blob, "intel-microcode").name(processor(found.signature));
                cx.child(child, at, size, describe)?;
                at += u64::from(found.total_size);
            }
        }
        if let Ok(from) = usize::try_from(end)
            && from < data.len()
        {
            cx.gap(from..data.len())?;
        }
        Ok(())
    }
}

/// Describes the update at the start of the data.
fn describe(cx: &mut Cx<'_>) -> Result<()> {
    let data = cx.data().clone();
    let found = header(&data).ok_or_else(|| Error::malformed("no microcode update header"))?;
    let processor = processor(found.signature);
    cx.attr("processorSignature", format!("0x{:08x}", found.signature));
    cx.attr("familyModelStepping", processor.clone());
    cx.attr("revision", format!("0x{:x}", found.revision));
    cx.attr("date", found.date.clone());
    cx.attr("platformFlags", format!("0x{:x}", found.platforms));
    cx.attr("dataSize", found.data_size);
    cx.attr("totalSize", found.total_size);
    cx.attr("checksum", format!("0x{:08x}", found.checksum));
    let Some(update) = data.get(..found.total_size as usize) else {
        return Err(Error::truncated("the update is longer than the data"));
    };
    let valid = word_sum(update) == 0;
    cx.attr("checksumValid", valid);
    if !valid {
        cx.diag(Error::new(
            Code::ChecksumMismatch,
            "the words of the update do not sum to zero",
        ));
    }
    let body = HEADER_SIZE as usize + found.data_size as usize;
    if let Some((head, table)) = update.split_at_checked(body)
        && !table.is_empty()
    {
        let signatures = extended(cx, head, table, &found);
        cx.keep(signatures)?;
    }
    let mut identity = Identity::new(
        Subject::Module,
        format!("Intel microcode {processor}"),
        if valid { 0.95 } else { 0.5 },
    );
    identity.version = Some(format!("0x{:x}", found.revision));
    identity.group = Some("Intel".to_owned());
    identity.evidence.push(Evidence {
        source: "header",
        technique: "binary-analysis",
        confidence: identity.confidence,
        value: format!(
            "signature 0x{:08x} revision 0x{:x} date {}",
            found.signature, found.revision, found.date
        ),
        offset: Some(0),
    });
    cx.identity(identity);
    Ok(())
}

/// The extended signature table behind the data. It lets one update serve
/// further processors, each with its own checksum over the header and data.
fn extended(cx: &mut Cx<'_>, body: &[u8], table: &[u8], header: &Header) -> Result<()> {
    let mut reader = Reader::new(table);
    let count = reader.u32_le()?;
    if count > MAX_SIGNATURES {
        return Err(Error::malformed("too many extended signatures"));
    }
    let size = EXTENDED_HEADER + count as usize * EXTENDED_ENTRY;
    let Some(table) = table.get(..size) else {
        return Err(Error::truncated(
            "the extended signature table is cut short",
        ));
    };
    if word_sum(table) != 0 {
        cx.diag(Error::new(
            Code::ChecksumMismatch,
            "the extended signature table does not sum to zero",
        ));
    }
    reader.seek(EXTENDED_HEADER)?;
    // The sum of the header and data without the three fields that each
    // signature replaces.
    let rest = word_sum(body)
        .wrapping_sub(header.signature)
        .wrapping_sub(header.platforms)
        .wrapping_sub(header.checksum);
    let mut signatures = Vec::new();
    let mut invalid = false;
    for _ in 0..count {
        cx.tick()?;
        let signature = reader.u32_le()?;
        let platforms = reader.u32_le()?;
        let checksum = reader.u32_le()?;
        invalid |= rest
            .wrapping_add(signature)
            .wrapping_add(platforms)
            .wrapping_add(checksum)
            != 0;
        signatures.push(json!({
            "processorSignature": format!("0x{signature:08x}"),
            "familyModelStepping": processor(signature),
            "platformFlags": format!("0x{platforms:x}"),
        }));
    }
    if invalid {
        cx.diag(Error::new(
            Code::ChecksumMismatch,
            "an extended signature checksum does not match",
        ));
    }
    cx.attr("extendedSignatures", signatures);
    Ok(())
}
