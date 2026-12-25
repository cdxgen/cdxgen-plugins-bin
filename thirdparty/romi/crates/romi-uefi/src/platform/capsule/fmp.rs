//! `EFI_FIRMWARE_MANAGEMENT_CAPSULE_HEADER`: embedded drivers followed by
//! payload items, found through a list of offsets.

use super::payload;
use romi_core::*;

/// Most drivers and payloads listed. Real capsules have a handful.
const MAX_ITEMS: usize = 256;

pub(super) fn parse(cx: &mut Cx<'_>, body: &Bytes, base: u64) -> Result<()> {
    let mut reader = Reader::new(body);
    let version = reader.u32_le()?;
    let drivers = reader.u16_le()?;
    let payloads = reader.u16_le()?;
    cx.attr("fmpVersion", version);
    cx.attr("embeddedDriverCount", drivers);
    cx.attr("payloadItemCount", payloads);
    if version != 1 {
        return Err(Error::new(
            Code::FormatUnsupported,
            format!("FMP capsule header version {version} is not supported"),
        ));
    }
    let count = usize::from(drivers) + usize::from(payloads);
    if count > MAX_ITEMS {
        return Err(Error::malformed("the capsule lists too many items"));
    }
    let mut offsets = Vec::with_capacity(count);
    for index in 0..count {
        cx.tick()?;
        offsets.push((index, reader.u64_le()?));
    }
    let table_end = reader.pos() as u64;
    offsets.sort_by_key(|(_, offset)| *offset);
    for (position, &(index, offset)) in offsets.iter().enumerate() {
        cx.tick()?;
        let next = offsets
            .get(position + 1)
            .map_or(body.len() as u64, |(_, next)| *next);
        if offset < table_end || offset >= body.len() as u64 || next < offset {
            cx.diag(Error::malformed(format!(
                "item {index} has an offset outside the capsule body"
            )));
            continue;
        }
        let size = next.min(body.len() as u64) - offset;
        let start = base.saturating_add(offset);
        if index < usize::from(drivers) {
            let child = Child::new(Kind::Section, "fmp-driver").name(format!("driver {index}"));
            cx.child(child, start, size, |cx| cx.descend(Mode::Exact))?;
        } else {
            let item = index - usize::from(drivers);
            let child = Child::new(Kind::Section, "fmp-payload").name(format!("payload {item}"));
            cx.child(child, start, size, payload::parse)?;
        }
    }
    Ok(())
}
