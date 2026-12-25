//! Update capsules: the `EFI_CAPSULE_HEADER` of the UEFI specification
//! (section 8.5.3), the Firmware Management Protocol capsule (section 23.3),
//! and the AMI Aptio and Toshiba wrappers in front of an image, whose layouts
//! are those of UEFITool's BSD licensed headers.

mod dependency;
mod fmp;
mod payload;
#[cfg(test)]
mod tests;

use super::util::guid;
use romi_core::*;

const HEADER_SIZE: u32 = 28;
/// The EFI specification defines only these flags in the upper half.
const PERSIST_ACROSS_RESET: u32 = 0x0001_0000;
const POPULATE_SYSTEM_TABLE: u32 = 0x0002_0000;
const INITIATE_RESET: u32 = 0x0004_0000;
const RESERVED_FLAGS: u32 = 0xfff8_0000;

/// Who defines the layout behind a capsule GUID.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wrapper {
    Fmp,
    Uefi(&'static str),
    Aptio { signed: bool },
    Toshiba,
}

const KNOWN: [(&str, Wrapper); 8] = [
    ("6DCBD5ED-E82D-4C44-BDA1-7194199AD92A", Wrapper::Fmp),
    ("3B6686BD-0D76-4030-B70E-B5519E2FC5A0", Wrapper::Uefi("efi")),
    (
        "539182B9-ABB5-4391-B69A-E3A943F72FCC",
        Wrapper::Uefi("intel"),
    ),
    (
        "E20BAFD3-9914-4F4F-9537-3129E090EB3C",
        Wrapper::Uefi("lenovo"),
    ),
    (
        "25B5FE76-8243-4A5C-A9BD-7EE3246198B5",
        Wrapper::Uefi("lenovo"),
    ),
    (
        "4A3CA68B-7723-48FB-803D-578CC1FEC44D",
        Wrapper::Aptio { signed: true },
    ),
    (
        "14EEBB90-890A-43DB-AED1-5D3C4588A418",
        Wrapper::Aptio { signed: false },
    ),
    ("3BE07062-1D51-45D2-832B-F093257ED461", Wrapper::Toshiba),
];

struct Header {
    guid: String,
    wrapper: Option<Wrapper>,
    header_size: u32,
    flags: u32,
    image_size: u32,
}

fn header(data: &[u8]) -> Result<Header> {
    let mut reader = Reader::new(data);
    let guid = guid(&reader.array()?);
    let wrapper = KNOWN.iter().find(|(known, _)| *known == guid).map(|k| k.1);
    let header_size = reader.u32_le()?;
    let second = reader.u32_le()?;
    let third = reader.u32_le()?;
    // A Toshiba header states the full size before the flags.
    let (flags, image_size) = if wrapper == Some(Wrapper::Toshiba) {
        (third, second)
    } else {
        (second, third)
    };
    Ok(Header {
        guid,
        wrapper,
        header_size,
        flags,
        image_size,
    })
}

pub(super) struct Capsule;

impl Parser for Capsule {
    fn format(&self) -> Format {
        Format {
            id: "uefi-capsule",
            kind: Kind::Image,
            version: 1,
            description: "UEFI, FMP, AMI Aptio and Toshiba update capsules",
        }
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let header = header(data).ok()?;
        let size = u64::from(header.image_size);
        if header.header_size < HEADER_SIZE
            || header.header_size > header.image_size
            || size < u64::from(HEADER_SIZE)
        {
            return None;
        }
        let confidence = if header.wrapper.is_some() {
            Confidence::High
        } else if size == data.len() as u64 && header.flags & RESERVED_FLAGS == 0 {
            // A platform capsule carries the GUID of the platform, so only its
            // layout can tell.
            Confidence::Medium
        } else {
            return None;
        };
        Some(Match::new(confidence, Some(size)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let header = header(&data)?;
        let total = data.len() as u64;
        cx.attr("capsuleGuid", header.guid.clone());
        cx.attr("headerSize", header.header_size);
        cx.attr("flags", format!("0x{:08x}", header.flags));
        cx.attr("flagNames", flag_names(header.flags));
        cx.attr("imageSize", header.image_size);
        if u64::from(header.image_size) > total {
            cx.diag(Error::truncated(
                "the capsule states a size larger than the data",
            ));
        }
        let end = u64::from(header.image_size).min(total);
        if header.header_size < HEADER_SIZE || u64::from(header.header_size) > end {
            return Err(Error::malformed("the header size is not valid"));
        }
        let mut body_start = u64::from(header.header_size);
        let mut fmp = false;
        match header.wrapper {
            Some(Wrapper::Fmp) => {
                cx.attr("wrapper", "fmp");
                fmp = true;
            }
            Some(Wrapper::Uefi(vendor)) => cx.attr("wrapper", vendor),
            Some(Wrapper::Toshiba) => cx.attr("wrapper", "toshiba"),
            Some(Wrapper::Aptio { signed }) => {
                body_start = aptio(cx, &data, signed, end)?;
            }
            None => cx.attr("wrapper", "platform"),
        }
        let start = usize::try_from(body_start)
            .map_err(|_| Error::truncated("the header is past the end of the data"))?;
        if fmp {
            let body = slice(&data, start, end - body_start)?;
            fmp::parse(cx, &body, body_start)?;
        } else if end > body_start {
            let child = Child::new(Kind::Section, "capsule-body").name("body");
            cx.child(child, body_start, end - body_start, |cx| {
                cx.descend(Mode::Search)
            })?;
        }
        if end < total {
            let (Ok(from), Ok(to)) = (usize::try_from(end), usize::try_from(total)) else {
                return Err(Error::truncated("the capsule is too large"));
            };
            cx.gap(from..to)?;
        }
        Ok(())
    }
}

/// Reads the AMI Aptio header that follows the UEFI one and returns where the
/// image starts.
fn aptio(cx: &mut Cx<'_>, data: &[u8], signed: bool, end: u64) -> Result<u64> {
    let mut reader = Reader::at(data, HEADER_SIZE as usize)?;
    let image_offset = reader.u16_le()?;
    let layout_offset = reader.u16_le()?;
    cx.attr("wrapper", "ami-aptio");
    cx.attr("signed", signed);
    cx.attr("romImageOffset", image_offset);
    cx.attr("romLayoutOffset", layout_offset);
    if u32::from(image_offset) < HEADER_SIZE + 4 || u64::from(image_offset) > end {
        return Err(Error::malformed(
            "the image offset is not inside the capsule",
        ));
    }
    Ok(u64::from(image_offset))
}

fn flag_names(flags: u32) -> Vec<&'static str> {
    [
        (PERSIST_ACROSS_RESET, "persistAcrossReset"),
        (POPULATE_SYSTEM_TABLE, "populateSystemTable"),
        (INITIATE_RESET, "initiateReset"),
    ]
    .into_iter()
    .filter(|(bit, _)| flags & bit != 0)
    .map(|(_, name)| name)
    .collect()
}
