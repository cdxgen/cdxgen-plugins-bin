//! `boot.img`, header versions 0 to 4 (`bootimg.h`).

use super::{Layout, open_sections, os_version};
use crate::boot::util::mask_secrets;

use romi_core::{Confidence, Cx, Error, Match, Reader, Result, hex, lossy};

pub(super) const MAGIC: &[u8] = b"ANDROID!";
/// The page size of versions 3 and 4.
const PAGE_V3: usize = 4096;

#[derive(Default)]
struct Header {
    version: u32,
    page: usize,
    os_version: u32,
    sizes: Vec<(&'static str, u32)>,
    addresses: Vec<(&'static str, u64)>,
    name: String,
    command_line: String,
    id: Option<String>,
    header_size: Option<u32>,
}

fn header(data: &[u8]) -> Result<Header> {
    let mut reader = Reader::at(data, MAGIC.len())?;
    if !data.starts_with(MAGIC) {
        return Err(Error::malformed("not an Android boot image"));
    }
    // The version is at the same place in every layout.
    let version = Reader::at(data, 40)?.u32_le()?;
    let mut header = Header {
        version,
        ..Header::default()
    };
    match version {
        3 | 4 => {
            header.page = PAGE_V3;
            header.sizes.push(("kernel", reader.u32_le()?));
            header.sizes.push(("ramdisk", reader.u32_le()?));
            header.os_version = reader.u32_le()?;
            header.header_size = Some(reader.u32_le()?);
            reader.seek(44)?;
            header.command_line = lossy(reader.take(1536)?);
            if version == 4 {
                header.sizes.push(("signature", reader.u32_le()?));
            }
        }
        0..=2 => {
            let kernel = reader.u32_le()?;
            header
                .addresses
                .push(("kernelAddress", reader.u32_le()?.into()));
            let ramdisk = reader.u32_le()?;
            header
                .addresses
                .push(("ramdiskAddress", reader.u32_le()?.into()));
            let second = reader.u32_le()?;
            header
                .addresses
                .push(("secondAddress", reader.u32_le()?.into()));
            header
                .addresses
                .push(("tagsAddress", reader.u32_le()?.into()));
            header.page = usize::try_from(reader.u32_le()?).unwrap_or(0);
            header.sizes.push(("kernel", kernel));
            header.sizes.push(("ramdisk", ramdisk));
            header.sizes.push(("second", second));
            reader.seek(44)?;
            header.os_version = reader.u32_le()?;
            header.name = lossy(reader.take(16)?);
            header.command_line = lossy(reader.take(512)?);
            header.id = Some(hex(reader.take(32)?));
            header.command_line.push_str(&lossy(reader.take(1024)?));
            if version >= 1 {
                header.sizes.push(("recovery-dtbo", reader.u32_le()?));
                reader.skip(8)?;
                header.header_size = Some(reader.u32_le()?);
            }
            if version == 2 {
                header.sizes.push(("dtb", reader.u32_le()?));
                header.addresses.push(("dtbAddress", reader.u64_le()?));
            }
        }
        _ => {
            return Err(Error::new(
                romi_core::Code::FormatUnsupported,
                format!("boot header version {version} is not known"),
            ));
        }
    }
    let page_ok = header.page.is_power_of_two() && (2048..=65536).contains(&header.page);
    if !page_ok {
        return Err(Error::malformed("the page size is not plausible"));
    }
    Ok(header)
}

fn layout(header: &Header) -> Result<Layout> {
    let too_large = || Error::truncated("a section is too large");
    let mut layout = Layout::new(header.page, 1).ok_or_else(too_large)?;
    for (name, size) in &header.sizes {
        layout.add(name, *size).ok_or_else(too_large)?;
    }
    Ok(layout)
}

pub(super) fn probe(data: &[u8]) -> Option<Match> {
    let header = header(data).ok()?;
    let layout = layout(&header).ok()?;
    Some(Match::new(Confidence::High, Some(layout.at as u64)))
}

pub(super) fn parse(cx: &mut Cx<'_>) -> Result<()> {
    let data = cx.data().clone();
    let header = header(&data)?;
    let layout = layout(&header)?;
    cx.attr("headerVersion", header.version);
    cx.attr("pageSize", header.page);
    cx.attr_opt("headerSize", header.header_size);
    os_version(cx, header.os_version);
    for (name, address) in &header.addresses {
        cx.attr(name, format!("0x{address:x}"));
    }
    if !header.name.is_empty() {
        cx.attr("boardName", header.name);
    }
    cx.attr("commandLine", mask_secrets(&header.command_line));
    cx.attr_opt("imageId", header.id);
    open_sections(cx, layout.sections)
}
