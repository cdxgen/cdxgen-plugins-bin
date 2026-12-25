//! `vendor_boot.img`, header versions 3 and 4 (`bootimg.h`).

use super::{Layout, Section, open_sections};
use crate::boot::util::{is_secret_name, mask_secrets};
use romi_core::{Child, Code, Confidence, Cx, Error, Kind, Match, Reader, Result, lossy};

pub(super) const MAGIC: &[u8] = b"VNDRBOOT";
/// Size of one entry of the vendor ramdisk table.
const TABLE_ENTRY: usize = 108;
const MAX_RAMDISKS: u32 = 64;
const MAX_PARAMETERS: usize = 64;

struct Header {
    version: u32,
    page: usize,
    ramdisk_size: u32,
    command_line: String,
    name: String,
    header_size: u32,
    dtb_size: u32,
    addresses: [(&'static str, u64); 4],
    table: (u32, u32, u32),
    bootconfig_size: u32,
}

fn header(data: &[u8]) -> Result<Header> {
    if !data.starts_with(MAGIC) {
        return Err(Error::malformed("not a vendor boot image"));
    }
    let mut reader = Reader::at(data, MAGIC.len())?;
    let version = reader.u32_le()?;
    if !(3..=4).contains(&version) {
        return Err(Error::new(
            Code::FormatUnsupported,
            format!("vendor boot header version {version} is not known"),
        ));
    }
    let page = usize::try_from(reader.u32_le()?).unwrap_or(0);
    let kernel = u64::from(reader.u32_le()?);
    let ramdisk = u64::from(reader.u32_le()?);
    let ramdisk_size = reader.u32_le()?;
    let command_line = lossy(reader.take(2048)?);
    let tags = u64::from(reader.u32_le()?);
    let name = lossy(reader.take(16)?);
    let header_size = reader.u32_le()?;
    let dtb_size = reader.u32_le()?;
    let dtb = reader.u64_le()?;
    let mut table = (0, 0, 0);
    let mut bootconfig_size = 0;
    if version == 4 {
        let size = reader.u32_le()?;
        table = (size, reader.u32_le()?, reader.u32_le()?);
        bootconfig_size = reader.u32_le()?;
    }
    if !(page.is_power_of_two() && (2048..=65536).contains(&page)) {
        return Err(Error::malformed("the page size is not plausible"));
    }
    Ok(Header {
        version,
        page,
        ramdisk_size,
        command_line,
        name,
        header_size,
        dtb_size,
        addresses: [
            ("kernelAddress", kernel),
            ("ramdiskAddress", ramdisk),
            ("tagsAddress", tags),
            ("dtbAddress", dtb),
        ],
        table,
        bootconfig_size,
    })
}

struct Places {
    ramdisk: usize,
    table: usize,
    bootconfig: usize,
    end: usize,
    dtb: Vec<Section>,
}

fn places(header: &Header) -> Result<Places> {
    let too_large = || Error::truncated("a section is too large");
    let start = usize::try_from(header.header_size).map_err(|_| too_large())?;
    let mut layout = Layout::new(header.page, start.max(1)).ok_or_else(too_large)?;
    let ramdisk = layout
        .add("vendor-ramdisk", header.ramdisk_size)
        .ok_or_else(too_large)?;
    // The device tree is listed after the ramdisks it follows.
    layout.sections.clear();
    layout.add("dtb", header.dtb_size).ok_or_else(too_large)?;
    let dtb = std::mem::take(&mut layout.sections);
    let table = layout
        .add("ramdisk-table", header.table.0)
        .ok_or_else(too_large)?;
    let bootconfig = layout
        .add("bootconfig", header.bootconfig_size)
        .ok_or_else(too_large)?;
    Ok(Places {
        ramdisk,
        table,
        bootconfig,
        end: layout.at,
        dtb,
    })
}

pub(super) fn probe(data: &[u8]) -> Option<Match> {
    let header = header(data).ok()?;
    let places = places(&header).ok()?;
    Some(Match::new(Confidence::High, Some(places.end as u64)))
}

struct Ramdisk {
    offset: u32,
    size: u32,
    kind: u32,
    name: String,
}

/// The entries of the version 4 ramdisk table, in the order of their data.
fn ramdisks(data: &[u8], header: &Header, table: usize) -> Result<Vec<Ramdisk>> {
    let (_, count, entry_size) = header.table;
    if usize::try_from(entry_size) != Ok(TABLE_ENTRY) {
        return Err(Error::new(
            Code::FormatUnsupported,
            format!("ramdisk table entries of {entry_size} bytes are not known"),
        ));
    }
    let mut reader = Reader::at(data, table)?;
    let mut entries = Vec::new();
    for _ in 0..count.min(MAX_RAMDISKS) {
        let size = reader.u32_le()?;
        let offset = reader.u32_le()?;
        let kind = reader.u32_le()?;
        let name = lossy(reader.take(32)?);
        reader.skip(64)?;
        entries.push(Ramdisk {
            offset,
            size,
            kind,
            name,
        });
    }
    entries.sort_by_key(|entry| entry.offset);
    Ok(entries)
}

fn ramdisk_type(kind: u32) -> Option<&'static str> {
    Some(match kind {
        0 => "none",
        1 => "platform",
        2 => "recovery",
        3 => "dlkm",
        _ => return None,
    })
}

/// Opens one child for each ramdisk of the table.
fn open_ramdisks(cx: &mut Cx<'_>, header: &Header, places: &Places) -> Result<()> {
    let data = cx.data().clone();
    let entries = ramdisks(&data, header, places.table)?;
    if header.table.1 > MAX_RAMDISKS {
        cx.diag(Error::new(Code::ItemLimit, "too many vendor ramdisks"));
    }
    for entry in entries {
        cx.tick()?;
        let inside = u64::from(entry.offset) + u64::from(entry.size);
        if inside > u64::from(header.ramdisk_size) {
            cx.diag(Error::truncated(
                "a vendor ramdisk leaves the ramdisk section",
            ));
            continue;
        }
        let name = if entry.name.is_empty() {
            "vendor-ramdisk".to_owned()
        } else {
            format!("vendor-ramdisk-{}", entry.name)
        };
        let child = Child::new(Kind::Blob, "unknown").name(name);
        let offset = places.ramdisk as u64 + u64::from(entry.offset);
        let result = cx.child(child, offset, entry.size, |cx| {
            match ramdisk_type(entry.kind) {
                Some(kind) => cx.attr("ramdiskType", kind),
                None => cx.attr("ramdiskType", entry.kind),
            }
            crate::boot::compressed::content(cx)
        });
        cx.keep(result)?;
    }
    Ok(())
}

/// A bootconfig line, which may have spaces around its `=`, without secrets.
fn parameter(line: &str) -> String {
    match line.split_once('=') {
        Some((name, _)) if is_secret_name(name.trim()) => format!("{name}= ***"),
        _ => mask_secrets(line),
    }
}

/// The bootconfig section holds `key=value` lines for the kernel.
fn open_bootconfig(cx: &mut Cx<'_>, offset: usize, size: u32) -> Result<()> {
    let child = Child::new(Kind::Blob, "bootconfig").name("bootconfig");
    cx.child(child, offset, size, |cx| {
        let data = cx.data().clone();
        let text = String::from_utf8_lossy(&data);
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('\0'))
            .take(MAX_PARAMETERS)
            .collect();
        let lines: Vec<String> = lines.into_iter().map(parameter).collect();
        cx.attr("parameters", lines);
        Ok(())
    })
}

pub(super) fn parse(cx: &mut Cx<'_>) -> Result<()> {
    let data = cx.data().clone();
    let header = header(&data)?;
    let places = places(&header)?;
    cx.attr("variant", "vendor");
    cx.attr("headerVersion", header.version);
    cx.attr("pageSize", header.page);
    cx.attr("headerSize", header.header_size);
    for (name, address) in header.addresses {
        cx.attr(name, format!("0x{address:x}"));
    }
    cx.attr("boardName", header.name.clone());
    cx.attr("commandLine", mask_secrets(&header.command_line));
    if header.version == 4 && header.table.1 > 0 {
        let result = open_ramdisks(cx, &header, &places);
        cx.keep(result)?;
    } else if header.ramdisk_size > 0 {
        let child = Child::new(Kind::Blob, "unknown").name("vendor-ramdisk");
        let result = cx.child(
            child,
            places.ramdisk,
            header.ramdisk_size,
            crate::boot::compressed::content,
        );
        cx.keep(result)?;
    }
    let bootconfig = header.bootconfig_size;
    open_sections(cx, places.dtb)?;
    if bootconfig > 0 {
        let result = open_bootconfig(cx, places.bootconfig, bootconfig);
        cx.keep(result)?;
    }
    Ok(())
}
