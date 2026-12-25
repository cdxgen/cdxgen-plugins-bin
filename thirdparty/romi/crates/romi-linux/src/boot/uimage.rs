//! The legacy image format of U-Boot, a 64-byte header with two CRC-32
//! checksums. The numbers of the operating systems, architectures, image types
//! and compression methods were read from the output of `mkimage`.

use crate::boot::compressed;
use romi_core::checksum::crc32;
use romi_core::{
    Child, Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Mode, Origin, Parser, Reader,
    Registry, Result, lossy,
};

const MAGIC: &[u8] = &0x2705_1956_u32.to_be_bytes();
const MAGICS: &[Magic] = &[Magic {
    bytes: MAGIC,
    offset: 0,
    align: 4,
}];
const HEADER: usize = 64;
const MAX_PARTS: usize = 256;

const TYPE_MULTI: u8 = 4;
const TYPE_SCRIPT: u8 = 6;
const TYPE_FLAT_DT: u8 = 8;

#[cfg(test)]
mod tests;

pub(super) fn register(registry: &mut Registry) {
    registry.add(UImage);
}

struct UImage;

struct Header<'a> {
    time: u32,
    size: u32,
    load: u32,
    entry: u32,
    data_crc: u32,
    os: u8,
    arch: u8,
    kind: u8,
    compression: u8,
    name: &'a [u8],
}

/// The header, if its magic and checksum hold.
fn header(data: &[u8]) -> Option<Header<'_>> {
    let raw = data.get(..HEADER)?;
    let mut reader = Reader::new(raw);
    if reader.take(4).ok()? != MAGIC {
        return None;
    }
    let stored = reader.u32_be().ok()?;
    let mut checked = raw.to_vec();
    checked.get_mut(4..8)?.fill(0);
    if crc32(&checked) != stored {
        return None;
    }
    Some(Header {
        time: reader.u32_be().ok()?,
        size: reader.u32_be().ok()?,
        load: reader.u32_be().ok()?,
        entry: reader.u32_be().ok()?,
        data_crc: reader.u32_be().ok()?,
        os: reader.u8().ok()?,
        arch: reader.u8().ok()?,
        kind: reader.u8().ok()?,
        compression: reader.u8().ok()?,
        name: reader.take(32).ok()?,
    })
}

/// True when `data` starts with a header whose checksum holds.
pub(super) fn is_header(data: &[u8]) -> bool {
    header(data).is_some()
}

fn os_name(code: u8) -> Option<&'static str> {
    Some(match code {
        0 => "invalid",
        1 => "openbsd",
        2 => "netbsd",
        3 => "freebsd",
        4 => "4_4bsd",
        5 => "linux",
        6 => "svr4",
        7 => "esix",
        8 => "solaris",
        9 => "irix",
        10 => "sco",
        11 => "dell",
        12 => "ncr",
        14 => "vxworks",
        15 => "psos",
        16 => "qnx",
        17 => "u-boot",
        18 => "rtems",
        21 => "integrity",
        22 => "ose",
        23 => "plan9",
        24 => "openrtos",
        25 => "arm-trusted-firmware",
        26 => "tee",
        27 => "opensbi",
        28 => "efi",
        _ => return None,
    })
}

fn arch_name(code: u8) -> Option<&'static str> {
    Some(match code {
        0 => "invalid",
        1 => "alpha",
        2 => "arm",
        3 => "x86",
        4 => "ia64",
        5 => "mips",
        6 => "mips64",
        7 => "powerpc",
        8 => "s390",
        9 => "sh",
        10 => "sparc",
        11 => "sparc64",
        12 => "m68k",
        14 => "microblaze",
        15 => "nios2",
        16 => "blackfin",
        17 => "avr32",
        19 => "sandbox",
        20 => "nds32",
        21 => "or1k",
        22 => "arm64",
        23 => "arc",
        24 => "x86_64",
        25 => "xtensa",
        26 => "riscv",
        _ => return None,
    })
}

fn type_name(code: u8) -> Option<&'static str> {
    Some(match code {
        0 => "invalid",
        1 => "standalone",
        2 => "kernel",
        3 => "ramdisk",
        4 => "multi",
        5 => "firmware",
        6 => "script",
        7 => "filesystem",
        8 => "flat_dt",
        9 => "kwbimage",
        10 => "imximage",
        11 => "ublimage",
        12 => "omapimage",
        13 => "aisimage",
        14 => "kernel_noload",
        15 => "pblimage",
        16 => "mxsimage",
        17 => "gpimage",
        18 => "atmelimage",
        19 => "socfpgaimage",
        20 => "x86_setup",
        21 => "lpc32xximage",
        23 => "rkimage",
        24 => "rksd",
        25 => "rkspi",
        26 => "zynqimage",
        27 => "zynqmpimage",
        28 => "zynqmpbif",
        29 => "fpga",
        30 => "vybridimage",
        31 => "tee",
        32 => "firmware_ivt",
        33 => "pmmc",
        34 => "stm32image",
        35 => "socfpgaimage_v1",
        36 => "mtk_image",
        37 => "imx8mimage",
        38 => "imx8image",
        39 => "copro",
        40 => "sunxi_egon",
        41 => "sunxi_toc0",
        _ => return None,
    })
}

/// The name of a compression code and the parser that reads it.
fn compression(code: u8) -> Option<(&'static str, Option<&'static str>)> {
    Some(match code {
        0 => ("none", None),
        1 => ("gzip", Some("gzip")),
        2 => ("bzip2", Some("bzip2")),
        3 => ("lzma", Some("lzma")),
        4 => ("lzo", Some("lzop")),
        5 => ("lz4", Some("lz4")),
        6 => ("zstd", Some("zstd")),
        _ => return None,
    })
}

/// The name of a code, or the number when it has none.
fn named(name: Option<&'static str>, code: u8) -> serde_json::Value {
    name.map_or_else(|| code.into(), Into::into)
}

/// Describes the content of one image of the header's type and compression.
fn content(cx: &mut Cx<'_>, kind: u8, code: u8) -> Result<()> {
    let data = cx.data().clone();
    if kind == TYPE_FLAT_DT && data.starts_with(super::fdt::tree::MAGIC) {
        return cx.descend(Mode::As("device-tree"));
    }
    match compression(code) {
        // A script or a multi-file list is not compressed as a whole.
        Some((_, Some(id))) if compressed::sniff(&data) == Some(id) => cx.descend(Mode::As(id)),
        Some((name, Some(_))) => {
            cx.diag(Error::new(
                Code::DecompressionFailed,
                format!("the data does not start with a {name} stream"),
            ));
            compressed::content(cx)
        }
        Some((_, None)) => compressed::content(cx),
        None => {
            cx.diag(Error::new(
                Code::CompressionUnsupported,
                format!("compression code {code} is unknown"),
            ));
            Ok(())
        }
    }
}

/// The first sizes at the start of a multi-file or script image, where the
/// images themselves begin, and whether the list holds more sizes.
fn sizes(data: &[u8]) -> Result<(Vec<usize>, usize, bool)> {
    let mut reader = Reader::new(data);
    let mut sizes = Vec::new();
    let mut more = false;
    loop {
        let size = reader.u32_be()?;
        if size == 0 {
            return Ok((sizes, reader.pos(), more));
        }
        if sizes.len() == MAX_PARTS {
            more = true;
            continue;
        }
        sizes.push(usize::try_from(size).map_err(|_| Error::truncated("an image is too long"))?);
    }
}

/// Opens one child for each image of a multi-file image. Each image is padded
/// to four bytes.
fn parts(cx: &mut Cx<'_>, base: usize, body: &[u8], kind: u8, code: u8) -> Result<()> {
    let (sizes, start, more) = sizes(body)?;
    if more {
        cx.diag(Error::new(Code::ItemLimit, "too many images in the list"));
    }
    let mut at = base.saturating_add(start);
    for (index, size) in sizes.into_iter().enumerate() {
        cx.tick()?;
        let child = Child::new(Kind::Blob, "unknown").name(format!("image-{index}"));
        cx.child(child, at, size, |cx| content(cx, kind, code))?;
        let Some(next) = size
            .checked_next_multiple_of(4)
            .and_then(|n| at.checked_add(n))
        else {
            break;
        };
        at = next;
    }
    Ok(())
}

impl Parser for UImage {
    fn format(&self) -> Format {
        Format {
            id: "uimage",
            kind: Kind::Image,
            version: 1,
            description: "U-Boot legacy image",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let header = header(data)?;
        let size = HEADER as u64 + u64::from(header.size);
        Some(Match::new(Confidence::High, Some(size)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let header = header(&data)
            .ok_or_else(|| Error::new(Code::ChecksumMismatch, "the uImage header is not valid"))?;
        let name = lossy(header.name);
        if cx.name().is_none() {
            cx.set_name(name.clone());
        }
        cx.attr("imageName", name);
        cx.attr("os", named(os_name(header.os), header.os));
        cx.attr("arch", named(arch_name(header.arch), header.arch));
        cx.attr("imageType", named(type_name(header.kind), header.kind));
        cx.attr(
            "declaredCompression",
            named(
                compression(header.compression).map(|c| c.0),
                header.compression,
            ),
        );
        cx.attr("timestamp", header.time);
        cx.attr("loadAddress", format!("0x{:08x}", header.load));
        cx.attr("entryPoint", format!("0x{:08x}", header.entry));
        cx.attr("dataSize", header.size);
        let size = usize::try_from(header.size)
            .ok()
            .filter(|size| *size <= data.len() - HEADER)
            .ok_or_else(|| Error::truncated("the image data is cut short"))?;
        let body = data.get(HEADER..HEADER + size).unwrap_or_default();
        if crc32(body) != header.data_crc {
            cx.diag(Error::new(
                Code::ChecksumMismatch,
                "the data CRC does not match",
            ));
        }
        match header.kind {
            TYPE_MULTI | TYPE_SCRIPT => parts(cx, HEADER, body, header.kind, header.compression),
            _ => {
                let child = Child::new(Kind::Blob, "unknown");
                cx.child(child, HEADER, size, |cx| {
                    content(cx, header.kind, header.compression)
                })
            }
        }
    }
}
