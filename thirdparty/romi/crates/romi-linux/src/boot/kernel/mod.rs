//! Linux kernel images: the Image of arm64 and RISC-V, the zImage of 32-bit
//! Arm, the bzImage of x86, EFI zboot, vmlinux ELF files and kernels without a
//! header. The version comes from the kernel's own banner.

mod banner;
mod config;
mod elf;
mod header;
mod payload;

#[cfg(test)]
mod tests;

use crate::boot::util::{
    holds_other_images, is_boot_material, line_at, starts_other_image, string_identity,
};
use crate::boot::{compressed, fdt};
use romi_core::{
    Bytes, Child, Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Mode, Origin, Parser,
    Registry, Result, Subject,
};

pub(super) const ID: &str = "linux-kernel";

/// Largest kernel without a header that is recognized by its banner.
const MAX_HEADERLESS: usize = 128 << 20;
/// Most device trees that are appended to a zImage.
const MAX_APPENDED: usize = 64;

pub(super) fn register(registry: &mut Registry) {
    registry.add(Kernel);
}

struct Kernel;

const MAGICS: &[Magic] = &[
    Magic {
        bytes: b"ARM\x64",
        offset: 56,
        align: 4,
    },
    Magic {
        bytes: b"RSC\x05",
        offset: 56,
        align: 4,
    },
    Magic {
        bytes: &0x016f_2818_u32.to_le_bytes(),
        offset: 0x24,
        align: 4,
    },
    Magic {
        bytes: &0x016f_2818_u32.to_be_bytes(),
        offset: 0x24,
        align: 4,
    },
    Magic {
        bytes: b"HdrS",
        offset: 0x202,
        align: 16,
    },
    Magic {
        bytes: b"zimg",
        offset: 4,
        align: 16,
    },
    Magic {
        bytes: b"\x7fELF",
        offset: 0,
        align: 16,
    },
];

enum Image {
    Image64(header::Image64),
    ZImage(header::ZImage),
    BzImage(header::BzImage),
    Zboot(header::Zboot),
    Elf(elf::Elf),
}

fn recognize(data: &[u8]) -> Option<Image> {
    header::zboot(data)
        .map(Image::Zboot)
        .or_else(|| header::image64(data).map(Image::Image64))
        .or_else(|| header::zimage(data).map(Image::ZImage))
        .or_else(|| header::bzimage(data).map(Image::BzImage))
        .or_else(|| elf::kernel(data).map(Image::Elf))
}

/// Where the kernel ends, when its header says so. A signature that follows a
/// signed kernel belongs to it.
fn stated_size(data: &[u8], image: &Image) -> Option<usize> {
    let size = match image {
        Image::ZImage(image) => image.size,
        Image::BzImage(image) => image.size,
        Image::Elf(elf) => elf.size,
        // The size in memory is larger than the file, so it is only an upper
        // bound, cut at the next image that starts on a 4 KiB boundary.
        Image::Image64(image) => {
            let limit = usize::try_from(image.image_size).ok()?.min(data.len());
            let next = next_image(data).unwrap_or(limit);
            return Some(next.min(limit)).filter(|size| *size > 0);
        }
        Image::Zboot(_) => return None,
    };
    Some(header::pe_signature_end(data).map_or(size, |end| end.max(size)))
}

/// The first 4 KiB boundary after the start where another image begins.
fn next_image(data: &[u8]) -> Option<usize> {
    (4096..data.len()).step_by(4096).find(|offset| {
        let rest = &data[*offset..];
        starts_other_image(rest) || rest.starts_with(fdt::tree::MAGIC)
    })
}

/// True for decompressed data that is a kernel without a header: it has no
/// magic of its own, and holds a kernel banner.
pub(super) fn is_headerless(data: &[u8]) -> bool {
    data.len() <= MAX_HEADERLESS
        && recognize(data).is_none()
        && !holds_other_images(data)
        && !data.starts_with(b"\x7fELF")
        && !banner::banners(data).is_empty()
}

/// Records the banners and the configuration of an uncompressed kernel.
fn describe_raw(cx: &mut Cx<'_>) -> Result<()> {
    let data = cx.data().clone();
    let banners = banner::banners(&data);
    if let Some(first) = banners.first() {
        cx.attr("release", first.release.clone());
        cx.attr_opt("builder", first.builder.clone());
        cx.attr_opt("compiler", first.compiler.clone());
        cx.attr_opt("linker", first.linker.clone());
        cx.attr("build", first.build.clone());
    }
    for banner in banners {
        string_identity(
            cx,
            Subject::Program,
            "linux",
            Some(banner.release),
            0.9,
            &banner.line,
            banner.offset,
        );
    }
    config::open(cx)
}

/// Device trees that build systems append to a zImage.
fn appended_trees(cx: &mut Cx<'_>, data: &Bytes, mut at: usize) -> Result<usize> {
    for _ in 0..MAX_APPENDED {
        let Some(tree) = data.get(at..).and_then(fdt::tree::header) else {
            break;
        };
        if tree.total > data.len() - at {
            break;
        }
        cx.tick()?;
        let child = Child::new(Kind::Blob, "device-tree");
        cx.child(child, at, tree.total, |cx| {
            cx.descend(Mode::As("device-tree"))
        })?;
        at += tree.total;
    }
    Ok(at)
}

/// Reports what follows the end that the header states, if it is not padding.
fn tail(cx: &mut Cx<'_>, data: &Bytes, from: usize) -> Result<()> {
    let rest = data.get(from..).unwrap_or_default();
    if rest.iter().all(|byte| *byte == 0) || rest.iter().all(|byte| *byte == 0xff) {
        return Ok(());
    }
    cx.gap(from..data.len())
}

fn image64(cx: &mut Cx<'_>, image: header::Image64) -> Result<()> {
    cx.attr("arch", if image.riscv { "riscv" } else { "arm64" });
    cx.attr("textOffset", format!("0x{:x}", image.text_offset));
    cx.attr("imageSize", image.image_size);
    let big = image.flags & 1 != 0;
    cx.attr("byteOrder", if big { "big" } else { "little" });
    if image.riscv {
        cx.attr(
            "formatVersion",
            format!("{}.{}", image.version >> 16, image.version & 0xffff),
        );
    } else {
        // Zero means that the header does not state the page size.
        let page = [None, Some(4096), Some(16384), Some(65536)][(image.flags >> 1 & 3) as usize];
        cx.attr_opt("pageSize", page);
    }
    describe_raw(cx)
}

fn zimage(cx: &mut Cx<'_>, data: &Bytes, image: header::ZImage) -> Result<()> {
    cx.attr("arch", "arm");
    cx.attr("imageSize", image.size);
    let end = image.size.min(data.len());
    let found = payload::search(cx, &data.slice(..end), 0x30);
    if cx.keep(found)? == Some(false) {
        cx.diag(Error::new(
            Code::CompressionUnsupported,
            "no compressed kernel was found in the zImage",
        ));
    }
    if image.size > data.len() {
        cx.diag(Error::truncated("the zImage is cut short"));
        return Ok(());
    }
    let after = appended_trees(cx, data, image.size)?;
    tail(cx, data, after)
}

fn bzimage(cx: &mut Cx<'_>, data: &Bytes, image: header::BzImage) -> Result<()> {
    cx.attr("arch", "x86");
    cx.attr(
        "bootProtocol",
        format!("{}.{:02}", image.protocol >> 8, image.protocol & 0xff),
    );
    cx.attr("setupSize", image.setup_size);
    if let Some(at) = image.version_string {
        let text = String::from_utf8_lossy(line_at(data, at, 512)).into_owned();
        if let Some(release) = text.split(' ').next().filter(|r| banner::is_release(r)) {
            cx.attr("kernelVersion", text.clone());
            string_identity(
                cx,
                Subject::Program,
                "linux",
                Some(release.to_owned()),
                0.9,
                &text,
                at,
            );
        }
    }
    if let Some((offset, length)) = image.payload {
        cx.attr("payloadOffset", offset);
        cx.attr("payloadLength", length);
        let result = payload_of(cx, data, offset, length);
        cx.keep(result)?;
    }
    if image.size > data.len() {
        cx.diag(Error::truncated("the bzImage is cut short"));
        return Ok(());
    }
    let signed =
        header::pe_signature_end(data).filter(|end| *end > image.size && *end <= data.len());
    if let Some(end) = signed {
        cx.attr("signatureSize", end - image.size);
    }
    tail(cx, data, signed.unwrap_or(image.size))
}

/// The compressed kernel whose place and length a header states.
fn payload_of(cx: &mut Cx<'_>, data: &Bytes, offset: usize, length: usize) -> Result<()> {
    let input = romi_core::slice(data, offset, length)?;
    if input.starts_with(b"\x7fELF") {
        let child = Child::new(Kind::Blob, "unknown").name("payload");
        return cx.child(child, offset, length, |cx| cx.descend(Mode::Search));
    }
    let Some(id) = compressed::sniff(&input) else {
        return Err(Error::new(
            Code::CompressionUnsupported,
            "the kernel payload has an unknown compression",
        ));
    };
    let stream = compressed::expand(cx, id, &input)?;
    payload::open(cx, id, offset, &input, stream)
}

impl Parser for Kernel {
    fn format(&self) -> Format {
        Format {
            id: ID,
            kind: Kind::Blob,
            version: 1,
            description: "Linux kernel image",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        if !origin.path.is_none_or(is_boot_material) {
            return None;
        }
        let image = recognize(data)?;
        let size = stated_size(data, &image).map(|size| size as u64);
        Some(Match::new(Confidence::High, size))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        if cx.name().is_none() {
            cx.set_name("linux");
        }
        let data = cx.data().clone();
        match recognize(&data) {
            Some(Image::Image64(image)) => image64(cx, image),
            Some(Image::ZImage(image)) => zimage(cx, &data, image),
            Some(Image::BzImage(image)) => bzimage(cx, &data, image),
            Some(Image::Zboot(image)) => {
                cx.attr("container", "efi-zboot");
                cx.attr("declaredCompression", image.compression);
                payload_of(cx, &data, image.offset, image.size)
            }
            Some(Image::Elf(elf)) => {
                cx.attr("container", "elf");
                cx.attr("elfMachine", elf.machine);
                cx.attr("entryPoint", format!("0x{:x}", elf.entry));
                describe_raw(cx)
            }
            None => describe_raw(cx),
        }
    }
}
