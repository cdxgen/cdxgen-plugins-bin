//! PCI expansion ROMs: a chain of images, each with a PCI data structure (PCI
//! Firmware Specification, section 5.1). UEFI images (code type 3) add the EFI
//! ROM header of the UEFI specification, section 14.4.2.

#[cfg(test)]
mod tests;

use romi_core::*;

const SIGNATURE: &[u8] = &[0x55, 0xaa];
const PCIR: &[u8] = b"PCIR";
const PCIR_POINTER: usize = 0x18;
const PCIR_SIZE: usize = 0x18;
const BLOCK: u64 = 512;
const LAST_IMAGE: u8 = 0x80;
const CODE_EFI: u8 = 3;
const EFI_SIGNATURE: u32 = 0x0ef1;
/// Most images in one ROM.
const MAX_IMAGES: usize = 32;

struct Image {
    offset: u64,
    /// Bytes the image occupies according to the PCI data structure.
    size: u64,
    vendor: u16,
    device: u16,
    class: [u8; 3],
    revision: u8,
    code_revision: u16,
    code_type: u8,
    last: bool,
}

/// Reads the image at `offset` of `data`.
fn image(data: &[u8], offset: u64) -> Option<Image> {
    let start = usize::try_from(offset).ok()?;
    let rom = data.get(start..)?;
    if rom.get(..2)? != SIGNATURE {
        return None;
    }
    let pointer = usize::from(Reader::at(rom, PCIR_POINTER).ok()?.u16_le().ok()?);
    let pcir = rom.get(pointer..pointer.checked_add(PCIR_SIZE)?)?;
    if pcir.get(..4)? != PCIR {
        return None;
    }
    let mut reader = Reader::at(pcir, 4).ok()?;
    let vendor = reader.u16_le().ok()?;
    let device = reader.u16_le().ok()?;
    reader.skip(2).ok()?;
    let _length = reader.u16_le().ok()?;
    let revision = reader.u8().ok()?;
    let class = reader.array::<3>().ok()?;
    let blocks = reader.u16_le().ok()?;
    let code_revision = reader.u16_le().ok()?;
    let code_type = reader.u8().ok()?;
    let indicator = reader.u8().ok()?;
    (blocks > 0).then(|| Image {
        offset,
        size: u64::from(blocks) * BLOCK,
        vendor,
        device,
        class,
        revision,
        code_revision,
        code_type,
        last: indicator & LAST_IMAGE != 0,
    })
}

/// The images of the ROM, in order.
fn images(data: &[u8]) -> Vec<Image> {
    let mut found = Vec::new();
    let mut offset = 0;
    while found.len() < MAX_IMAGES {
        let Some(next) = image(data, offset) else {
            break;
        };
        let (last, end) = (next.last, offset + next.size);
        found.push(next);
        if last || end >= data.len() as u64 {
            break;
        }
        offset = end;
    }
    found
}

pub(super) struct OptionRom;

const MAGICS: &[Magic] = &[Magic {
    bytes: SIGNATURE,
    offset: 0,
    align: 512,
}];

impl Parser for OptionRom {
    fn format(&self) -> Format {
        Format {
            id: "option-rom",
            kind: Kind::Image,
            version: 1,
            description: "PCI expansion ROM with legacy and UEFI images",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let first = image(data, 0)?;
        let end = images(data)
            .last()
            .map_or(first.size, |last| last.offset + last.size);
        Some(Match::new(Confidence::Medium, Some(end)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let found = images(&data);
        let Some(first) = found.first() else {
            return Err(Error::malformed("no PCI data structure"));
        };
        cx.attr("vendorId", format!("0x{:04x}", first.vendor));
        cx.attr("deviceId", format!("0x{:04x}", first.device));
        cx.attr("imageCount", found.len());
        if found.last().is_some_and(|image| !image.last) {
            cx.diag(Error::truncated("the last image of the ROM is missing"));
        }
        let mut end = 0;
        for (index, image) in found.iter().enumerate() {
            cx.tick()?;
            let available = (data.len() as u64).saturating_sub(image.offset);
            if image.size > available {
                cx.diag(Error::truncated("an image is longer than the ROM"));
            }
            let size = image.size.min(available);
            let child =
                Child::new(Kind::Section, "option-rom-image").name(format!("image {index}"));
            cx.child(child, image.offset, size, |cx| describe(cx, image))?;
            end = image.offset + size;
        }
        if let Ok(from) = usize::try_from(end)
            && from < data.len()
        {
            cx.gap(from..data.len())?;
        }
        Ok(())
    }
}

fn code_type_name(code: u8) -> Option<&'static str> {
    match code {
        0 => Some("x86"),
        1 => Some("open-firmware"),
        2 => Some("hp-pa-risc"),
        CODE_EFI => Some("efi"),
        _ => None,
    }
}

fn machine_name(machine: u16) -> Option<&'static str> {
    match machine {
        0x014c => Some("IA32"),
        0x8664 => Some("X64"),
        0xaa64 => Some("AARCH64"),
        0x01c2 => Some("ARMTHUMB_MIXED"),
        0x0ebc => Some("EBC"),
        0x5064 => Some("RISCV64"),
        0x6264 => Some("LOONGARCH64"),
        _ => None,
    }
}

fn subsystem_name(subsystem: u16) -> Option<&'static str> {
    match subsystem {
        10 => Some("efi-application"),
        11 => Some("efi-boot-service-driver"),
        12 => Some("efi-runtime-driver"),
        _ => None,
    }
}

fn describe(cx: &mut Cx<'_>, image: &Image) -> Result<()> {
    cx.attr("vendorId", format!("0x{:04x}", image.vendor));
    cx.attr("deviceId", format!("0x{:04x}", image.device));
    let [interface, subclass, base] = image.class;
    cx.attr(
        "classCode",
        format!("0x{base:02x}{subclass:02x}{interface:02x}"),
    );
    cx.attr("pcirRevision", image.revision);
    cx.attr("codeRevision", format!("0x{:04x}", image.code_revision));
    cx.attr("codeType", image.code_type);
    cx.attr_opt("codeTypeName", code_type_name(image.code_type));
    cx.attr("lastImage", image.last);
    if image.code_type != CODE_EFI {
        return Ok(());
    }
    efi(cx)
}

/// The EFI ROM header at the start of a UEFI image, and the driver behind it.
fn efi(cx: &mut Cx<'_>) -> Result<()> {
    let data = cx.data().clone();
    let mut reader = Reader::new(&data);
    reader.skip(2)?;
    let initialization = u64::from(reader.u16_le()?) * BLOCK;
    if reader.u32_le()? != EFI_SIGNATURE {
        return Err(Error::malformed("the EFI ROM header has no signature"));
    }
    let subsystem = reader.u16_le()?;
    let machine = reader.u16_le()?;
    let compression = reader.u16_le()?;
    reader.seek(0x16)?;
    let header = u64::from(reader.u16_le()?);
    cx.attr("subsystem", subsystem);
    cx.attr_opt("subsystemName", subsystem_name(subsystem));
    cx.attr("machine", format!("0x{machine:04x}"));
    cx.attr_opt("machineName", machine_name(machine));
    cx.attr("compressionType", compression);
    cx.attr("efiImageHeaderOffset", header);
    let end = initialization.min(data.len() as u64);
    if header >= end {
        return Err(Error::malformed("the driver lies outside the image"));
    }
    let child = Child::new(Kind::Section, "efi-driver").name("driver");
    cx.child(child, header, end - header, |cx| match compression {
        0 => cx.descend(Mode::Exact),
        1 => {
            let packed = cx.data().clone();
            let decoded = cx.decode(Algo::Efi, &packed)?;
            cx.set_decoded(Algo::Efi, decoded.data);
            cx.descend(Mode::Exact)
        }
        other => Err(Error::new(
            Code::CompressionUnsupported,
            format!("EFI ROM compression type {other} is not supported"),
        )),
    })
}
