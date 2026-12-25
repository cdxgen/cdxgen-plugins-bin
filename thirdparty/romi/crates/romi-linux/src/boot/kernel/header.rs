//! The headers of the kernel image formats, from the Linux documentation:
//! Documentation/arch/x86/boot.rst, arch/arm64/booting.rst,
//! arch/riscv/boot-image-header.rst and arch/arm/booting.rst.

use romi_core::Reader;

const ARM64_MAGIC: &[u8] = b"ARM\x64";
const RISCV_MAGIC: &[u8] = b"RSC\x05";
const ZIMAGE_MAGIC: u32 = 0x016f_2818;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Image64 {
    pub riscv: bool,
    pub text_offset: u64,
    pub image_size: u64,
    pub flags: u64,
    /// RISC-V header version.
    pub version: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BzImage {
    pub protocol: u16,
    /// Bytes of real mode code before the protected mode kernel.
    pub setup_size: usize,
    /// The size the header states, setup and protected mode code.
    pub size: usize,
    /// Offset of the version string.
    pub version_string: Option<usize>,
    /// Offset and length of the compressed kernel in the file.
    pub payload: Option<(usize, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ZImage {
    /// Size from the start to the end address in the header.
    pub size: usize,
}

/// An EFI application that decompresses the kernel it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Zboot {
    pub offset: usize,
    pub size: usize,
    pub compression: String,
}

pub(super) fn image64(data: &[u8]) -> Option<Image64> {
    let mut reader = Reader::at(data, 8).ok()?;
    let text_offset = reader.u64_le().ok()?;
    let image_size = reader.u64_le().ok()?;
    let flags = reader.u64_le().ok()?;
    let version = reader.u32_le().ok()?;
    if data.get(56..60)? == ARM64_MAGIC {
        // The words after the flags are reserved and zero.
        let reserved = data.get(32..56)?.iter().all(|byte| *byte == 0);
        return reserved.then_some(Image64 {
            riscv: false,
            text_offset,
            image_size,
            flags,
            version: 0,
        });
    }
    let riscv = data.get(56..60)? == RISCV_MAGIC && data.get(48..53)? == b"RISCV";
    riscv.then_some(Image64 {
        riscv: true,
        text_offset,
        image_size,
        flags,
        version,
    })
}

pub(super) fn bzimage(data: &[u8]) -> Option<BzImage> {
    let at16 = |offset: usize| Reader::at(data, offset).ok()?.u16_le().ok();
    let at32 = |offset: usize| Reader::at(data, offset).ok()?.u32_le().ok();
    if at16(0x1fe)? != 0xaa55 || data.get(0x202..0x206)? != b"HdrS" {
        return None;
    }
    let protocol = at16(0x206)?;
    // Zero means four sectors, for the oldest kernels.
    let sectors = match *data.get(0x1f1)? {
        0 => 4,
        sectors => usize::from(sectors),
    };
    let setup_size = (sectors + 1) * 512;
    let protected = usize::try_from(at32(0x1f4)?).ok()?.checked_mul(16)?;
    let version_string = at16(0x20e)
        .filter(|offset| *offset != 0)
        .map(|offset| usize::from(offset) + 0x200);
    let payload = (protocol >= 0x0208)
        .then(|| {
            let offset = usize::try_from(at32(0x248)?).ok()?;
            let length = usize::try_from(at32(0x24c)?).ok()?;
            (length > 0).then_some((setup_size.checked_add(offset)?, length))
        })
        .flatten();
    Some(BzImage {
        protocol,
        setup_size,
        size: setup_size.checked_add(protected)?,
        version_string,
        payload,
    })
}

pub(super) fn zimage(data: &[u8]) -> Option<ZImage> {
    let mut reader = Reader::at(data, 0x24).ok()?;
    let magic = reader.array::<4>().ok()?;
    let start = reader.array::<4>().ok()?;
    let end = reader.array::<4>().ok()?;
    // Big-endian kernels store the three words in their own byte order.
    let word = if u32::from_le_bytes(magic) == ZIMAGE_MAGIC {
        u32::from_le_bytes
    } else if u32::from_be_bytes(magic) == ZIMAGE_MAGIC {
        u32::from_be_bytes
    } else {
        return None;
    };
    let size = usize::try_from(word(end).checked_sub(word(start))?).ok()?;
    (size > 0x30).then_some(ZImage { size })
}

pub(super) fn zboot(data: &[u8]) -> Option<Zboot> {
    if data.get(..2)? != b"MZ" || data.get(4..8)? != b"zimg" {
        return None;
    }
    let mut reader = Reader::at(data, 8).ok()?;
    let offset = usize::try_from(reader.u32_le().ok()?).ok()?;
    let size = usize::try_from(reader.u32_le().ok()?).ok()?;
    let name = data.get(0x18..0x38)?;
    let compression = romi_core::lossy(name);
    (size > 0 && !compression.is_empty()).then_some(Zboot {
        offset,
        size,
        compression,
    })
}

/// Where the signature of a signed PE executable ends, which build systems
/// append after the size that the kernel header states.
pub(super) fn pe_signature_end(data: &[u8]) -> Option<usize> {
    let mut reader = Reader::at(data, 0x3c).ok()?;
    let pe = usize::try_from(reader.u32_le().ok()?).ok()?;
    let mut reader = Reader::at(data, pe).ok()?;
    if reader.take(4).ok()? != b"PE\0\0" {
        return None;
    }
    reader.skip(20).ok()?;
    // The data directories follow the optional header's fixed part, which is
    // longer for PE32+ (PE format specification).
    let fixed = match reader.u16_le().ok()? {
        0x10b => 96,
        0x20b => 112,
        _ => return None,
    };
    reader.skip(fixed - 2 - 4).ok()?;
    if reader.u32_le().ok()? < 5 {
        return None;
    }
    // The certificate table is the fifth directory and holds a file offset.
    reader.skip(4 * 8).ok()?;
    let offset = usize::try_from(reader.u32_le().ok()?).ok()?;
    let size = usize::try_from(reader.u32_le().ok()?).ok()?;
    offset.checked_add(size).filter(|_| size > 0)
}
