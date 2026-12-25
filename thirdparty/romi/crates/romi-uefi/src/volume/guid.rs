//! The GUIDs of firmware volumes, files and sections.

use romi_core::{Reader, Result};
use std::fmt;

/// A GUID as it is stored: the first three fields are little-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    pub fn read(reader: &mut Reader<'_>) -> Result<Self> {
        reader.array().map(Guid)
    }

    /// From the fields of the usual notation.
    pub const fn new(a: u32, b: u16, c: u16, d: [u8; 8]) -> Self {
        let a = a.to_le_bytes();
        let b = b.to_le_bytes();
        let c = c.to_le_bytes();
        Guid([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5],
            d[6], d[7],
        ])
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a0, a1, a2, a3, b0, b1, c0, c1, d @ ..] = self.0;
        write!(
            f,
            "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-",
            u32::from_le_bytes([a0, a1, a2, a3]),
            u16::from_le_bytes([b0, b1]),
            u16::from_le_bytes([c0, c1]),
            d[0],
            d[1],
        )?;
        d.iter()
            .skip(2)
            .try_for_each(|byte| write!(f, "{byte:02X}"))
    }
}

macro_rules! guids {
    ($($name:ident = $a:literal $b:literal $c:literal [$($d:literal)*];)*) => {$(
        pub const $name: Guid = Guid::new($a, $b, $c, [$($d),*]);
    )*};
}

guids! {
    // EFI_FIRMWARE_FILE_SYSTEM_GUID and its successors (PI volume 3).
    FFS1 = 0x7a9354d9 0x0468 0x444a [0x81 0xce 0x0b 0xf6 0x17 0xd8 0x90 0xdf];
    FFS2 = 0x8c8ce578 0x8a3d 0x4f1c [0x99 0x35 0x89 0x61 0x85 0xc3 0x2d 0xd3];
    FFS3 = 0x5473c07a 0x3dcb 0x4dca [0xbd 0x6f 0x1e 0x96 0x89 0xe7 0x34 0x9a];
    // EFI_SYSTEM_NV_DATA_FV_GUID, the volume that holds the variable store.
    NV_DATA = 0xfff12b8d 0x7696 0x4c8b [0xa9 0x85 0x27 0x47 0x07 0x5b 0x4f 0x50];
    // GUID-defined sections that EDK II writes.
    LZMA = 0xee4e5898 0x3914 0x4259 [0x9d 0x6e 0xdc 0x7b 0xd7 0x94 0x03 0xcf];
    LZMA_X86 = 0xd42ae6bd 0x1352 0x4bfb [0x90 0x9a 0xca 0x72 0xa6 0xea 0xe8 0x89];
    TIANO = 0xa31280ad 0x481e 0x41b6 [0x95 0xe8 0x12 0x7f 0x4c 0x98 0x47 0x79];
    BROTLI = 0x3d532050 0x5cda 0x4fd0 [0x87 0x9e 0x0f 0x7f 0x63 0x0d 0x5a 0xfb];
    CRC32 = 0xfc1bcdb0 0x7d31 0x49aa [0x93 0x6a 0xa4 0x60 0x0d 0x9d 0xd0 0x83];
}
