//! A small firmware volume, built by hand after volume 3 of the PI
//! specification, inside a gzip stream.

use std::io::Write;

const FFS2: [u8; 16] = [
    0x78, 0xe5, 0x8c, 0x8c, 0x3d, 0x8a, 0x1c, 0x4f, 0x99, 0x35, 0x89, 0x61, 0x85, 0xc3, 0x2d, 0xd3,
];
/// The file GUID of `UefiPxeBcDxe` in EDK II.
const PXE: [u8; 16] = [
    0xda, 0x9f, 0x5e, 0xb9, 0xde, 0x26, 0xd2, 0x48, 0x88, 0x07, 0x1f, 0x91, 0x07, 0xac, 0x5e, 0x3a,
];

fn size24(size: usize) -> [u8; 3] {
    let [a, b, c, _] = (size as u32).to_le_bytes();
    [a, b, c]
}

fn section(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = size24(body.len() + 4).to_vec();
    out.push(kind);
    out.extend(body);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// A driver with a name and a raw section.
fn file() -> Vec<u8> {
    let mut body = section(0x15, &utf16("UefiPxeBcDxe"));
    body.extend(section(0x19, b"PXE boot\0\0\0\0"));
    let mut header = PXE.to_vec();
    header.extend([0, 0xaa, 0x07, 0x00]);
    header.extend(size24(24 + body.len()));
    header.push(0);
    let sum = header.iter().enumerate().filter(|(at, _)| *at != 17);
    header[16] = sum.fold(0, |sum: u8, (_, byte)| sum.wrapping_sub(*byte));
    // The state has inverted polarity in erased flash.
    header.push(0);
    header[23] = 0xf8;
    header.truncate(24);
    header.extend(body);
    header.resize(header.len().next_multiple_of(8), 0xff);
    header
}

fn volume() -> Vec<u8> {
    const SIZE: usize = 0x400;
    let mut out = vec![0; 16];
    out.extend(FFS2);
    out.extend((SIZE as u64).to_le_bytes());
    out.extend(b"_FVH");
    out.extend(0x0004_feff_u32.to_le_bytes());
    out.extend([0x48, 0, 0, 0, 0, 0, 0, 2]);
    out.extend(1_u32.to_le_bytes());
    out.extend((SIZE as u32).to_le_bytes());
    out.extend([0; 8]);
    let words = out
        .as_chunks::<2>()
        .0
        .iter()
        .map(|word| u16::from_le_bytes(*word));
    let sum = words.fold(0, u16::wrapping_add).wrapping_neg();
    out[0x32..0x34].copy_from_slice(&sum.to_le_bytes());
    out.extend(file());
    out.resize(SIZE, 0xff);
    out
}

pub fn firmware() -> Vec<u8> {
    let mut image = vec![0xff; 0x100];
    image.extend(volume());
    let mut gzip = flate2::GzBuilder::new().write(Vec::new(), flate2::Compression::none());
    gzip.write_all(&image).expect("memory can be written");
    gzip.finish().expect("memory can be written")
}
