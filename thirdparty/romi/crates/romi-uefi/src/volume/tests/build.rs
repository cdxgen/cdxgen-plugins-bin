//! Builds small volumes and images for the tests.

use super::super::guid::{self, Guid};
use super::super::sections::crc32;

pub fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

pub fn pad_to(mut data: Vec<u8>, align: usize, fill: u8) -> Vec<u8> {
    data.resize(data.len().next_multiple_of(align), fill);
    data
}

pub fn section(kind: u8, body: &[u8]) -> Vec<u8> {
    let size = (body.len() + 4) as u32;
    let mut out = size.to_le_bytes()[..3].to_vec();
    out.push(kind);
    out.extend(body);
    out
}

/// A section with the extended size field.
pub fn large_section(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xff, 0xff, 0xff, kind];
    out.extend((body.len() as u32 + 8).to_le_bytes());
    out.extend(body);
    out
}

pub fn sections(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out = pad_to(out, 4, 0);
        out.extend(part);
    }
    out
}

pub fn ui(name: &str) -> Vec<u8> {
    section(0x15, &utf16(name))
}

pub fn version(build: u16, text: &str) -> Vec<u8> {
    let mut body = build.to_le_bytes().to_vec();
    body.extend(utf16(text));
    section(0x14, &body)
}

pub fn guid_defined(definition: Guid, attributes: u16, header: &[u8], data: &[u8]) -> Vec<u8> {
    let mut body = definition.0.to_vec();
    body.extend((24 + header.len() as u16).to_le_bytes());
    body.extend(attributes.to_le_bytes());
    body.extend(header);
    body.extend(data);
    section(0x02, &body)
}

pub fn crc_section(data: &[u8]) -> Vec<u8> {
    guid_defined(guid::CRC32, 0x02, &crc32(data).to_le_bytes(), data)
}

/// Options of one file.
#[derive(Clone)]
pub struct File {
    pub guid: Guid,
    pub kind: u8,
    pub body: Vec<u8>,
    pub attributes: u8,
    /// As if the erase polarity were zero.
    pub state: u8,
    pub large: bool,
}

impl File {
    pub fn new(guid: Guid, kind: u8, body: Vec<u8>) -> Self {
        Self {
            guid,
            kind,
            body,
            attributes: 0,
            state: 0x07,
            large: false,
        }
    }

    pub fn bytes(&self, erased: u8) -> Vec<u8> {
        let header = if self.large { 32 } else { 24 };
        let size = header + self.body.len();
        let attributes = self.attributes | u8::from(self.large);
        let mut out = self.guid.0.to_vec();
        out.extend([0, 0, self.kind, attributes]);
        let short = if self.large { 0 } else { size as u32 };
        out.extend(&short.to_le_bytes()[..3]);
        out.push(0);
        if self.large {
            out.extend((size as u64).to_le_bytes());
        }
        out[17] = if attributes & 0x40 != 0 {
            0u8.wrapping_sub(self.body.iter().fold(0, |a, b| a.wrapping_add(*b)))
        } else {
            0xaa
        };
        // The data checksum and the state do not count.
        let sum = out.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        out[16] = 0u8.wrapping_sub(sum.wrapping_sub(out[17]));
        out[23] = self.state ^ erased;
        out.extend(&self.body);
        out
    }
}

pub fn pad_file(length: usize) -> File {
    File::new(Guid([0xff; 16]), 0xf0, vec![0xff; length])
}

/// A volume with erase polarity one unless `erased` is zero.
pub struct Volume {
    pub file_system: Guid,
    pub erased: u8,
    pub name: Option<Guid>,
    pub files: Vec<File>,
    pub free: usize,
}

impl Volume {
    pub fn new(files: Vec<File>) -> Self {
        Self {
            file_system: guid::FFS2,
            erased: 0xff,
            name: None,
            files,
            free: 64,
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        const HEADER: usize = 72;
        let mut body = Vec::new();
        let ext_offset = self.name.map(|name| {
            body.extend(name.0);
            body.extend(20u32.to_le_bytes());
            HEADER
        });
        for file in &self.files {
            body = pad_to(body, 8, self.erased);
            body.extend(file.bytes(self.erased));
        }
        body = pad_to(body, 8, self.erased);
        body.resize(body.len() + self.free, self.erased);
        raw_volume(
            self.file_system,
            if self.erased == 0xff { 0x800 } else { 0 },
            ext_offset.unwrap_or(0) as u16,
            &body,
        )
    }
}

/// A volume header of 72 bytes followed by `body`.
pub fn raw_volume(file_system: Guid, attributes: u32, ext_offset: u16, body: &[u8]) -> Vec<u8> {
    let length = 72 + body.len();
    let mut out = vec![0; 16];
    out.extend(file_system.0);
    out.extend((length as u64).to_le_bytes());
    out.extend(b"_FVH");
    out.extend(attributes.to_le_bytes());
    out.extend(72u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(ext_offset.to_le_bytes());
    out.extend([0, 2]);
    out.extend(1u32.to_le_bytes());
    out.extend((length as u32).to_le_bytes());
    out.extend([0; 8]);
    seal(&mut out);
    out.extend(body);
    out
}

/// Sets the header checksum of a volume.
pub fn seal(volume: &mut [u8]) {
    volume[50..52].fill(0);
    let words = volume[..72].as_chunks::<2>().0;
    let sum = words
        .iter()
        .fold(0u16, |a, w| a.wrapping_add(u16::from_le_bytes(*w)));
    volume[50..52].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
}

fn put(data: &mut [u8], at: usize, value: &[u8]) {
    data[at..at + value.len()].copy_from_slice(value);
}

/// Name, virtual size, content.
pub type ImageSection<'a> = (&'a str, &'a [u8]);

/// A PE32+ image for AArch64 whose sections sit at their virtual addresses.
pub fn pe(subsystem: u16, debug_path: Option<&str>, extra: &[ImageSection<'_>]) -> Vec<u8> {
    let debug: Vec<u8> = debug_path.map_or(Vec::new(), |path| {
        let mut record = b"RSDS".to_vec();
        record.extend([0; 20]);
        record.extend(path.as_bytes());
        record.push(0);
        record
    });
    let mut parts: Vec<(&str, Vec<u8>)> = vec![(".text", vec![0x1f; 32])];
    parts.extend(extra.iter().map(|(name, data)| (*name, data.to_vec())));
    let debug_at = 0x200 * (parts.len() + 1);
    if debug_path.is_some() {
        let mut block = vec![0; 28];
        put(&mut block, 12, &2u32.to_le_bytes());
        put(&mut block, 16, &(debug.len() as u32).to_le_bytes());
        put(&mut block, 20, &(debug_at as u32 + 28).to_le_bytes());
        put(&mut block, 24, &(debug_at as u32 + 28).to_le_bytes());
        block.extend(&debug);
        parts.push((".debug", block));
    }

    let mut out = vec![0; 0x200];
    put(&mut out, 0, b"MZ");
    put(&mut out, 0x3c, &0x40u32.to_le_bytes());
    put(&mut out, 0x40, b"PE\0\0");
    put(&mut out, 0x44, &0xaa64u16.to_le_bytes());
    put(&mut out, 0x46, &(parts.len() as u16).to_le_bytes());
    put(&mut out, 0x54, &240u16.to_le_bytes());
    let optional = 0x58;
    put(&mut out, optional, &0x20bu16.to_le_bytes());
    put(&mut out, optional + 60, &0x200u32.to_le_bytes());
    put(&mut out, optional + 68, &subsystem.to_le_bytes());
    put(&mut out, optional + 108, &16u32.to_le_bytes());
    if debug_path.is_some() {
        put(
            &mut out,
            optional + 112 + 6 * 8,
            &(debug_at as u32).to_le_bytes(),
        );
        put(&mut out, optional + 112 + 6 * 8 + 4, &28u32.to_le_bytes());
    }
    for (index, (name, data)) in parts.iter().enumerate() {
        let header = optional + 240 + index * 40;
        let address = 0x200 * (index + 1);
        put(&mut out, header, name.as_bytes());
        put(&mut out, header + 8, &(data.len() as u32).to_le_bytes());
        put(&mut out, header + 12, &(address as u32).to_le_bytes());
        put(
            &mut out,
            header + 16,
            &(data.len().next_multiple_of(0x200) as u32).to_le_bytes(),
        );
        put(&mut out, header + 20, &(address as u32).to_le_bytes());
        out.resize(address, 0);
        out.extend(data);
        out = pad_to(out, 0x200, 0);
    }
    out
}

/// A TE image as GenFw writes it: the headers of the original image, 0x200
/// bytes here, are replaced by 40 bytes, and offsets are not changed.
pub fn te(debug_path: &str) -> Vec<u8> {
    const STRIPPED: u16 = 0x200;
    let mut record = b"NB10".to_vec();
    record.extend([0; 12]);
    record.extend(debug_path.as_bytes());
    record.push(0);
    let data_at = 40 + 40;
    let original = u32::from(STRIPPED) + 40;
    let mut out = b"VZ".to_vec();
    out.extend(0x8664u16.to_le_bytes());
    out.extend([1, 11]);
    out.extend(STRIPPED.to_le_bytes());
    out.extend([0; 16]);
    out.extend([0; 8]);
    out.extend(original.to_le_bytes());
    out.extend(28u32.to_le_bytes());
    out.extend(b".text\0\0\0");
    let size = (28 + record.len()) as u32;
    out.extend(size.to_le_bytes());
    out.extend(original.to_le_bytes());
    out.extend(size.to_le_bytes());
    out.extend(original.to_le_bytes());
    out.extend([0; 16]);
    assert_eq!(out.len(), data_at);
    let mut entry = vec![0; 28];
    put(&mut entry, 12, &2u32.to_le_bytes());
    put(&mut entry, 16, &(record.len() as u32).to_le_bytes());
    put(&mut entry, 24, &(original + 28).to_le_bytes());
    out.extend(entry);
    out.extend(record);
    out
}
