//! The uSWID container of the Firmware Embedded SBOM specification: a header
//! with a 16-byte magic, so that an SBOM can be found anywhere in an image, and
//! a payload that may be compressed. Versions 1 to 5 of the header are read, as
//! the README of python-uswid describes them.

use romi_core::{
    Algo, Child, Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Mode, Origin, Parser,
    Reader, Result,
};

const MAGIC: &[u8] = &[
    0x53, 0x42, 0x4f, 0x4d, 0xd6, 0xba, 0x2e, 0xac, 0xa3, 0xe6, 0x7a, 0x52, 0xaa, 0xee, 0x3b, 0xaf,
];
const MAGICS: &[Magic] = &[Magic {
    bytes: MAGIC,
    offset: 0,
    align: 1,
}];

/// The smallest header of each version.
const fn header_length(version: u8) -> u16 {
    match version {
        1 => 23,
        2 => 24,
        3 => 25,
        4 => 26,
        _ => 42,
    }
}

struct Header {
    version: u8,
    header_size: u16,
    payload_size: u32,
    flags: u8,
    /// The compression type, which versions 1 and 2 do not have.
    compression: Option<u8>,
    payload_format: u8,
    source_guid: Option<String>,
}

impl Header {
    fn read(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::at(data, MAGIC.len())?;
        let version = reader.u8()?;
        let header_size = reader.u16_le()?;
        let payload_size = reader.u32_le()?;
        let flags = if version >= 2 { reader.u8()? } else { 0 };
        let compression = (version >= 3).then(|| reader.u8()).transpose()?;
        let payload_format = if version >= 4 { reader.u8()? } else { 0 };
        let source_guid = (version >= 5)
            .then(|| reader.array().map(guid))
            .transpose()?
            .flatten();
        Ok(Self {
            version,
            header_size,
            payload_size,
            flags,
            compression,
            payload_format,
            source_guid,
        })
    }

    fn plausible(&self) -> bool {
        self.version >= 1 && self.header_size >= header_length(self.version)
    }

    /// The compression of the payload. Version 2 only has the flag, which
    /// means zlib.
    fn algorithm(&self) -> Result<Option<Algo>> {
        let compressed = self.flags & 0x01 != 0;
        Ok(match self.compression {
            None => compressed.then_some(Algo::Zlib),
            Some(_) if !compressed => None,
            Some(0) => None,
            Some(1) => Some(Algo::Zlib),
            Some(2) => Some(Algo::Xz),
            Some(3) => Some(Algo::Lzma),
            Some(kind) => {
                return Err(Error::new(
                    Code::CompressionUnsupported,
                    format!("the compression type {kind} is not known"),
                ));
            }
        })
    }
}

/// An EFI GUID, or nothing when it is all zero.
fn guid(bytes: [u8; 16]) -> Option<String> {
    if bytes == [0; 16] {
        return None;
    }
    let [a, b, c, d, e, f, g, h, rest @ ..] = bytes;
    let tail: String = rest.iter().map(|byte| format!("{byte:02X}")).collect();
    let (clock, node) = tail.split_at_checked(4)?;
    Some(format!(
        "{:08X}-{:04X}-{:04X}-{clock}-{node}",
        u32::from_le_bytes([a, b, c, d]),
        u16::from_le_bytes([e, f]),
        u16::from_le_bytes([g, h]),
    ))
}

pub(crate) struct Uswid;

impl Parser for Uswid {
    fn format(&self) -> Format {
        Format {
            id: "uswid",
            kind: Kind::Image,
            version: 1,
            description: "uSWID container of the Firmware Embedded SBOM specification",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let header = Header::read(data).ok().filter(Header::plausible)?;
        let size = u64::from(header.header_size) + u64::from(header.payload_size);
        Some(Match::new(Confidence::High, Some(size)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let header = Header::read(&data)?;
        if !header.plausible() {
            return Err(Error::malformed(
                "the header is shorter than its version needs",
            ));
        }
        cx.attr("headerVersion", header.version);
        cx.attr("headerSize", header.header_size);
        cx.attr("payloadSize", header.payload_size);
        cx.attr("flags", format!("0x{:02x}", header.flags));
        cx.attr_opt("sourceGuid", header.source_guid.clone());
        if header.version > 5 {
            cx.diag(Error::new(
                Code::FormatUnsupported,
                "the header has a newer version than is known",
            ));
        }
        let start = usize::from(header.header_size);
        let length = usize::try_from(header.payload_size).unwrap_or(usize::MAX);
        let end = start.saturating_add(length);
        if end > data.len() {
            cx.diag(Error::truncated(
                "the payload extends past the end of the data",
            ));
        }
        // Padding of the header is zero.
        let fixed = usize::from(header_length(header.version));
        let padding = data.get(fixed..start.min(data.len())).unwrap_or_default();
        if padding.iter().any(|byte| *byte != 0) {
            cx.diag(Error::malformed("the padding of the header is not zero"));
        }
        let end = end.min(data.len());
        let start = start.min(end);
        payload(cx, &header, start, end - start)?;
        cx.gap(end..data.len())
    }
}

fn payload(cx: &mut Cx<'_>, header: &Header, offset: usize, size: usize) -> Result<()> {
    let format = match header.payload_format {
        0 => "coswid",
        1 => "cyclonedx",
        2 => "spdx",
        other => {
            let message = format!("the payload format {other} is not known");
            return Err(Error::new(Code::FormatUnsupported, message));
        }
    };
    let algorithm = header.algorithm();
    cx.attr("payloadFormat", format);
    cx.attr(
        "payloadCompression",
        match &algorithm {
            Ok(algorithm) => algorithm.map_or("none", Algo::as_str),
            Err(_) => "unknown",
        },
    );
    let algorithm = algorithm?;
    let child = Child::new(Kind::Section, "uswid-payload");
    cx.child(child, offset as u64, size as u64, |cx| {
        if let Some(algorithm) = algorithm {
            let input = cx.data().clone();
            let decoded = cx.decode(algorithm, &input)?;
            cx.set_decoded(algorithm, decoded.data);
        }
        cx.descend(Mode::As(format))
    })
}
