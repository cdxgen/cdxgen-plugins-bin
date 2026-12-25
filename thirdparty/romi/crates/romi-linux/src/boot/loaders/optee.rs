//! The header of OP-TEE's `tee.bin`, as `scripts/gen_tee_bin.py` of optee_os
//! (BSD-2-Clause) writes it.

use romi_core::{
    Child, Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Reader, Result,
};

const MAGIC: &[u8] = b"OPTE";
const MAGICS: &[Magic] = &[Magic {
    bytes: MAGIC,
    offset: 0,
    align: 4,
}];
const MAX_IMAGES: u32 = 8;

pub(super) struct Optee;

struct Header {
    version: u8,
    arch: u8,
    flags: u16,
    /// Name and size of the images that follow the header, in order.
    images: Vec<(&'static str, u32)>,
    load_address: u64,
    size: usize,
}

fn header(data: &[u8]) -> Option<Header> {
    let mut reader = Reader::new(data);
    if reader.take(4).ok()? != MAGIC {
        return None;
    }
    let version = reader.u8().ok()?;
    let arch = reader.u8().ok()?;
    let flags = reader.u16_le().ok()?;
    if arch > 1 {
        return None;
    }
    let mut images = Vec::new();
    let load_address = match version {
        1 => {
            let size = reader.u32_le().ok()?;
            let high = reader.u32_le().ok()?;
            let low = reader.u32_le().ok()?;
            let _memory = reader.u32_le().ok()?;
            let paged = reader.u32_le().ok()?;
            images.push(("pager", size));
            images.push(("paged", paged));
            u64::from(high) << 32 | u64::from(low)
        }
        2 => {
            let count = reader.u32_le().ok()?;
            if count == 0 || count > MAX_IMAGES {
                return None;
            }
            let mut first = None;
            for _ in 0..count {
                let high = reader.u32_le().ok()?;
                let low = reader.u32_le().ok()?;
                let id = reader.u32_le().ok()?;
                let size = reader.u32_le().ok()?;
                first.get_or_insert(u64::from(high) << 32 | u64::from(low));
                images.push((if id == 0 { "pager" } else { "paged" }, size));
            }
            first?
        }
        _ => return None,
    };
    Some(Header {
        version,
        arch,
        flags,
        images,
        load_address,
        size: reader.pos(),
    })
}

impl Parser for Optee {
    fn format(&self) -> Format {
        Format {
            id: "op-tee",
            kind: Kind::Image,
            version: 1,
            description: "OP-TEE OS binary with its header",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        header(data).map(|_| Match::new(Confidence::Medium, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let header = header(&data).ok_or_else(|| Error::malformed("not an OP-TEE header"))?;
        cx.attr("headerVersion", header.version);
        cx.attr("arch", if header.arch == 0 { "arm" } else { "arm64" });
        cx.attr("flags", format!("0x{:04x}", header.flags));
        cx.attr("loadAddress", format!("0x{:x}", header.load_address));
        let mut at = header.size;
        for (name, size) in header.images {
            let size = size as usize;
            if size == 0 {
                continue;
            }
            // Header-only files of the v2 layout hold no images.
            if at == data.len() {
                break;
            }
            let child = Child::new(Kind::Blob, "unknown").name(name);
            let result = cx.child(child, at, size, |_| Ok(()));
            cx.keep(result)?;
            at = at.saturating_add(size);
        }
        Ok(())
    }
}
