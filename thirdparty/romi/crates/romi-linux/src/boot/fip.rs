//! The Firmware Image Package of Trusted Firmware-A, a table of contents keyed
//! by UUID (docs/design/firmware-design.rst). The names of the entries are
//! those of `include/tools_share/firmware_image_package.h` and `fiptool`,
//! both BSD-3-Clause.

use crate::boot::compressed;
use romi_core::{
    Child, Code, Confidence, Cx, Error, Format, Kind, Magic, Match, Origin, Parser, Reader,
    Registry, Result, uuid,
};

const MAGIC: &[u8] = &0xaa64_0001_u32.to_le_bytes();
const MAGICS: &[Magic] = &[Magic {
    bytes: MAGIC,
    offset: 0,
    align: 4,
}];
const MAX_ENTRIES: usize = 256;
/// Longest table that is followed to its end.
const MAX_TABLE: usize = 4096;

#[cfg(test)]
mod tests;

pub(super) fn register(registry: &mut Registry) {
    registry.add(Fip);
}

struct Fip;

struct Entry {
    uuid: [u8; 16],
    offset: u64,
    size: u64,
    flags: u64,
}

struct Toc {
    serial: u32,
    flags: u64,
    entries: Vec<Entry>,
    /// Whether the table holds more entries than are kept.
    more: bool,
    /// Size of the package, from the offset of the terminating entry.
    size: u64,
    /// Bytes of the table itself.
    length: u64,
}

fn toc(data: &[u8]) -> Result<Toc> {
    let mut reader = Reader::new(data);
    if reader.take(4)? != MAGIC {
        return Err(Error::malformed("not a firmware image package"));
    }
    let serial = reader.u32_le()?;
    let header_flags = reader.u64_le()?;
    let mut entries = Vec::new();
    for count in 0..=MAX_TABLE {
        let uuid = reader.array()?;
        let offset = reader.u64_le()?;
        let size = reader.u64_le()?;
        let flags = reader.u64_le()?;
        if uuid == [0; 16] {
            return Ok(Toc {
                serial,
                flags: header_flags,
                size: offset,
                length: reader.pos() as u64,
                more: count > MAX_ENTRIES,
                entries,
            });
        }
        if entries.len() < MAX_ENTRIES {
            entries.push(Entry {
                uuid,
                offset,
                size,
                flags,
            });
        }
    }
    Err(Error::new(
        Code::ItemLimit,
        "the package table does not end",
    ))
}

/// UUID, fiptool option name and description of the known entries.
const KNOWN: &[([u8; 16], &str, &str)] = &[
    (
        [
            0x65, 0x92, 0x27, 0x03, 0x2f, 0x74, 0xe6, 0x44, 0x8d, 0xff, 0x57, 0x9a, 0xc1, 0xff,
            0x06, 0x10,
        ],
        "scp-fwu-cfg",
        "SCP Firmware Updater Configuration FWU SCP_BL2U",
    ),
    (
        [
            0x60, 0xb3, 0xeb, 0x37, 0xc1, 0xe5, 0xea, 0x41, 0x9d, 0xf3, 0x19, 0xed, 0xa1, 0x1f,
            0x68, 0x01,
        ],
        "ap-fwu-cfg",
        "AP Firmware Updater Configuration BL2U",
    ),
    (
        [
            0x4f, 0x51, 0x1d, 0x11, 0x2b, 0xe5, 0x4e, 0x49, 0xb4, 0xc5, 0x83, 0xc2, 0xf7, 0x15,
            0x84, 0x0a,
        ],
        "fwu",
        "Firmware Updater NS_BL2U",
    ),
    (
        [
            0x71, 0x40, 0x8a, 0xb2, 0x18, 0xd6, 0x87, 0x4c, 0x8b, 0x2e, 0xc6, 0xdc, 0xcd, 0x50,
            0xf0, 0x96,
        ],
        "fwu-cert",
        "Non-Trusted Firmware Updater certificate",
    ),
    (
        [
            0x5f, 0xf9, 0xec, 0x0b, 0x4d, 0x22, 0x3e, 0x4d, 0xa5, 0x44, 0xc3, 0x9d, 0x81, 0xc7,
            0x3f, 0x0a,
        ],
        "tb-fw",
        "Trusted Boot Firmware BL2",
    ),
    (
        [
            0x97, 0x66, 0xfd, 0x3d, 0x89, 0xbe, 0xe8, 0x49, 0xae, 0x5d, 0x78, 0xa1, 0x40, 0x60,
            0x82, 0x13,
        ],
        "scp-fw",
        "SCP Firmware SCP_BL2",
    ),
    (
        [
            0x47, 0xd4, 0x08, 0x6d, 0x4c, 0xfe, 0x98, 0x46, 0x9b, 0x95, 0x29, 0x50, 0xcb, 0xbd,
            0x5a, 0x00,
        ],
        "soc-fw",
        "EL3 Runtime Firmware BL31",
    ),
    (
        [
            0x05, 0xd0, 0xe1, 0x89, 0x53, 0xdc, 0x13, 0x47, 0x8d, 0x2b, 0x50, 0x0a, 0x4b, 0x7a,
            0x3e, 0x38,
        ],
        "tos-fw",
        "Secure Payload BL32 (Trusted OS)",
    ),
    (
        [
            0x0b, 0x70, 0xc2, 0x9b, 0x2a, 0x5a, 0x78, 0x40, 0x9f, 0x65, 0x0a, 0x56, 0x82, 0x73,
            0x82, 0x88,
        ],
        "tos-fw-extra1",
        "Secure Payload BL32 Extra1 (Trusted OS Extra1)",
    ),
    (
        [
            0x8e, 0xa8, 0x7b, 0xb1, 0xcf, 0xa2, 0x3f, 0x4d, 0x85, 0xfd, 0xe7, 0xbb, 0xa5, 0x02,
            0x20, 0xd9,
        ],
        "tos-fw-extra2",
        "Secure Payload BL32 Extra2 (Trusted OS Extra2)",
    ),
    (
        [
            0xd6, 0xd0, 0xee, 0xa7, 0xfc, 0xea, 0xd5, 0x4b, 0x97, 0x82, 0x99, 0x34, 0xf2, 0x34,
            0xb6, 0xe4,
        ],
        "nt-fw",
        "Non-Trusted Firmware BL33",
    ),
    (
        [
            0x6c, 0x07, 0x62, 0xa6, 0x12, 0xf2, 0x4b, 0x56, 0x92, 0xcb, 0xba, 0x8f, 0x63, 0x36,
            0x06, 0xd9,
        ],
        "rmm-fw",
        "Realm Monitor Management Firmware",
    ),
    (
        [
            0x58, 0x07, 0xe1, 0x6a, 0x84, 0x59, 0x47, 0xbe, 0x8e, 0xd5, 0x64, 0x8e, 0x8d, 0xdd,
            0xab, 0x0e,
        ],
        "fw-config",
        "FW_CONFIG",
    ),
    (
        [
            0x08, 0xb8, 0xf1, 0xd9, 0xc9, 0xcf, 0x93, 0x49, 0xa9, 0x62, 0x6f, 0xbc, 0x6b, 0x72,
            0x65, 0xcc,
        ],
        "hw-config",
        "HW_CONFIG",
    ),
    (
        [
            0x6c, 0x04, 0x58, 0xff, 0xaf, 0x6b, 0x7d, 0x4f, 0x82, 0xed, 0xaa, 0x27, 0xbc, 0x69,
            0xbf, 0xd2,
        ],
        "tb-fw-config",
        "TB_FW_CONFIG",
    ),
    (
        [
            0x99, 0x79, 0x81, 0x4b, 0x03, 0x76, 0xfb, 0x46, 0x8c, 0x8e, 0x8d, 0x26, 0x7f, 0x78,
            0x59, 0xe0,
        ],
        "soc-fw-config",
        "SOC_FW_CONFIG",
    ),
    (
        [
            0x26, 0x25, 0x7c, 0x1a, 0xdb, 0xc6, 0x7f, 0x47, 0x8d, 0x96, 0xc4, 0xc4, 0xb0, 0x24,
            0x80, 0x21,
        ],
        "tos-fw-config",
        "TOS_FW_CONFIG",
    ),
    (
        [
            0x28, 0xda, 0x98, 0x15, 0x93, 0xe8, 0x7e, 0x44, 0xac, 0x66, 0x1a, 0xaf, 0x80, 0x15,
            0x50, 0xf9,
        ],
        "nt-fw-config",
        "NT_FW_CONFIG",
    ),
    (
        [
            0x86, 0x2d, 0x1d, 0x72, 0xf8, 0x60, 0xe4, 0x11, 0x92, 0x0b, 0x8b, 0xe7, 0x62, 0x16,
            0x0f, 0x24,
        ],
        "rot-cert",
        "Root Of Trust key certificate",
    ),
    (
        [
            0x82, 0x7e, 0xe8, 0x90, 0xf8, 0x60, 0xe4, 0x11, 0xa1, 0xb4, 0x77, 0x7a, 0x21, 0xb4,
            0xf9, 0x4c,
        ],
        "trusted-key-cert",
        "Trusted key certificate",
    ),
    (
        [
            0x02, 0x42, 0x21, 0xa1, 0xf8, 0x60, 0xe4, 0x11, 0x8d, 0x9b, 0xf3, 0x3c, 0x0e, 0x15,
            0xa0, 0x14,
        ],
        "scp-fw-key-cert",
        "SCP Firmware key certificate",
    ),
    (
        [
            0x8a, 0xb8, 0xbe, 0xcc, 0xf9, 0x60, 0xe4, 0x11, 0x9a, 0xd0, 0xeb, 0x48, 0x22, 0xd8,
            0xdc, 0xf8,
        ],
        "soc-fw-key-cert",
        "SoC Firmware key certificate",
    ),
    (
        [
            0x94, 0x77, 0xd6, 0x03, 0xfb, 0x60, 0xe4, 0x11, 0x85, 0xdd, 0xb7, 0x10, 0x5b, 0x8c,
            0xee, 0x04,
        ],
        "tos-fw-key-cert",
        "Trusted OS Firmware key certificate",
    ),
    (
        [
            0x8a, 0xd5, 0x83, 0x2a, 0xfb, 0x60, 0xe4, 0x11, 0x8a, 0xaf, 0xdf, 0x30, 0xbb, 0xc4,
            0x98, 0x59,
        ],
        "nt-fw-key-cert",
        "Non-Trusted Firmware key certificate",
    ),
    (
        [
            0xd6, 0xe2, 0x69, 0xea, 0x5d, 0x63, 0xe4, 0x11, 0x8d, 0x8c, 0x9f, 0xba, 0xbe, 0x99,
            0x56, 0xa5,
        ],
        "tb-fw-cert",
        "Trusted Boot Firmware BL2 certificate",
    ),
    (
        [
            0x44, 0xbe, 0x6f, 0x04, 0x5e, 0x63, 0xe4, 0x11, 0xb2, 0x8b, 0x73, 0xd8, 0xea, 0xae,
            0x96, 0x56,
        ],
        "scp-fw-cert",
        "SCP Firmware content certificate",
    ),
    (
        [
            0xe2, 0xb2, 0x0c, 0x20, 0x5e, 0x63, 0xe4, 0x11, 0x9c, 0xe8, 0xab, 0xcc, 0xf9, 0x2b,
            0xb6, 0x66,
        ],
        "soc-fw-cert",
        "SoC Firmware content certificate",
    ),
    (
        [
            0xa4, 0x9f, 0x44, 0x11, 0x5e, 0x63, 0xe4, 0x11, 0x87, 0x28, 0x3f, 0x05, 0x72, 0x2a,
            0xf3, 0x3d,
        ],
        "tos-fw-cert",
        "Trusted OS Firmware content certificate",
    ),
    (
        [
            0x8e, 0xc4, 0xc1, 0xf3, 0x5d, 0x63, 0xe4, 0x11, 0xa7, 0xa9, 0x87, 0xee, 0x40, 0xb2,
            0x3f, 0xa7,
        ],
        "nt-fw-cert",
        "Non-Trusted Firmware content certificate",
    ),
    (
        [
            0x77, 0x6d, 0xfd, 0x44, 0x86, 0x97, 0x4c, 0x3b, 0x91, 0xeb, 0xc1, 0x3e, 0x02, 0x5a,
            0x2a, 0x6f,
        ],
        "sip-sp-cert",
        "SiP owned Secure Partition content certificate",
    ),
    (
        [
            0xdd, 0xcb, 0xbf, 0x4a, 0xca, 0xd6, 0x11, 0xea, 0x87, 0xd0, 0x02, 0x42, 0xac, 0x13,
            0x00, 0x03,
        ],
        "plat-sp-cert",
        "Platform owned Secure Partition content certificate",
    ),
    (
        [
            0x36, 0xd8, 0x3d, 0x85, 0x76, 0x1d, 0x4d, 0xaf, 0x96, 0xf1, 0xcd, 0x99, 0xd6, 0x56,
            0x9b, 0x00,
        ],
        "cca-cert",
        "CCA Content Certificate",
    ),
    (
        [
            0x52, 0x22, 0x2d, 0x31, 0x82, 0x0f, 0x49, 0x4d, 0x8b, 0xbc, 0xea, 0x68, 0x25, 0xd3,
            0xc3, 0x5a,
        ],
        "core-swd-cert",
        "Core Secure World Key Certificate",
    ),
    (
        [
            0xd4, 0x3c, 0xd9, 0x02, 0x5b, 0x9f, 0x41, 0x2e, 0x8a, 0xc6, 0x92, 0xb6, 0xd1, 0x8b,
            0xe6, 0x0d,
        ],
        "plat-key-cert",
        "Platform Key Certificate",
    ),
];

impl Parser for Fip {
    fn format(&self) -> Format {
        Format {
            id: "fip",
            kind: Kind::Image,
            version: 1,
            description: "Trusted Firmware-A Firmware Image Package",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let toc = toc(data).ok()?;
        let plausible = toc.serial != 0
            && toc.size >= toc.length
            && toc.entries.iter().all(|entry| {
                entry.offset >= toc.length
                    && entry
                        .offset
                        .checked_add(entry.size)
                        .is_some_and(|end| end <= toc.size)
            });
        plausible.then(|| Match::new(Confidence::High, Some(toc.size)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let mut toc = toc(&data)?;
        cx.attr("serialNumber", format!("0x{:08x}", toc.serial));
        cx.attr("flags", format!("0x{:016x}", toc.flags));
        if toc.more {
            cx.diag(Error::new(Code::ItemLimit, "too many package entries"));
        }
        toc.entries.sort_by_key(|entry| entry.offset);
        let mut used = 0;
        for entry in toc.entries {
            cx.tick()?;
            if entry.offset < used {
                cx.diag(Error::malformed("two package entries overlap"));
                continue;
            }
            used = entry.offset.saturating_add(entry.size);
            let known = KNOWN.iter().find(|known| known.0 == entry.uuid);
            let name = known.map_or_else(|| uuid(&entry.uuid), |known| known.1.to_owned());
            let child = Child::new(Kind::Blob, "unknown").name(name);
            let result = cx.child(child, entry.offset, entry.size, |cx| {
                cx.attr("typeUuid", uuid(&entry.uuid));
                cx.attr_opt("description", known.map(|known| known.2));
                if entry.flags != 0 {
                    cx.attr("tocFlags", format!("0x{:016x}", entry.flags));
                }
                compressed::content(cx)
            });
            cx.keep(result)?;
        }
        Ok(())
    }
}
