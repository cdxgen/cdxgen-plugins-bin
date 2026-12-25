//! The fields of an Intel flash descriptor: map, component, region and master
//! sections, as described in Intel's PCH datasheets and laid out in
//! UEFITool's `intel_flash_descriptor.h`.

use romi_core::*;

pub(super) const SIGNATURE: [u8; 4] = [0x5a, 0xa5, 0xf0, 0x0f];
pub(super) const DESCRIPTOR_SIZE: usize = 0x1000;
/// Section bases are in units of 16 bytes and lie below this.
const MAX_BASE: u8 = 0xe0;
const BLOCK: u64 = 0x1000;
/// Legacy descriptors have five regions, later ones up to sixteen.
const LEGACY_REGIONS: usize = 5;
const MAX_REGIONS: usize = 16;

pub(super) const REGION_NAMES: [&str; MAX_REGIONS] = [
    "descriptor",
    "bios",
    "me",
    "gbe",
    "pdr",
    "devExp1",
    "bios2",
    "microcode",
    "ec",
    "devExp2",
    "ie",
    "tgbe1",
    "tgbe2",
    "reserved1",
    "reserved2",
    "ptt",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Generation {
    /// ICH8 to the 9 series PCH.
    Legacy,
    /// Skylake and later.
    Current,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Region {
    pub index: usize,
    pub offset: u64,
    pub size: u64,
}

pub(super) struct Master {
    pub name: &'static str,
    pub read: u16,
    pub write: u16,
}

pub(super) struct Descriptor {
    pub signature_offset: usize,
    pub generation: Generation,
    pub components: u32,
    /// Bytes of each flash component, when the code is one that is defined.
    pub densities: Vec<u64>,
    pub regions: Vec<Region>,
    pub masters: Vec<Master>,
}

fn word(data: &[u8], at: usize) -> Result<u32> {
    Reader::at(data, at)?.u32_le()
}

pub(super) fn signature_offset(data: &[u8]) -> Option<usize> {
    [0x10, 0]
        .into_iter()
        .find(|at| data.get(*at..*at + 4) == Some(SIGNATURE.as_slice()))
}

pub(super) fn read(data: &[u8]) -> Result<Descriptor> {
    let at = signature_offset(data).ok_or_else(|| Error::malformed("no descriptor signature"))?;
    let [component_base, chips, region_base, _] = word(data, at + 4)?.to_le_bytes();
    let [master_base, masters_raw, _, _] = word(data, at + 8)?.to_le_bytes();
    if component_base > MAX_BASE
        || region_base > MAX_BASE
        || master_base > MAX_BASE
        || master_base == region_base
        || region_base == component_base
    {
        return Err(Error::malformed(
            "the descriptor map points outside its place",
        ));
    }
    let component_at = usize::from(component_base) * 16;
    let region_at = usize::from(region_base) * 16;
    let master_at = usize::from(master_base) * 16;
    let flash_components = word(data, component_at)?;
    // Legacy descriptors read at a fixed clock of zero and leave room for eight
    // regions before the masters.
    let clock = (flash_components >> 17) & 7;
    let room = master_at.saturating_sub(region_at);
    let generation = if clock != 0 || room >= MAX_REGIONS * 4 {
        Generation::Current
    } else {
        Generation::Legacy
    };

    let components = u32::from(chips & 3) + 1;
    let densities = (0..components.min(2))
        .filter_map(|index| {
            let code = match generation {
                Generation::Legacy => (flash_components >> (3 * index)) & 7,
                Generation::Current => (flash_components >> (4 * index)) & 0xf,
            };
            (code <= 7).then(|| 0x8_0000u64 << code)
        })
        .collect();

    let count = match generation {
        Generation::Legacy => LEGACY_REGIONS,
        Generation::Current => (room / 4).clamp(LEGACY_REGIONS, MAX_REGIONS),
    };
    let mut regions = Vec::new();
    for index in 0..count {
        let value = word(data, region_at + index * 4)?;
        let base = u64::from(value & 0x7fff);
        let limit = u64::from((value >> 16) & 0x7fff);
        // The descriptor region has a base and limit of zero when it is 4 KB.
        if value == u32::MAX || limit < base || (limit == 0 && index != 0) {
            continue;
        }
        regions.push(Region {
            index,
            offset: base * BLOCK,
            size: (limit - base + 1) * BLOCK,
        });
    }

    let names: &[&str] = match generation {
        Generation::Legacy => &["bios", "me", "gbe"],
        Generation::Current => &["bios", "me", "gbe", "reserved", "ec"],
    };
    let count = usize::from(masters_raw & 7) + 1;
    let mut masters = Vec::new();
    for (index, name) in names.iter().enumerate().take(count.max(3)) {
        let value = word(data, master_at + index * 4)?;
        if value == u32::MAX {
            continue;
        }
        let (read, write) = match generation {
            Generation::Legacy => (((value >> 16) & 0xff) as u16, (value >> 24) as u16),
            Generation::Current => (((value >> 8) & 0xfff) as u16, (value >> 20) as u16),
        };
        masters.push(Master { name, read, write });
    }
    Ok(Descriptor {
        signature_offset: at,
        generation,
        components,
        densities,
        regions,
        masters,
    })
}
