//! A flash image that starts with an Intel flash descriptor, which divides it
//! into regions for the BIOS, the ME, network and platform data.

mod descriptor;
#[cfg(test)]
mod tests;

use super::intel_csme;
use super::layout::{Gaps, Part, cover};
use super::util::erased;
use descriptor::{DESCRIPTOR_SIZE, Descriptor, Generation, REGION_NAMES, Region};
use romi_core::*;
use serde_json::json;

/// True when the data starts with a flash descriptor.
pub(super) fn is_descriptor(data: &[u8]) -> bool {
    descriptor::read(data).is_ok()
}

pub(super) struct IntelFlash;

const MAGICS: &[Magic] = &[
    Magic {
        bytes: &descriptor::SIGNATURE,
        offset: 0x10,
        align: 0x1000,
    },
    Magic {
        bytes: &descriptor::SIGNATURE,
        offset: 0,
        align: 0x1000,
    },
];

impl Parser for IntelFlash {
    fn format(&self) -> Format {
        Format {
            id: "intel-flash",
            kind: Kind::Image,
            version: 1,
            description: "Intel flash descriptor and its regions",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        let descriptor = descriptor::read(data).ok()?;
        let bios_or_me = descriptor.regions.iter().any(|r| matches!(r.index, 1 | 2));
        if !bios_or_me {
            return None;
        }
        let end = descriptor
            .regions
            .iter()
            .map(|r| r.offset.saturating_add(r.size))
            .max()?;
        Some(Match::new(Confidence::High, Some(end)))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let descriptor = descriptor::read(&data)?;
        describe(cx, &descriptor);

        // A dump of the descriptor alone names regions that are not there.
        let alone = data.len() <= 0x1_0000
            && descriptor
                .regions
                .iter()
                .all(|r| r.index == 0 || r.offset >= data.len() as u64);
        if alone {
            return Ok(());
        }
        let parts = descriptor
            .regions
            .iter()
            .map(|region| {
                let region = *region;
                let child = Child::new(Kind::Region, "flash-region").name(name(&region));
                Part::new(region.offset, region.size, child, move |cx| {
                    describe_region(cx, &region)
                })
            })
            .collect();
        cover(cx, parts, Gaps::Search)
    }
}

fn name(region: &Region) -> &'static str {
    REGION_NAMES.get(region.index).copied().unwrap_or("unknown")
}

fn describe(cx: &mut Cx<'_>, descriptor: &Descriptor) {
    cx.attr("signatureOffset", descriptor.signature_offset);
    cx.attr(
        "descriptorGeneration",
        match descriptor.generation {
            Generation::Legacy => "legacy",
            Generation::Current => "current",
        },
    );
    cx.attr("componentCount", descriptor.components);
    cx.attr("componentDensity", descriptor.densities.clone());
    let regions: Vec<_> = descriptor
        .regions
        .iter()
        .map(|region| json!({"name": name(region), "offset": region.offset, "size": region.size}))
        .collect();
    cx.attr("regions", regions);
    let masters: Vec<_> = descriptor
        .masters
        .iter()
        .map(|master| {
            json!({
                "name": master.name,
                "read": format!("0x{:x}", master.read),
                "write": format!("0x{:x}", master.write),
            })
        })
        .collect();
    cx.attr("masterAccess", masters);
}

fn describe_region(cx: &mut Cx<'_>, region: &Region) -> Result<()> {
    cx.attr("region", name(region));
    let data = cx.data().clone();
    if region.index == 0 {
        cx.attr("descriptorSize", DESCRIPTOR_SIZE);
        return Ok(());
    }
    if let Some(fill) = erased(&data) {
        cx.attr("fill", format!("0x{fill:02x}"));
        return Ok(());
    }
    match region.index {
        // The network controller's memory has no published format.
        3 => Ok(()),
        2 if intel_csme::recognizes(&data) => cx.descend(Mode::As("intel-csme")),
        2 => Err(Error::new(
            Code::FormatUnsupported,
            "the ME region has no partition table that is understood",
        )),
        _ => cx.descend(Mode::Search),
    }
}
