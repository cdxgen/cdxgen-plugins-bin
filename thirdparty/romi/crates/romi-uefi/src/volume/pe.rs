//! `pe` and `te`: UEFI and other executables, after the PE/COFF specification
//! and "TE Image Format" in PI volume 1.

use super::debug_path;
use super::identity;
use super::image::{Flavor, Image, machine_name, subsystem_name};
use crate::trust;
use romi_core::{
    Child, Confidence, Cx, Format, Kind, Magic, Match, Mode, Origin, Parser, Result, Select,
};

/// Most section names that are listed.
const MAX_LISTED: usize = 96;

pub struct Pe;
pub struct Te;

const PE_MAGICS: &[Magic] = &[Magic {
    bytes: b"MZ",
    offset: 0,
    align: 0,
}];

const TE_MAGICS: &[Magic] = &[Magic {
    bytes: b"VZ",
    offset: 0,
    align: 0,
}];

fn probed(image: Image) -> Option<Match> {
    (machine_name(image.machine) != "unknown")
        .then(|| Match::new(Confidence::Medium, Some(image.end)))
}

impl Parser for Pe {
    fn format(&self) -> Format {
        Format {
            id: "pe",
            kind: Kind::Blob,
            version: 1,
            description: "PE32 and PE32+ executable",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        PE_MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        probed(Image::pe(data).ok()?)
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let image = Image::pe(cx.data())?;
        standalone(cx, &image)
    }
}

impl Parser for Te {
    fn format(&self) -> Format {
        Format {
            id: "te",
            kind: Kind::Blob,
            version: 1,
            description: "UEFI Terse Executable",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        TE_MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let image = Image::te(data).ok()?;
        // Two letters are a weak signature, so the subsystem must fit too.
        (10..=13).contains(&image.subsystem).then_some(())?;
        probed(image)
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let image = Image::te(cx.data())?;
        standalone(cx, &image)
    }
}

/// An image that no firmware file describes, such as one in a filesystem. Only
/// its debug path can say which module it is.
fn standalone(cx: &mut Cx<'_>, image: &Image) -> Result<()> {
    describe(cx, image)?;
    if let Some(path) = &image.debug_path
        && let Some(module) = debug_path::parse(path)
    {
        identity::record_standalone(cx, path, &module);
    }
    Ok(())
}

/// Records the facts of the image on the node, offers it for extraction and
/// opens its `.sbom` section.
pub fn describe(cx: &mut Cx<'_>, image: &Image) -> Result<()> {
    cx.attr(
        "imageType",
        match image.flavor {
            Flavor::Pe32 => "pe32",
            Flavor::Pe32Plus => "pe32+",
            Flavor::Te => "te",
        },
    );
    cx.attr("machine", machine_name(image.machine));
    cx.attr("machineCode", format!("0x{:04x}", image.machine));
    cx.attr("subsystem", subsystem_name(image.subsystem));
    cx.attr("subsystemCode", image.subsystem);
    if image.timestamp != 0 {
        cx.attr("timestamp", image.timestamp);
    }
    let names: Vec<&str> = image
        .sections
        .iter()
        .take(MAX_LISTED)
        .map(|section| section.name.as_str())
        .collect();
    cx.attr("sections", names);
    cx.attr_opt("debugPath", image.debug_path.as_deref());
    if let Some(problem) = &image.problem {
        cx.diag(problem.clone());
    }

    let data = cx.data().clone();
    if (10..=13).contains(&image.subsystem) {
        let extension = if image.flavor == Flavor::Te {
            "te"
        } else {
            "efi"
        };
        cx.artifact(Select::Modules, extension, &data);
    }
    for section in image.sections.iter().filter(|s| s.name == ".sbom") {
        match image.section_range(section, &data) {
            Some((start, size)) => {
                let child = Child::new(Kind::Blob, "unknown").name(".sbom");
                cx.child(child, start as u64, size as u64, |cx| {
                    cx.descend(Mode::As("coswid"))
                })?;
            }
            None => cx.diag(romi_core::Error::truncated(
                "the .sbom section is outside the image",
            )),
        }
    }
    if let Some((offset, size)) = image.certificates {
        let result = trust::authenticode(cx, offset, size);
        cx.keep(result)?;
    }
    Ok(())
}
