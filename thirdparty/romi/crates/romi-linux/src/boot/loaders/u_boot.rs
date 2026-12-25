//! U-Boot proper, SPL and TPL, recognized by the banner that holds the release
//! and the build date: `U-Boot 2024.01 (Jan 08 2024 - 12:00:00 +0000)`.

use super::text::{Version, after_each, may_search, version_attributes};
use crate::boot::fdt::tree;
use crate::boot::util::{find, string_identity};
use romi_core::{
    Child, Confidence, Cx, Format, Kind, Match, Mode, Origin, Parser, Result, Subject,
};

/// Most device trees that a U-Boot binary carries.
const MAX_TREES: usize = 16;

pub(super) struct UBoot;

/// Which stage of the loader a banner names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Proper,
    Spl,
    Tpl,
}

const STAGES: [(Stage, &[u8]); 3] = [
    (Stage::Proper, b"U-Boot "),
    (Stage::Spl, b"U-Boot SPL "),
    (Stage::Tpl, b"U-Boot TPL "),
];

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `2024.01-suffix (Jan 08 2024 - 12:00:00 +0000)` gives `2024.01-suffix`.
fn release(rest: &str) -> Option<String> {
    let (version, date) = rest.split_once(" (")?;
    let mut parts = version.split('.');
    let year = parts.next()?;
    let month = parts.next()?;
    let year_ok = year.len() == 4 && year.starts_with("20") && year.parse::<u16>().is_ok();
    // Builds from a tarball may have a letter where the month belongs.
    let month_ok = month.bytes().next()?.is_ascii_alphanumeric() && !version.contains(' ');
    let date_ok = MONTHS.iter().any(|name| date.starts_with(name)) && date.contains(" - ");
    (year_ok && month_ok && date_ok).then(|| version.to_owned())
}

fn banners(data: &[u8]) -> Vec<(Stage, Version)> {
    STAGES
        .iter()
        .flat_map(|(stage, prefix)| {
            after_each(data, prefix, release)
                .into_iter()
                .map(|version| (*stage, version))
        })
        .collect()
}

/// The device trees appended to or built into the binary.
fn trees(cx: &mut Cx<'_>) -> Result<()> {
    let data = cx.data().clone();
    let mut from = 0;
    for _ in 0..MAX_TREES {
        let Some(at) = find(&data, tree::MAGIC, from) else {
            break;
        };
        cx.tick()?;
        from = at + 4;
        if let Some(header) = tree::header(&data[at..])
            && header.total <= data.len() - at
            && at % 4 == 0
        {
            let child = Child::new(Kind::Blob, "device-tree").carved(Confidence::High);
            cx.child(child, at, header.total, |cx| {
                cx.descend(Mode::As("device-tree"))
            })?;
            from = at + header.total;
        }
    }
    Ok(())
}

impl Parser for UBoot {
    fn format(&self) -> Format {
        Format {
            id: "u-boot",
            kind: Kind::Blob,
            version: 1,
            description: "Das U-Boot bootloader",
        }
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        if !may_search(data, origin, &["u-boot", "uboot", "spl"]) {
            return None;
        }
        (!banners(data).is_empty()).then_some(Match::new(Confidence::Medium, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let found = banners(&data);
        let mut stages = Vec::new();
        version_attributes(
            cx,
            found.iter().map(|(_, version)| version.version.as_str()),
        );
        for (stage, version) in found {
            let stage = match stage {
                Stage::Proper => "u-boot",
                Stage::Spl => "spl",
                Stage::Tpl => "tpl",
            };
            if !stages.contains(&stage) {
                stages.push(stage);
            }
            string_identity(
                cx,
                Subject::Program,
                "u-boot",
                Some(version.version),
                0.9,
                &version.line,
                version.offset,
            );
        }
        cx.attr("stages", stages);
        trees(cx)
    }
}
