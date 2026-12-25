//! Android's boot, vendor boot and sparse images, from the header definitions
//! of AOSP (`system/tools/mkbootimg` and `libsparse`, Apache-2.0 and BSD).

mod boot;
mod sparse;
mod vendor;

#[cfg(test)]
mod tests;

use romi_core::{Child, Cx, Format, Kind, Magic, Match, Origin, Parser, Registry, Result};

pub(super) fn register(registry: &mut Registry) {
    registry.add(Boot);
    registry.add(sparse::Sparse);
}

const MAGICS: &[Magic] = &[
    Magic {
        bytes: boot::MAGIC,
        offset: 0,
        align: 4,
    },
    Magic {
        bytes: vendor::MAGIC,
        offset: 0,
        align: 4,
    },
];

struct Boot;

/// A part of a boot image that the header declares.
struct Section {
    name: String,
    offset: usize,
    size: usize,
}

/// Lays out sections that each start on a page boundary.
struct Layout {
    page: usize,
    at: usize,
    sections: Vec<Section>,
}

impl Layout {
    /// The first section starts after the header, which takes `header` bytes.
    fn new(page: usize, header: usize) -> Option<Self> {
        Some(Self {
            page,
            at: header.checked_next_multiple_of(page)?,
            sections: Vec::new(),
        })
    }

    fn add(&mut self, name: &str, size: u32) -> Option<usize> {
        let size = usize::try_from(size).ok()?;
        let offset = self.at;
        if size > 0 {
            self.at = offset.checked_add(size.checked_next_multiple_of(self.page)?)?;
            self.sections.push(Section {
                name: name.to_owned(),
                offset,
                size,
            });
        }
        Some(offset)
    }
}

/// Opens one child for each section.
fn open_sections(cx: &mut Cx<'_>, sections: Vec<Section>) -> Result<()> {
    for section in sections {
        cx.tick()?;
        let child = Child::new(Kind::Blob, "unknown").name(section.name);
        let result = cx.child(
            child,
            section.offset,
            section.size,
            crate::boot::compressed::content,
        );
        cx.keep(result)?;
    }
    Ok(())
}

/// The packed version and patch level, such as `14.0.0` and `2024-03`.
fn os_version(cx: &mut Cx<'_>, packed: u32) {
    if packed == 0 {
        return;
    }
    let version = packed >> 11;
    let level = packed & 0x7ff;
    cx.attr(
        "osVersion",
        format!(
            "{}.{}.{}",
            version >> 14 & 0x7f,
            version >> 7 & 0x7f,
            version & 0x7f
        ),
    );
    cx.attr(
        "osPatchLevel",
        format!("{:04}-{:02}", (level >> 4) + 2000, level & 0xf),
    );
}

impl Parser for Boot {
    fn format(&self) -> Format {
        Format {
            id: "android-boot",
            kind: Kind::Image,
            version: 1,
            description: "Android boot and vendor boot images",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _origin: Origin<'_>) -> Option<Match> {
        if data.starts_with(vendor::MAGIC) {
            vendor::probe(data)
        } else {
            boot::probe(data)
        }
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        if cx.data().starts_with(vendor::MAGIC) {
            vendor::parse(cx)
        } else {
            boot::parse(cx)
        }
    }
}
