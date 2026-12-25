//! Loaders that carry no header, only strings in the program. A loader claims a
//! whole payload when its strings are in it, so it is only tried at the start
//! of a payload that is small enough to be one program.

use crate::boot::util::{find, holds_other_images, is_boot_material, line_at, string_identity};
use romi_core::{Confidence, Cx, Format, Kind, Match, Origin, Parser, Result, Subject};

/// Largest program that is searched for loader strings.
const MAX_RAW: usize = 4 << 20;
const MAX_ELF: usize = 16 << 20;
/// Most distinct versions that are reported.
const MAX_VERSIONS: usize = 8;

/// A version string found in the data.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Version {
    pub offset: usize,
    pub version: String,
    /// The whole line that carries it.
    pub line: String,
}

/// True when a probe that reads the whole payload may do so.
pub(super) fn may_search(data: &[u8], origin: Origin<'_>, name_parts: &[&str]) -> bool {
    let limit = if data.starts_with(b"\x7fELF") {
        MAX_ELF
    } else {
        MAX_RAW
    };
    let named = |path: &str| {
        let lower = path.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or_default();
        is_boot_material(path) || name_parts.iter().any(|part| name.contains(part))
    };
    (origin.between || !origin.carved)
        && data.len() <= limit
        && origin.path.is_none_or(named)
        && !holds_other_images(data)
}

pub(super) struct Text {
    format: Format,
    /// The program name in identities.
    name: &'static str,
    file_names: &'static [&'static str],
    versions: fn(&[u8]) -> Option<Vec<Version>>,
    confidence: f64,
}

/// Reports the first version as `version`, and all of them as `versions` when
/// they are not the same.
pub(super) fn version_attributes<'a>(cx: &mut Cx<'_>, found: impl Iterator<Item = &'a str>) {
    let mut versions: Vec<&str> = Vec::new();
    for version in found {
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    cx.attr_opt("version", versions.first().copied());
    if versions.len() > 1 {
        cx.attr("versions", versions);
    }
}

/// Collects the versions that `parse` finds after each occurrence of `prefix`.
pub(super) fn after_each(
    data: &[u8],
    prefix: &[u8],
    parse: impl Fn(&str) -> Option<String>,
) -> Vec<Version> {
    let mut found: Vec<Version> = Vec::new();
    let mut from = 0;
    while found.len() < MAX_VERSIONS
        && let Some(offset) = find(data, prefix, from)
    {
        from = offset + prefix.len();
        let line = String::from_utf8_lossy(line_at(data, offset, 256)).into_owned();
        if let Some(version) = parse(line.get(prefix.len()..).unwrap_or_default())
            && !found.iter().any(|other| other.line == line)
        {
            found.push(Version {
                offset,
                version,
                line,
            });
        }
    }
    found
}

/// `2024.01.0` or `v7.1`: digits separated by dots, then an optional suffix.
fn dotted(text: &str) -> Option<&str> {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || "-_.+~".contains(c)))
        .unwrap_or(text.len());
    let word = &text[..end];
    let mut parts = word.split('.');
    let digits = |part: Option<&str>| {
        part.and_then(|part| part.bytes().next())
            .is_some_and(|b| b.is_ascii_digit())
    };
    (digits(parts.next()) && digits(parts.next())).then_some(word)
}

/// barebox prints `barebox <release> #<build> <date>`.
fn barebox(data: &[u8]) -> Option<Vec<Version>> {
    let found = after_each(data, b"barebox ", |rest| {
        let version = dotted(rest)?;
        let year = version.starts_with("20");
        (year && rest.get(version.len()..)?.contains(" #")).then(|| version.to_owned())
    });
    (!found.is_empty()).then_some(found)
}

/// GRUB keeps its version in the string after the `GNU GRUB  version %s`
/// format of its menu.
fn grub(data: &[u8]) -> Option<Vec<Version>> {
    const MARKER: &[u8] = b"GNU GRUB  version %s\0";
    let at = find(data, MARKER, 0)? + MARKER.len();
    let line = line_at(data, at, 64);
    let text = std::str::from_utf8(line).ok()?;
    let version = dotted(text).filter(|version| version.len() == text.len())?;
    Some(vec![Version {
        offset: at,
        version: version.to_owned(),
        line: text.to_owned(),
    }])
}

/// OpenSBI prints `OpenSBI %s`; the version is the string before that format.
fn opensbi(data: &[u8]) -> Option<Vec<Version>> {
    const MARKER: &[u8] = b"OpenSBI %s";
    let marker = find(data, MARKER, 0)?;
    let before = data.get(marker.saturating_sub(48)..marker)?;
    // The format starts with a line break, and padding may precede it.
    let end = before
        .iter()
        .rposition(|b| *b != 0 && !b.is_ascii_whitespace())
        .map_or(0, |at| at + 1);
    let text = before.get(..end)?;
    let start = text.iter().rposition(|b| *b < 0x20).map_or(0, |at| at + 1);
    let word = std::str::from_utf8(text.get(start..)?).ok()?.trim_end();
    let version = word
        .strip_prefix('v')
        .and_then(dotted)
        .filter(|version| version.len() + 1 == word.len());
    Some(match version {
        Some(version) => vec![Version {
            offset: marker - before.len() + start,
            version: version.to_owned(),
            line: word.to_owned(),
        }],
        None => Vec::new(),
    })
}

/// skiboot logs `OPAL %s%s starting...` with a version from `git describe`,
/// such as `v7.1-106-g785a5e307`.
fn skiboot(data: &[u8]) -> Option<Vec<Version>> {
    find(data, b"OPAL %s%s starting", 0)?;
    let mut found: Vec<Version> = Vec::new();
    let mut from = 0;
    while found.len() < MAX_VERSIONS
        && let Some(offset) = find(data, b"v", from)
    {
        from = offset + 1;
        let line = line_at(data, offset, 64);
        let Ok(text) = std::str::from_utf8(line) else {
            continue;
        };
        let Some(word) = text.strip_prefix('v').and_then(dotted) else {
            continue;
        };
        let described = word.rsplit_once("-g").is_some_and(|(_, hash)| {
            hash.len() >= 7 && hash.bytes().all(|b| b.is_ascii_hexdigit())
        });
        if described && !found.iter().any(|other| other.version == word) {
            found.push(Version {
                offset,
                version: word.to_owned(),
                line: format!("v{word}"),
            });
        }
    }
    Some(found)
}

pub(super) const BAREBOX: Text = Text {
    format: Format {
        id: "barebox",
        kind: Kind::Blob,
        version: 1,
        description: "barebox bootloader",
    },
    name: "barebox",
    file_names: &["barebox"],
    versions: barebox,
    confidence: 0.8,
};

pub(super) const GRUB: Text = Text {
    format: Format {
        id: "grub",
        kind: Kind::Blob,
        version: 1,
        description: "GNU GRUB bootloader",
    },
    name: "grub",
    file_names: &["grub"],
    versions: grub,
    confidence: 0.8,
};

pub(super) const OPENSBI: Text = Text {
    format: Format {
        id: "opensbi",
        kind: Kind::Blob,
        version: 1,
        description: "OpenSBI RISC-V supervisor binary interface",
    },
    name: "opensbi",
    file_names: &["opensbi", "fw_dynamic", "fw_jump", "fw_payload"],
    versions: opensbi,
    confidence: 0.7,
};

pub(super) const SKIBOOT: Text = Text {
    format: Format {
        id: "skiboot",
        kind: Kind::Blob,
        version: 1,
        description: "skiboot OPAL firmware of POWER systems",
    },
    name: "skiboot",
    file_names: &["skiboot"],
    versions: skiboot,
    confidence: 0.7,
};

impl Parser for Text {
    fn format(&self) -> Format {
        self.format
    }

    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match> {
        if !may_search(data, origin, self.file_names) {
            return None;
        }
        (self.versions)(data).map(|_| Match::new(Confidence::Medium, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let versions = (self.versions)(&data).unwrap_or_default();
        version_attributes(cx, versions.iter().map(|found| found.version.as_str()));
        for found in versions {
            string_identity(
                cx,
                Subject::Program,
                self.name,
                Some(found.version),
                self.confidence,
                &found.line,
                found.offset,
            );
        }
        Ok(())
    }
}
