//! Helpers that the tests of the boot formats share.

use romi_core::testing::{self, Scanned};
use romi_core::{
    Confidence, Cx, Entry, EntryKind, Format, Kind, Match, Origin, Parser, Registry, Result,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(super) fn scan(data: impl Into<Vec<u8>>) -> Scanned {
    testing::scan(super::register, data)
}

pub(super) fn torture(image: &[u8]) {
    testing::torture(super::register, image);
}

pub(super) fn sha256(data: &[u8]) -> String {
    super::util::hex(&Sha256::digest(data))
}

/// The `(format, name)` of every node, in report order.
pub(super) fn formats(report: &Scanned) -> Vec<&str> {
    report
        .nodes()
        .iter()
        .filter_map(|node| node["format"].as_str())
        .collect()
}

pub(super) fn attribute<'a>(node: &'a Value, name: &str) -> &'a Value {
    &node["attributes"][name]
}

/// `gzip -n` of `data`.
pub(super) fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// A filesystem with one file, to check what happens inside filesystems.
struct OneFile(&'static str);

impl Parser for OneFile {
    fn format(&self) -> Format {
        Format {
            id: "one-file",
            kind: Kind::Filesystem,
            version: 1,
            description: "test",
        }
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        data.starts_with(b"ONE!")
            .then_some(Match::new(Confidence::High, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let content = cx.data().slice(4..);
        let entry = Entry {
            size: content.len() as u64,
            ..Entry::new(self.0.as_bytes(), EntryKind::File)
        };
        cx.entry(entry, |out| out.write(&content))
    }
}

/// Scans a filesystem that holds `content` as the file `path`.
pub(super) fn scan_file(path: &'static str, content: &[u8]) -> Scanned {
    let mut image = b"ONE!".to_vec();
    image.extend(content);
    testing::scan(
        |registry: &mut Registry| {
            registry.add(OneFile(path));
            super::register(registry);
        },
        image,
    )
}
