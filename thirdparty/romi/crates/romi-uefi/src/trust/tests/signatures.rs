use super::{damaged, wrapped};
use crate::trust::{authenticode, authenticode_digest, authenticode_signatures};
use romi_core::testing::{scan, torture};
use romi_core::{Confidence, Cx, Format, Kind, Match, Origin, Parser, Reader, Registry, Result};

const SIGNED: &[u8] = include_bytes!("data/signed.efi");
const NESTED: &[u8] = include_bytes!("data/nested.efi");

const SHA256: &str = "1819cb16b586f983672e7cff21890729a2593188f9049f53f9edd57b7eb8ebef";
const SHA384: &str = "0749e1b91b796aacd693ae6de91e880add634a96c993bb5e578c19097ec30e31\
                      8c4d0aaaae5db1c37f79ecf28170047c";

/// The offset and size of the certificate table, at the file offset where the
/// test images keep the data directory.
fn table(image: &[u8]) -> (u32, u32) {
    let mut reader = Reader::at(image, 0x58_u32 + 144).unwrap();
    (reader.u32_le().unwrap(), reader.u32_le().unwrap())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn the_digest_matches_the_one_that_was_signed() {
    let (offset, size) = table(SIGNED);
    let found = authenticode_signatures(SIGNED, offset, size).unwrap();
    assert_eq!(found.sha256, SHA256);
    assert_eq!(found.digest_matches, Some(true));
    assert!(found.problems.is_empty());
    let [signature] = found.signatures.as_slice() else {
        panic!("one signature is expected");
    };
    assert_eq!(signature["digestAlgorithm"], "sha256");
    assert_eq!(signature["digest"], SHA256);
    assert_eq!(signature["digestMatches"], true);
    assert_eq!(signature["messageDigestMatches"], true);
    assert_eq!(signature["structureValid"], true);
    assert_eq!(signature["revision"], "0x0200");
    assert_eq!(
        signature["certificates"][0]["serialNumber"],
        "0123456789abcdef"
    );
}

#[test]
fn nested_signatures_are_described() {
    let (offset, size) = table(NESTED);
    let found = authenticode_signatures(NESTED, offset, size).unwrap();
    assert_eq!(found.digest_matches, Some(true));
    let [first, second] = found.signatures.as_slice() else {
        panic!("two signatures are expected");
    };
    assert_eq!(first["digest"], SHA256);
    assert_eq!(second["digestAlgorithm"], "sha384");
    assert_eq!(second["digest"], SHA384);
    assert_eq!(second["digestMatches"], true);
    assert_eq!(second["nested"], true);
    assert_eq!(hex(&authenticode_digest(NESTED, "sha384").unwrap()), SHA384);
}

#[test]
fn a_changed_byte_is_a_mismatch() {
    for (at, changes) in [(0x200, true), (0x58 + 64, false)] {
        let mut image = SIGNED.to_vec();
        image[at] ^= 1;
        let (offset, size) = table(&image);
        let found = authenticode_signatures(&image, offset, size).unwrap();
        // The checksum is not part of the digest.
        assert_eq!(found.digest_matches, Some(!changes));
        assert_eq!(found.sha256 != SHA256, changes);
    }
}

/// Calls `authenticode` as the PE parser does.
struct Image;

impl Parser for Image {
    fn format(&self) -> Format {
        Format {
            id: "image",
            kind: Kind::Blob,
            version: 1,
            description: "test",
        }
    }

    fn probe(&self, _: &[u8], _: Origin<'_>) -> Option<Match> {
        Some(Match::new(Confidence::High, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let mut reader = Reader::at(&data, 0x58_u32 + 144)?;
        authenticode(cx, reader.u32_le()?, reader.u32_le()?)
    }
}

fn image(registry: &mut Registry) {
    registry.add(Image);
}

#[test]
fn the_report_names_the_mismatch() {
    let report = scan(image, SIGNED);
    let attributes = &report.root()["attributes"];
    assert_eq!(attributes["digestMatches"], true);
    assert_eq!(attributes["authenticodeSha256"], SHA256);
    assert_eq!(attributes["signatures"].as_array().map(Vec::len), Some(1));
    assert!(report.codes().is_empty());

    let mut changed = SIGNED.to_vec();
    changed[0x300] ^= 0x80;
    let report = scan(image, changed);
    assert_eq!(report.root()["attributes"]["digestMatches"], false);
    assert_eq!(report.codes(), ["digest-mismatch"]);
}

#[test]
fn damaged_tables_are_reported() {
    let (offset, size) = table(SIGNED);
    let at = offset as usize;

    let mut short = SIGNED.to_vec();
    short[at..at + 4].copy_from_slice(&4_u32.to_le_bytes());
    assert_eq!(scan(image, short).codes(), ["signature-malformed"]);

    let mut long = SIGNED.to_vec();
    long[at..at + 4].copy_from_slice(&(size + 1).to_le_bytes());
    assert_eq!(scan(image, long).codes(), ["truncated"]);

    let mut other = SIGNED.to_vec();
    other[at + 6] = 1;
    assert_eq!(scan(image, other).codes(), ["format-unsupported"]);

    let mut broken = SIGNED.to_vec();
    broken[at + 8] = 0;
    let report = scan(image, broken);
    assert_eq!(report.codes(), ["signature-malformed"]);
    let signature = &report.root()["attributes"]["signatures"][0];
    assert_eq!(signature["structureValid"], false);

    // A section that reaches past the end of the image.
    let mut sections = SIGNED.to_vec();
    let section = 0x58 + 240;
    sections[section + 16..section + 20].copy_from_slice(&0x0100_0000_u32.to_le_bytes());
    assert_eq!(scan(image, sections).codes(), ["truncated"]);
}

#[test]
fn damaged_images_do_not_panic() {
    torture(image, SIGNED);
    let (offset, size) = table(SIGNED);
    for copy in damaged(SIGNED) {
        let _ = authenticode_signatures(&copy, offset, size);
        let _ = authenticode_digest(&copy, "sha1");
    }
    let report = scan(wrapped("x509"), SIGNED);
    assert_eq!(report.codes(), ["signature-malformed"]);
}
