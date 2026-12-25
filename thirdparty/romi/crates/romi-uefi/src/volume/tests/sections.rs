use super::super::guid::{self, Guid};
use super::super::sections::crc32;
use super::build::*;
use super::{attributes, report};
use romi_core::testing::{Scanned, torture};
use std::io::Write;

const ONE: Guid = Guid::new(1, 2, 3, [4, 5, 6, 7, 8, 9, 10, 11]);

/// A volume with one file of `kind` made of `parts`.
fn image(kind: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    Volume::new(vec![File::new(ONE, kind, sections(parts))]).bytes()
}

fn walk(parts: &[Vec<u8>]) -> Scanned {
    report(image(0x02, parts))
}

fn types(report: &Scanned) -> Vec<&str> {
    let sections = report.format("ffs-section");
    sections.iter().map(|s| attributes(s, "type")).collect()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// A UI section `Tiny` and a raw section, as compressed by EDK II's
/// EfiCompress and TianoCompress, and by the `brotli` tool.
const PLAIN_SIZE: u32 = 84;
const EFI: &str =
    "240000005400000000164531a139d7d587030ee07cc93120c0837ae39ee11e320f011c928d3c60edc62ff000";
const TIANO: &str =
    "240000005400000000164531a139d7d587030ee07cc93120c0837ae39ee11e1907808e49469e3076e317f800";
const BROTLI: &str = "a19802002020933b50166419041848980449abfe11a802a4029a34c3130bb0ad73";

fn compression(method: u8, data: &[u8]) -> Vec<u8> {
    let mut body = PLAIN_SIZE.to_le_bytes().to_vec();
    body.push(method);
    body.extend(data);
    section(0x01, &body)
}

/// The sections that all the compressed forms hold.
fn plain() -> Vec<u8> {
    sections(&[ui("Tiny"), section(0x19, &b"raw ".repeat(16))])
}

fn holds_tiny(part: Vec<u8>, compression: &str) {
    let report = walk(&[part]);
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    let outer = report.format("ffs-section")[0];
    assert_eq!(outer["compression"], compression);
    assert_eq!(outer["decodedSize"], u64::from(PLAIN_SIZE));
    assert_eq!(types(&report)[1..], ["user-interface", "raw"]);
    assert_eq!(report.format("ffs-file")[0]["name"], "Tiny");
}

#[test]
fn every_compression_is_decoded() {
    holds_tiny(compression(1, &hex(EFI)), "efi");
    // Vendors put Tiano data where the specification means EFI 1.1.
    holds_tiny(compression(1, &hex(TIANO)), "tiano");
    holds_tiny(guid_defined(guid::TIANO, 1, &[], &hex(TIANO)), "tiano");

    let mut brotli = u64::from(PLAIN_SIZE).to_le_bytes().to_vec();
    brotli.extend(0u64.to_le_bytes());
    brotli.extend(hex(BROTLI));
    holds_tiny(guid_defined(guid::BROTLI, 1, &[], &brotli), "brotli");

    let data = plain();
    assert_eq!(data.len(), PLAIN_SIZE as usize);
    let options = lzma_rust2::LzmaOptions::with_preset(6);
    let mut writer =
        lzma_rust2::LzmaWriter::new_use_header(Vec::new(), &options, Some(data.len() as u64))
            .unwrap();
    writer.write_all(&data).unwrap();
    let lzma = writer.finish().unwrap();
    holds_tiny(guid_defined(guid::LZMA, 1, &[], &lzma), "lzma");
    // The x86 filter changes call targets only, and these bytes have none.
    holds_tiny(guid_defined(guid::LZMA_X86, 1, &[], &lzma), "lzma-x86");
}

#[test]
fn sections_that_are_not_compressed() {
    // The check value of CRC-32 as in ISO 3309.
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    let report = walk(&[crc_section(&plain())]);
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    assert_eq!(types(&report), ["guid-defined", "user-interface", "raw"]);
    assert_eq!(report.format("ffs-section")[1]["offset"], 28);

    let mut wrong = crc_section(&plain());
    wrong[24] ^= 1;
    assert_eq!(walk(&[wrong]).codes(), ["checksum-mismatch"]);

    let report = walk(&[compression(0, &plain())]);
    assert_eq!(types(&report), ["compression", "user-interface", "raw"]);

    let report = walk(&[section(0x03, &ui("Extra"))]);
    assert_eq!(types(&report), ["disposable", "user-interface"]);

    // A signed section that needs no processing is read as it is.
    let report = walk(&[guid_defined(ONE, 0x02, &[0; 4], &plain())]);
    assert!(report.codes().is_empty());
    assert_eq!(types(&report), ["guid-defined", "user-interface", "raw"]);
    let report = walk(&[guid_defined(ONE, 0x01, &[0; 4], &plain())]);
    assert_eq!(report.codes(), ["section-unsupported"]);

    let mut subtype = guid::FFS2.0.to_vec();
    subtype.extend([1, 2, 3]);
    let report = walk(&[section(0x18, &subtype)]);
    assert_eq!(
        attributes(report.format("ffs-section")[0], "subType"),
        guid::FFS2.to_string()
    );
}

#[test]
fn nested_volumes_are_walked() {
    let inner = Volume::new(vec![File::new(ONE, 0x07, ui("Inner"))]).bytes();
    let report = report(image(0x0b, &[section(0x17, &inner)]));
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    assert_eq!(report.format("uefi-volume").len(), 2);
    assert_eq!(report.named("Inner")["format"], "ffs-file");
}

#[test]
fn errors_in_sections_are_named() {
    let report = walk(&[compression(7, b"")]);
    assert_eq!(report.codes(), ["compression-unsupported"]);
    let report = walk(&[compression(1, &[1, 0, 0, 0, 9, 0, 0, 0, 0])]);
    assert_eq!(report.codes(), ["decompression-failed"]);
    let report = walk(&[section(0x42, b"odd"), ui("Still")]);
    assert_eq!(report.codes(), ["section-unsupported"]);
    assert_eq!(report.format("ffs-file")[0]["name"], "Still");
    let report = walk(&[vec![0xf0, 0xff, 0, 0x19, 1, 2]]);
    assert_eq!(report.codes(), ["truncated"]);
}

#[test]
fn dependency_expressions_are_listed() {
    let mut body = vec![0x02];
    body.extend(guid::FFS2.0);
    body.extend([0x06, 0x03, 0x08]);
    let report = walk(&[section(0x13, &body)]);
    assert!(report.codes().is_empty());
    let expression = &report.format("ffs-section")[0]["attributes"]["expression"];
    assert_eq!(
        expression,
        &serde_json::json!([
            "PUSH 8C8CE578-8A3D-4F1C-9935-896185C32DD3",
            "TRUE",
            "AND",
            "END"
        ])
    );
    for bad in [&[0x06_u8][..], &[0x20], &[0x02, 1, 2]] {
        let report = walk(&[section(0x1b, bad)]);
        assert_eq!(report.codes().len(), 1, "{bad:?}");
    }
}

#[test]
fn damaged_sections_do_not_panic() {
    let parts = [
        compression(1, &hex(EFI)),
        guid_defined(guid::TIANO, 1, &[], &hex(TIANO)),
        crc_section(&plain()),
        version(1, "1.0"),
        section(0x13, &[0x06, 0x08]),
    ];
    torture(crate::volume::register, &image(0x07, &parts));
}
