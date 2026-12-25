use super::{ONE_DIGEST, wrapped};
use crate::register;
use romi_core::testing::{scan, torture};

const NONE: &[u8] = include_bytes!("data/two-none.uswid");
const ZLIB: &[u8] = include_bytes!("data/two-zlib.uswid");
const XZ: &[u8] = include_bytes!("data/two-lzma.uswid");
const ALONE: &[u8] = include_bytes!("data/two-alone.uswid");
const CYCLONEDX: &[u8] = include_bytes!("data/two-cdx.uswid");
const SPDX: &[u8] = include_bytes!("data/two-spdx.uswid");

#[test]
fn every_compression_gives_the_same_two_tags() {
    for (image, method, version) in [
        (NONE, "none", 2),
        (ZLIB, "zlib", 2),
        (XZ, "xz", 3),
        (ALONE, "lzma", 3),
    ] {
        let report = scan(register, image);
        assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
        let attributes = &report.root()["attributes"];
        assert_eq!(report.root()["format"], "uswid");
        assert_eq!(attributes["headerVersion"], version);
        assert_eq!(attributes["payloadCompression"], method);
        assert_eq!(attributes["payloadFormat"], "coswid");
        let [first, second] = report.sboms() else {
            panic!("two SBOMs are expected with {method}");
        };
        assert_eq!(first["sha256"], ONE_DIGEST);
        assert_eq!(first["size"], 551);
        assert_eq!(second["size"], 92);
        assert_eq!(second["document"]["softwareName"], "gcc");
        assert_eq!(second["document"]["versionScheme"], "semver");
    }
}

#[test]
fn documents_in_a_container_are_reported() {
    let report = scan(register, CYCLONEDX);
    let [sbom] = report.sboms() else {
        panic!("one SBOM is expected");
    };
    assert_eq!(sbom["format"], "cyclonedx");
    assert_eq!(
        report.format("cyclonedx")[0]["attributes"]["specVersion"],
        "1.6"
    );
    assert!(sbom.get("document").is_none());
    assert_eq!(sbom["size"], 3170);

    let report = scan(register, SPDX);
    let [sbom] = report.sboms() else {
        panic!("one SBOM is expected");
    };
    assert_eq!(sbom["format"], "spdx");
    assert_eq!(report.format("spdx")[0]["attributes"]["specVersion"], "2.3");
}

#[test]
fn a_container_is_found_inside_other_data() {
    let mut image = vec![0x55; 1000];
    image.extend(ZLIB);
    image.extend([0xff; 100]);
    let report = scan(register, image);
    assert_eq!(report.format("uswid")[0]["offset"], 1000);
    assert_eq!(report.sboms().len(), 2);
}

#[test]
fn a_version_5_header_names_its_source() {
    let payload = &NONE[24..];
    let mut image = NONE[..16].to_vec();
    image.push(5);
    image.extend(48_u16.to_le_bytes());
    image.extend((payload.len() as u32).to_le_bytes());
    image.extend([0, 0, 0]);
    image.extend([
        0x8d, 0x2b, 0xf1, 0xff, 0x96, 0x76, 0x8b, 0x4c, 0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f,
        0x50,
    ]);
    image.extend([0; 6]);
    image.extend(payload);
    let report = scan(register, image);
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    assert_eq!(
        report.root()["attributes"]["sourceGuid"],
        "FFF12B8D-7696-4C8B-A985-2747075B4F50"
    );
    assert_eq!(report.sboms().len(), 2);
}

#[test]
fn damage_is_named() {
    let scan_as = |image: Vec<u8>| scan(wrapped("uswid"), image);

    let mut kind = XZ.to_vec();
    kind[24] = 9;
    assert_eq!(scan_as(kind).codes(), ["compression-unsupported"]);

    let mut format = CYCLONEDX.to_vec();
    format[25] = 7;
    assert_eq!(scan_as(format).codes(), ["format-unsupported"]);

    let mut broken = ZLIB.to_vec();
    broken[30] ^= 0xff;
    assert_eq!(scan_as(broken).codes(), ["decompression-failed"]);

    let cut = ZLIB[..ZLIB.len() - 20].to_vec();
    assert_eq!(scan_as(cut).codes(), ["truncated", "decompression-failed"]);

    let mut newer = ZLIB.to_vec();
    newer[16] = 1;
    // Version 1 has no flags, so the payload would not decode as a tag.
    assert!(!scan_as(newer).codes().is_empty());

    let mut short = ZLIB.to_vec();
    short[17] = 10;
    assert_eq!(scan_as(short).codes(), ["malformed"]);
}

#[test]
fn damaged_containers_do_not_panic() {
    torture(register, ZLIB);
    torture(register, XZ);
    torture(wrapped("uswid"), NONE);
}
