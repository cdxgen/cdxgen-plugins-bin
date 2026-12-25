//! The fixtures were made with mkimage from `payload.gz` and short files.

use crate::boot::testutil::{attribute, scan, sha256, torture};

const KERNEL: &[u8] = include_bytes!("../testdata/kernel.uimage");
const MULTI: &[u8] = include_bytes!("../testdata/multi.uimage");
const SCRIPT: &[u8] = include_bytes!("../testdata/script.uimage");
const PAYLOAD: &[u8] = include_bytes!("../testdata/payload.txt");

/// Writes a header CRC into `image` after a test changed its fields.
fn reseal(image: &mut [u8]) {
    image[4..8].fill(0);
    let crc = romi_core::checksum::crc32(&image[..64]);
    image[4..8].copy_from_slice(&crc.to_be_bytes());
}

#[test]
fn a_kernel_image_names_its_fields() {
    let report = scan(KERNEL);
    let root = report.root();
    assert_eq!(root["format"], "uimage");
    assert_eq!(root["name"], "Test-6.1.0");
    for (name, value) in [
        ("os", "linux"),
        ("arch", "arm64"),
        ("imageType", "kernel"),
        ("declaredCompression", "gzip"),
        ("loadAddress", "0x00080000"),
        ("entryPoint", "0x00080040"),
    ] {
        assert_eq!(attribute(root, name), value, "{name}");
    }
    assert_eq!(attribute(root, "timestamp"), 1_700_000_000);
    assert_eq!(report.nodes()[1]["format"], "gzip");
    assert_eq!(report.nodes()[1]["offset"], 64);
    assert_eq!(report.nodes()[1]["decodedSha256"], sha256(PAYLOAD));
    assert!(report.codes().is_empty());
}

#[test]
fn a_multi_file_image_lists_its_parts() {
    let report = scan(MULTI);
    let first = report.named("image-0");
    assert_eq!((&first["offset"], &first["size"]), (&76.into(), &12.into()));
    let second = report.named("image-1");
    assert_eq!(
        (&second["offset"], &second["size"]),
        (&88.into(), &13.into())
    );
    let script = scan(SCRIPT);
    assert_eq!(script.named("image-0")["size"], 8);
}

#[test]
fn changed_data_fails_its_checksum() {
    let mut image = MULTI.to_vec();
    image[90] ^= 1;
    assert_eq!(scan(image).codes(), ["checksum-mismatch"]);
}

#[test]
fn a_changed_header_is_not_an_image() {
    let mut image = KERNEL.to_vec();
    image[32] ^= 1;
    assert!(scan(image).format("uimage").is_empty());
}

#[test]
fn a_cut_image_is_truncated() {
    let report = scan(&KERNEL[..KERNEL.len() - 1]);
    assert_eq!(report.codes(), ["truncated"]);
}

#[test]
fn unknown_codes_stay_numbers() {
    let mut image = KERNEL.to_vec();
    image[28..32].copy_from_slice(&[200, 201, 202, 203]);
    reseal(&mut image);
    let report = scan(image);
    let root = report.root();
    assert_eq!(attribute(root, "os"), 200);
    assert_eq!(attribute(root, "arch"), 201);
    assert_eq!(attribute(root, "imageType"), 202);
    assert_eq!(attribute(root, "declaredCompression"), 203);
    assert_eq!(report.codes(), ["compression-unsupported"]);
}

#[test]
fn images_survive_damage() {
    torture(KERNEL);
    torture(MULTI);
}
