use crate::boot::testutil::{attribute, gzip, scan, torture};

/// A version 1 or 2 image with one partition for each of `parts`.
fn trx(version: u16, parts: &[&[u8]]) -> Vec<u8> {
    let count = if version == 2 { 4 } else { 3 };
    let header = 16 + 4 * count;
    let mut body = Vec::<u8>::new();
    let mut offsets = Vec::new();
    for part in parts {
        offsets.push((header + body.len()) as u32);
        body.extend(*part);
    }
    offsets.resize(count, 0);
    let mut out = b"HDR0".to_vec();
    out.extend(((header + body.len()) as u32).to_le_bytes());
    out.extend([0; 4]);
    out.extend(0_u16.to_le_bytes());
    out.extend(version.to_le_bytes());
    out.extend(offsets.iter().flat_map(|offset| offset.to_le_bytes()));
    out.extend(body);
    // CRC-32 without the final inversion, from the flags to the end.
    let mut crc = flate2::Crc::new();
    crc.update(&out[12..]);
    out[8..12].copy_from_slice(&(!crc.sum()).to_le_bytes());
    out
}

#[test]
fn partitions_follow_the_offsets() {
    for version in [1, 2] {
        let loader = gzip(b"loader");
        let image = trx(version, &[&loader, b"root filesystem"]);
        let report = scan(image);
        assert_eq!(report.root()["format"], "trx");
        assert_eq!(attribute(report.root(), "formatVersion"), version);
        assert_eq!(report.named("partition-0")["format"], "gzip");
        assert_eq!(report.named("partition-1")["size"], 15);
        assert!(report.codes().is_empty(), "{:?}", report.codes());
    }
}

#[test]
fn a_wrong_checksum_is_reported() {
    let mut image = trx(1, &[b"one", b"two"]);
    let last = image.len() - 1;
    image[last] ^= 1;
    assert_eq!(scan(image).codes(), ["checksum-mismatch"]);
}

#[test]
fn a_cut_image_is_truncated() {
    let image = trx(1, &[b"one", b"two two two"]);
    let report = scan(&image[..image.len() - 4]);
    assert_eq!(report.codes(), ["truncated"]);
}

#[test]
fn offsets_outside_the_image_are_not_accepted() {
    let mut image = trx(1, &[b"one"]);
    image[16..20].copy_from_slice(&0xffff_u32.to_le_bytes());
    assert_eq!(scan(image).root()["format"], "unknown");
}

#[test]
fn images_survive_damage() {
    torture(&trx(2, &[b"one", b"two"]));
}
