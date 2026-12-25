use super::super::testkit::*;

/// A `$MN2` header of version 11.8.50.3425 dated 2019-05-07.
fn manifest() -> Vec<u8> {
    let mut manifest = vec![0; 48];
    le32(&mut manifest, 8, 0x0001_0000);
    le32(&mut manifest, 16, 0x8086);
    put(&mut manifest, 20, &[0x07, 0x05, 0x19, 0x20]);
    put(&mut manifest, 28, b"$MN2");
    for (index, word) in [11u16, 8, 50, 3425].into_iter().enumerate() {
        le16(&mut manifest, 36 + index * 2, word);
    }
    le32(&mut manifest, 44, 3);
    manifest
}

fn directory() -> Vec<u8> {
    let mut partition = b"$CPD".to_vec();
    le32(&mut partition, 4, 1);
    put(&mut partition, 8, &[1, 1, 16, 0]);
    put(&mut partition, 12, b"FTPR");
    put(&mut partition, 16, b"FTPR.man");
    le32(&mut partition, 28, 64);
    le32(&mut partition, 32, 48);
    le32(&mut partition, 36, 0);
    put(&mut partition, 64, &manifest());
    partition
}

fn table() -> Vec<u8> {
    let mut image = vec![0; 0x2000];
    put(&mut image, 0x10, b"$FPT");
    le32(&mut image, 0x14, 2);
    put(&mut image, 0x18, &[0x20, 0x10, 0x20, 0x00]);
    for (index, word) in [11u16, 8, 50, 3399].into_iter().enumerate() {
        le16(&mut image, 0x28 + index * 2, word);
    }
    for (index, (name, offset, size)) in [(b"FTPR", 0x1000u32, 0x1000u32), (b"NONE", 0, 0)]
        .into_iter()
        .enumerate()
    {
        let at = 0x30 + index * 32;
        put(&mut image, at, name);
        le32(&mut image, at + 8, offset);
        le32(&mut image, at + 12, size);
    }
    let sum = image[..0x30]
        .iter()
        .fold(0u8, |sum, b| sum.wrapping_add(*b));
    image[0x1b] = 0u8.wrapping_sub(sum);
    put(&mut image, 0x1000, &directory());
    image
}

#[test]
fn reads_partitions_and_manifests() {
    let image = table();
    let report = scan(image.clone());
    let a = &report.root()["attributes"];
    assert_eq!(report.root()["format"], "intel-csme");
    assert_eq!(a["tableVersion"], "0x20");
    assert_eq!(a["toolVersion"], "11.8.50.3399");
    assert_eq!(a["checksumValid"], true);
    assert_eq!(a["emptyPartitions"][0], "NONE");
    let partition = &report.named("FTPR")["attributes"];
    assert_eq!(partition["version"], "11.8.50.3425");
    assert_eq!(partition["date"], "2019-05-07");
    assert_eq!(partition["securityVersion"], 3);
    assert_eq!(partition["modules"][0]["name"], "FTPR.man");
    assert_eq!(report.identities()[0]["name"], "Intel CSME");
    assert_eq!(report.identities()[0]["version"], "11.8.50.3425");
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    torture(&image);
}

#[test]
fn reads_a_partition_alone_and_reports_damage() {
    let report = scan(directory());
    assert_eq!(report.root()["attributes"]["version"], "11.8.50.3425");

    let mut image = table();
    image[0x1008] = 9;
    assert_eq!(scan(image).codes(), ["format-unsupported"]);

    let mut image = table();
    le32(&mut image, 0x3c, 0x4000);
    assert_eq!(scan(image).codes(), ["truncated"]);
}

#[test]
fn other_partitions_do_not_state_the_engine_version() {
    let mut partition = directory();
    put(&mut partition, 12, b"PMCP");
    let report = scan(partition);
    assert_eq!(report.root()["attributes"]["version"], "11.8.50.3425");
    assert!(report.identities().is_empty());
    assert_eq!(scan(directory()).identities()[0]["name"], "Intel CSME");
}
