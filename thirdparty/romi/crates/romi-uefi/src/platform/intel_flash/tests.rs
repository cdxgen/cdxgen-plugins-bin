use super::super::testkit::*;

/// A descriptor with a BIOS region at 0x2000 and an ME region at 0x1000.
fn image(master_base: u8, density: u32) -> Vec<u8> {
    let mut image = vec![0xff; 0x4000];
    put(&mut image, 0x10, &[0x5a, 0xa5, 0xf0, 0x0f]);
    put(&mut image, 0x14, &[0x03, 0x00, 0x04, 0x00]);
    put(&mut image, 0x18, &[master_base, 0x02, 0x00, 0x00]);
    le32(&mut image, 0x30, density);
    le32(&mut image, 0x40, 0);
    le32(&mut image, 0x44, 2 | (3 << 16));
    le32(&mut image, 0x48, 1 | (1 << 16));
    let masters = usize::from(master_base) * 16;
    le32(&mut image, masters, 0x0a0b_0000);
    le32(&mut image, masters + 4, 0x0c0d_0000);
    le32(&mut image, masters + 8, 0x0e0f_0000);
    put(&mut image, 0x2000, b"bios data");
    image
}

#[test]
fn reads_a_legacy_descriptor() {
    let image = image(0x06, 4);
    let report = scan(image.clone());
    let a = &report.root()["attributes"];
    assert_eq!(report.root()["format"], "intel-flash");
    assert_eq!(a["descriptorGeneration"], "legacy");
    assert_eq!(a["componentDensity"][0], 8 << 20);
    assert_eq!(a["regions"][1]["name"], "bios");
    assert_eq!(a["regions"][1]["offset"], 0x2000);
    assert_eq!(a["masterAccess"][0]["read"], "0xb");
    assert_eq!(a["masterAccess"][0]["write"], "0xa");
    assert_eq!(report.named("bios")["size"], 0x2000);
    assert_eq!(report.named("me")["attributes"]["fill"], "0xff");
    torture(&image);
}

#[test]
fn reads_a_current_descriptor_and_reports_an_unknown_me() {
    let mut image = image(0x08, 5 | (1 << 17));
    put(&mut image, 0x1000, b"not a partition table");
    let report = scan(image);
    let a = &report.root()["attributes"];
    assert_eq!(a["descriptorGeneration"], "current");
    assert_eq!(a["componentDensity"][0], 16 << 20);
    assert_eq!(report.codes(), ["format-unsupported"]);
}

#[test]
fn reports_regions_past_the_end() {
    let mut image = image(0x06, 4);
    image.truncate(0x3000);
    assert_eq!(scan(image).codes(), ["truncated"]);
}

#[test]
fn does_not_list_regions_of_a_descriptor_alone() {
    let mut image = image(0x06, 4);
    image.truncate(0x1000);
    let report = scan(image);
    assert_eq!(report.nodes().len(), 1);
    assert!(report.codes().is_empty());
}
