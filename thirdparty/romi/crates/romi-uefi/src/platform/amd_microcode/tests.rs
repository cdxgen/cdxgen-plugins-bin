use super::super::testkit::*;

fn patch(level: u32, processor: u16) -> Vec<u8> {
    let mut patch = vec![0u8; 64];
    // 2024-11-12: year, then day, then month.
    put(&mut patch, 0, &[0x24, 0x20, 0x12, 0x11]);
    le32(&mut patch, 4, level);
    le16(&mut patch, 8, 0x8004);
    le16(&mut patch, 24, processor);
    patch
}

fn container(patches: &[Vec<u8>]) -> Vec<u8> {
    let mut image = b"DMA\0".to_vec();
    le32(&mut image, 4, 0);
    le32(&mut image, 8, 32);
    le32(&mut image, 12, 0x0081_0f81);
    le16(&mut image, 24, 0x8181);
    image.resize(44, 0);
    for patch in patches {
        let at = image.len();
        le32(&mut image, at, 1);
        le32(&mut image, at + 4, patch.len() as u32);
        image.extend(patch);
    }
    image
}

#[test]
fn reads_a_container() {
    let image = container(&[patch(0x0810_810e, 0x8181)]);
    let report = scan(image.clone());
    assert_eq!(report.root()["format"], "amd-microcode");
    assert_eq!(report.root()["attributes"]["patchCount"], 1);
    let a = &report.named("0x0810810e")["attributes"];
    assert_eq!(a["date"], "2024-11-12");
    assert_eq!(a["processorRevisionId"], "0x8181");
    assert_eq!(a["cpuid"], "0x00810f81");
    assert_eq!(a["equivalentCpuIds"][0], "0x00810f81");
    assert_eq!(report.identities()[0]["version"], "0x0810810e");
    assert!(report.codes().is_empty());
    torture(&image);
}

#[test]
fn keeps_a_date_that_names_no_day() {
    let mut old = patch(1, 0x1022);
    put(&mut old, 2, &[0x00, 0x00]);
    let report = scan(container(&[old]));
    let a = &report.named("0x00000001")["attributes"];
    assert!(a.get("date").is_none());
    assert_eq!(a["rawDate"], "0x00002024");
}

#[test]
fn reports_damage() {
    let mut image = container(&[patch(1, 0x8181)]);
    image.extend([7; 12]);
    assert_eq!(scan(image).codes(), ["malformed"]);

    let mut bad = patch(1, 0x8181);
    le16(&mut bad, 8, 0);
    assert_eq!(scan(container(&[bad])).codes(), ["malformed"]);
}
