use super::super::testkit::*;

fn name(image: &mut Vec<u8>, at: usize, text: &str) {
    put(image, at, &[0; 32]);
    put(image, at, text.as_bytes());
}

/// A flash of 4 KB with a map at 0x200.
fn image(areas: &[(u32, u32, &str, u16)]) -> Vec<u8> {
    let mut image = vec![0xff; 0x1000];
    let at = 0x200;
    put(&mut image, at, b"__FMAP__\x01\x01");
    le64(&mut image, at + 10, 0);
    le32(&mut image, at + 18, 0x1000);
    name(&mut image, at + 22, "FLASH");
    le16(&mut image, at + 54, areas.len() as u16);
    for (index, (offset, size, label, flags)) in areas.iter().enumerate() {
        let entry = at + 56 + index * 42;
        le32(&mut image, entry, *offset);
        le32(&mut image, entry + 4, *size);
        name(&mut image, entry + 8, label);
        le16(&mut image, entry + 40, *flags);
    }
    image
}

#[test]
fn nests_areas_and_reports_fill() {
    let image = image(&[
        (0, 0x800, "RO", 4),
        (0x200, 0x200, "FMAP", 0),
        (0x800, 0x800, "RW", 8),
    ]);
    let report = scan(image.clone());
    let a = &report.root()["attributes"];
    assert_eq!(report.root()["format"], "fmap");
    assert_eq!(a["fmapVersion"], "1.1");
    assert_eq!(a["fmapName"], "FLASH");
    assert_eq!(a["areaCount"], 3);
    assert_eq!(report.named("FMAP")["parent"], report.named("RO")["id"]);
    assert_eq!(report.named("RO")["attributes"]["flagNames"][0], "readOnly");
    assert_eq!(report.named("RW")["attributes"]["fill"], "0xff");
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    torture(&image);
}

#[test]
fn reports_overlapping_areas() {
    let report = scan(image(&[(0, 0x800, "A", 0), (0x400, 0x800, "B", 0)]));
    assert_eq!(report.codes(), ["malformed"]);
}

#[test]
fn ignores_a_map_of_another_size() {
    let mut image = image(&[(0, 0x800, "A", 0)]);
    image.push(0);
    assert!(scan(image).format("fmap").is_empty());
}
