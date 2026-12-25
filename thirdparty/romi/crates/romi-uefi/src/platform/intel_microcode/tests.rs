use super::super::testkit::*;

fn words_sum(data: &[u8]) -> u32 {
    data.chunks(4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
        .fold(0, u32::wrapping_add)
}

/// An update of 2 KB, optionally with one extended signature.
fn update(signature: u32, revision: u32, extended: Option<u32>) -> Vec<u8> {
    let data_size = 1024 - 48;
    let total = if extended.is_some() { 2048 } else { 1024 };
    let mut image = vec![0u8; total];
    le32(&mut image, 0, 1);
    le32(&mut image, 4, revision);
    // 2024-02-01 in BCD: year, then day, then month.
    put(&mut image, 8, &[0x24, 0x20, 0x01, 0x02]);
    le32(&mut image, 12, signature);
    le32(&mut image, 20, 1);
    le32(&mut image, 24, 0xc0);
    le32(&mut image, 28, data_size);
    le32(&mut image, 32, total as u32);
    put(&mut image, 48, b"microcode body");
    let base = 48 + data_size as usize;
    let checksum = 0u32.wrapping_sub(words_sum(&image[..base]));
    le32(&mut image, 16, checksum);
    if let Some(other) = extended {
        le32(&mut image, base, 1);
        le32(&mut image, base + 20, other);
        le32(&mut image, base + 24, 0x80);
        // The checksum of an entry replaces the three fields of the header.
        let own = signature.wrapping_add(0xc0).wrapping_add(checksum);
        le32(
            &mut image,
            base + 28,
            own.wrapping_sub(other).wrapping_sub(0x80),
        );
        let table = 0u32.wrapping_sub(words_sum(&image[base..base + 32]));
        le32(&mut image, base + 4, table);
        // The whole update sums to zero.
        let rest = words_sum(&image);
        let last = image.len() - 4;
        le32(&mut image, last, 0u32.wrapping_sub(rest));
    }
    image
}

#[test]
fn reads_one_update() {
    let image = update(0x0008_06e9, 0xf6, None);
    let report = scan(image.clone());
    let a = &report.root()["attributes"];
    assert_eq!(report.root()["format"], "intel-microcode");
    assert_eq!(a["processorSignature"], "0x000806e9");
    assert_eq!(a["familyModelStepping"], "06-8e-09");
    assert_eq!(a["revision"], "0xf6");
    assert_eq!(a["date"], "2024-02-01");
    assert_eq!(a["platformFlags"], "0xc0");
    assert_eq!(a["checksumValid"], true);
    assert_eq!(report.identities()[0]["name"], "Intel microcode 06-8e-09");
    assert!(report.codes().is_empty());
    torture(&image);
}

#[test]
fn reads_updates_in_a_row_and_extended_signatures() {
    let mut image = update(0x0008_06f8, 0x2b, Some(0x0008_06f4));
    image.extend(update(0x0000_0f07, 0x12, None));
    let report = scan(image.clone());
    assert_eq!(report.root()["attributes"]["updateCount"], 2);
    let first = &report.named("06-8f-08")["attributes"];
    assert_eq!(
        first["extendedSignatures"][0]["familyModelStepping"],
        "06-8f-04"
    );
    assert_eq!(first["checksumValid"], true);
    assert_eq!(report.named("0f-00-07")["offset"], 2048);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    torture(&image);
}

#[test]
fn reports_bad_checksums() {
    let mut image = update(0x0008_06f8, 0x2b, Some(0x0008_06f4));
    image[100] ^= 1;
    let report = scan(image);
    // The update and the extended signature no longer add up.
    assert!(report.codes().iter().all(|c| *c == "checksum-mismatch"));
    assert_eq!(report.root()["attributes"]["checksumValid"], false);
}

#[test]
fn reports_an_update_that_is_cut_short() {
    let mut image = update(0x0008_06e9, 0xf6, None);
    image.extend(update(0x0000_0f07, 0x12, None));
    image.truncate(1500);
    assert_eq!(scan(image).codes(), ["truncated"]);
}

#[test]
fn a_header_that_claims_too_much_hides_nothing() {
    // Other data, an update, a header of 16 MB without its data, an update.
    let mut image = vec![0x5a; 64];
    image.extend(update(0x0008_06e9, 0xf6, None));
    let mut header = update(0x0000_0f07, 0x12, None)[..48].to_vec();
    le32(&mut header, 32, 0x100_0000);
    image.extend(header);
    image.extend(update(0x0008_06f8, 0x2b, None));
    let report = scan(image);
    assert_eq!(report.codes(), ["truncated"]);
    let names: Vec<_> = report
        .identities()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["Intel microcode 06-8e-09", "Intel microcode 06-8f-08"]
    );
}
