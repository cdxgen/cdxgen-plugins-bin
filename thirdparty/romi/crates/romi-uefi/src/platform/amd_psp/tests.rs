use super::super::testkit::*;
use super::directory::fletcher32;

/// A directory entry: type, size and address.
type Entry = (u8, u32, u64);

fn directory(image: &mut Vec<u8>, at: usize, cookie: &[u8; 4], entries: &[Entry]) {
    let size = if cookie == b"$BHD" { 24 } else { 16 };
    put(image, at, cookie);
    le32(image, at + 8, entries.len() as u32);
    le32(image, at + 12, 0);
    for (index, (kind, length, address)) in entries.iter().enumerate() {
        let entry = at + 16 + index * size;
        put(image, entry, &[*kind, 0, 0, 0]);
        le32(image, entry + 4, *length);
        le64(image, entry + 8, *address);
        if size == 24 {
            le64(image, entry + 16, u64::MAX);
        }
    }
    let end = at + 16 + entries.len() * size;
    let checksum = fletcher32(&image[at + 8..end]);
    le32(image, at + 4, checksum);
}

/// The data starts with the structure, as a `amdfw` file does.
fn image() -> Vec<u8> {
    let mut image = vec![0xff; 0x1000];
    le32(&mut image, 0, 0x55aa_55aa);
    le32(&mut image, 0x10, 0xff00_0100);
    le32(&mut image, 0x18, 0xff00_0200);
    directory(
        &mut image,
        0x100,
        b"$PSP",
        &[(0x01, 0x40, 0xff00_0400), (0x0b, u32::MAX, 0x30)],
    );
    directory(&mut image, 0x200, b"$BHD", &[(0x62, 0x20, 0xff00_0500)]);
    put(&mut image, 0x800, b"AGESA!V9\0\0\0ComboAm4v2PI 1.2.0.A\0");
    image
}

#[test]
fn fletcher_matches_the_published_vectors() {
    // Sums modulo 65535 do not depend on starting at zero or at all ones.
    assert_eq!(fletcher32(b"abcdef"), 0x5650_2d2a);
    assert_eq!(fletcher32(b"abcdefgh"), 0xebe1_9591);
}

#[test]
fn reads_directories_entries_and_agesa() {
    let image = image();
    let report = scan(image.clone());
    let a = &report.root()["attributes"];
    assert_eq!(report.root()["format"], "amd-psp");
    assert_eq!(a["pspDirectory"], "0xff000100");
    assert_eq!(a["agesaVersions"][0], "ComboAm4v2PI 1.2.0.A");
    let psp = &report.named("$PSP")["attributes"];
    assert_eq!(psp["entryCount"], 2);
    assert_eq!(psp["entriesWithoutData"][0]["value"], "0x30");
    let loader = &report.named("PSP initial bootloader");
    assert_eq!(loader["offset"], 0x400);
    assert_eq!(loader["size"], 0x40);
    assert_eq!(report.named("BIOS binary")["size"], 0x20);
    assert_eq!(report.identities()[0]["name"], "AGESA");
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    torture(&image);
}

#[test]
fn reports_bad_checksums_and_locations() {
    let mut image = image();
    image[0x104] ^= 1;
    assert_eq!(scan(image.clone()).codes(), ["checksum-mismatch"]);

    directory(&mut image, 0x100, b"$PSP", &[(0x01, 0x40, 0xff00_8000)]);
    assert_eq!(scan(image).codes(), ["truncated"]);
}
