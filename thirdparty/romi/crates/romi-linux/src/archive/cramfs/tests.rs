use crate::archive::testkit::*;

const LITTLE: &[u8] = include_bytes!("testdata/cramfs-little");
const BIG_ENDIAN: &[u8] = include_bytes!("testdata/cramfs-big");

/// CramFS keeps the low 8 bits of a group.
fn stored() -> Stored {
    Stored {
        group: 2000 % 256,
        capabilities: false,
        ..Stored::all(BIG)
    }
}

#[test]
fn both_byte_orders() {
    for (image, order) in [(LITTLE, None), (BIG_ENDIAN, Some("big"))] {
        let report = scan(image);
        check_tree(&report, stored());
        let attributes = &report.root()["attributes"];
        assert_eq!(attributes["byteOrder"].as_str(), order);
        assert_eq!(attributes["label"], "tiny");
        assert_eq!(attributes["version"], 2);
    }
}

#[test]
fn after_a_boot_block() {
    // The offsets of an image count from its start, so only an image made
    // with padding can be shifted. Without it the files are damaged, but the
    // superblock is still found.
    let mut image = vec![0; 512];
    image.extend(LITTLE);
    assert_eq!(scan(image).root()["format"], "cramfs");
}

#[test]
fn damage_is_named() {
    let changed = scan(patched(LITTLE, 4000, &[1]));
    assert_eq!(changed.codes(), ["checksum-mismatch"]);
    let cut = scan(&LITTLE[..200]);
    assert!(cut.codes().contains(&"truncated"), "{:?}", cut.codes());
}

/// An image without a checksum whose root directory holds itself.
fn looping() -> Vec<u8> {
    let mut image = vec![0; 92];
    image[..4].copy_from_slice(&0x28cd_3d45_u32.to_le_bytes());
    image[4..8].copy_from_slice(&92u32.to_le_bytes());
    image[16..32].copy_from_slice(b"Compressed ROMFS");
    // Mode and owner, size, then name length (in words) and data offset.
    for (at, size, name, offset) in [(64, 16u32, 0u32, 76u32), (76, 16, 1, 76)] {
        image[at..at + 4].copy_from_slice(&0o040_755_u32.to_le_bytes());
        image[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        image[at + 8..at + 12].copy_from_slice(&(name | (offset / 4) << 6).to_le_bytes());
    }
    image[88..92].copy_from_slice(b"loop");
    image
}

#[test]
fn a_directory_loop() {
    let report = scan(looping());
    assert_eq!(report.paths(), ["/"]);
    assert_eq!(report.codes(), ["cycle"]);
}

#[test]
fn torture_images() {
    torment(LITTLE);
    torment(BIG_ENDIAN);
    torment(&looping());
}
