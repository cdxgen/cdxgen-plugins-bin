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

/// The 12 bytes of an inode, little-endian, with the name length in words and
/// the offset in bytes.
fn inode(mode: u32, size: u32, name: u32, offset: u32) -> [u8; 12] {
    let mut out = [0; 12];
    out[..4].copy_from_slice(&mode.to_le_bytes());
    out[4..8].copy_from_slice(&size.to_le_bytes());
    out[8..].copy_from_slice(&(name | (offset / 4) << 6).to_le_bytes());
    out
}

#[test]
fn directories_that_share_entries_are_bounded() {
    // 200 directories whose listings are the same 12,000 nameless entries,
    // each starting 12 bytes after the one before.
    const DIRECTORIES: u32 = 200;
    const ENTRIES: u32 = 12_000;
    let mut image = looping();
    image.truncate(76);
    let shared = 76 + DIRECTORIES * 16;
    image[64..76].copy_from_slice(&inode(0o040_755, DIRECTORIES * 16, 0, 76));
    for index in 0..DIRECTORIES {
        let size = ENTRIES * 12;
        image.extend(inode(0o040_755, size, 1, shared + index * 12));
        image.extend(format!("{index:04}").bytes());
    }
    for _ in 0..ENTRIES + DIRECTORIES {
        image.extend(inode(0o100_644, 0, 0, 0));
    }
    let length = image.len() as u32;
    image[4..8].copy_from_slice(&length.to_le_bytes());
    let report = scan(image);
    assert!(
        report.codes().contains(&"item-limit"),
        "{:?}",
        report.codes()
    );
    assert_eq!(report.paths().len(), 1 + DIRECTORIES as usize);
}

#[test]
fn a_link_target_longer_than_a_path_is_not_read() {
    // Two blocks that are stored as they are, so the feature that allows it
    // is set.
    let mut image = looping();
    image.truncate(76);
    image[8..12].copy_from_slice(&0x800u32.to_le_bytes());
    image[64..76].copy_from_slice(&inode(0o040_755, 16, 0, 76));
    image.extend(inode(0o120_777, 5000, 1, 92));
    image.extend(b"link");
    for end in [100u32 + 4096, 100 + 5000] {
        image.extend((end | 1 << 31).to_le_bytes());
    }
    image.resize(100 + 5000, b't');
    let length = image.len() as u32;
    image[4..8].copy_from_slice(&length.to_le_bytes());
    let report = scan(image);
    assert_eq!(report.codes(), ["malformed"]);
    assert!(report.path("link")["attributes"]["target"].is_null());
}

#[test]
fn torture_images() {
    torment(LITTLE);
    torment(BIG_ENDIAN);
    torment(&looping());
}
