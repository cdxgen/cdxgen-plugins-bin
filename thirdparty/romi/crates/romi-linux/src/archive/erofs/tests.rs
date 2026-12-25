use crate::archive::testkit::*;
use romi_core::checksum::crc32c_raw;

const NONE: &[u8] = include_bytes!("testdata/er-none");
const LZ4: &[u8] = include_bytes!("testdata/er-lz4");
const LEGACY: &[u8] = include_bytes!("testdata/er-legacy");
const LZMA: &[u8] = include_bytes!("testdata/er-lzma");
const DEFLATE: &[u8] = include_bytes!("testdata/er-deflate");
const ZSTD: &[u8] = include_bytes!("testdata/er-zstd");
const ZTAIL: &[u8] = include_bytes!("testdata/er-ztail");
const FRAGMENTS: &[u8] = include_bytes!("testdata/er-frag");
const CHUNKS: &[u8] = include_bytes!("testdata/er-chunk");

#[test]
fn plain_and_chunked_files() {
    for image in [NONE, CHUNKS] {
        let report = scan(image);
        check_tree(&report, Stored::all(SMALL));
        let attributes = &report.root()["attributes"];
        assert_eq!(attributes["blockSize"], 512);
        assert_eq!(attributes["label"], "tiny");
        assert_eq!(attributes["uuid"], "01234567-89ab-cdef-0123-456789abcdef");
        assert_eq!(attributes["createdTime"], 1_700_000_000);
    }
}

#[test]
fn compressed_files() {
    for image in [LZ4, LEGACY, LZMA, DEFLATE, ZSTD, ZTAIL, FRAGMENTS] {
        check_tree(&scan(image), Stored::all(BIG));
    }
    assert_eq!(scan(LZMA).root()["attributes"]["compressors"][0], "lzma");
}

#[test]
fn damage_is_named() {
    // `mkfs.erofs` leaves out the checksum for blocks of 512 bytes, so it is
    // added here: CRC32-C of the superblock block with the field zero.
    let mut sealed = patched(NONE, 1024 + 8, &[NONE[1024 + 8] | 1]);
    let sum = crc32c_raw(crc32c_raw(!0, &sealed[1024..1028]), &[0; 4]);
    let sum = crc32c_raw(sum, &sealed[1032..1536]);
    sealed[1028..1032].copy_from_slice(&sum.to_le_bytes());
    assert!(scan(sealed.clone()).codes().is_empty());
    sealed[1024 + 64] = b'T';
    let changed = scan(sealed);
    assert_eq!(changed.codes(), ["checksum-mismatch"]);
    assert_eq!(changed.path("d/hello")["sha256"], HELLO);
    // A feature bit that no version defines, and no checksum to disagree.
    let mut unknown = patched(NONE, 1024 + 8, &[0]);
    unknown[1024 + 80..1024 + 84].copy_from_slice(&0x8000u32.to_le_bytes());
    assert_eq!(scan(unknown).codes(), ["filesystem-unsupported"]);
    // The inodes are gone.
    let cut = scan(&LZ4[..1200]);
    assert!(cut.codes().contains(&"truncated"), "{:?}", cut.codes());
}

/// An image of 512-byte blocks with a root directory that holds itself.
fn looping() -> Vec<u8> {
    let mut image = vec![0; 2048];
    let superblock = &mut image[1024..];
    superblock[..4].copy_from_slice(&0xe0f5_e1e2_u32.to_le_bytes());
    superblock[12] = 9;
    superblock[40..44].copy_from_slice(&3u32.to_le_bytes()); // Metadata block.
    let mut listing = Vec::new();
    for (nid, offset) in [(0u64, 24u16), (0, 28)] {
        listing.extend(nid.to_le_bytes());
        listing.extend(offset.to_le_bytes());
        listing.extend([2, 0]);
    }
    listing.extend(b"loop");
    listing.extend(b"more");
    // A compact inode with its data inline.
    let mut inode = vec![0; 32];
    inode[..2].copy_from_slice(&4u16.to_le_bytes());
    inode[4..6].copy_from_slice(&0o040_755_u16.to_le_bytes());
    inode[8..12].copy_from_slice(&(listing.len() as u32).to_le_bytes());
    image.truncate(1536);
    image.extend(inode);
    image.extend(listing);
    image
}

#[test]
fn a_directory_loop() {
    let report = scan(looping());
    assert_eq!(report.paths(), ["/"]);
    assert_eq!(report.codes(), ["cycle"]);
}

/// An image of 512-byte blocks whose root holds one entry `f`, an inode with
/// the given layout, mode, size and data after it.
fn single(layout: u16, mode: u16, size: u32, word: u32, data: &[u8]) -> Vec<u8> {
    let mut image = looping();
    image.truncate(1536);
    let mut listing = Vec::new();
    listing.extend(2u64.to_le_bytes());
    listing.extend(12u16.to_le_bytes());
    listing.extend([1, 0]);
    listing.push(b'f');
    let mut root = vec![0; 32];
    root[..2].copy_from_slice(&4u16.to_le_bytes());
    root[4..6].copy_from_slice(&0o040_755_u16.to_le_bytes());
    root[8..12].copy_from_slice(&(listing.len() as u32).to_le_bytes());
    image.extend(root);
    image.extend(listing);
    // Inode 2 is 64 bytes into the metadata.
    image.resize(1536 + 64, 0);
    let mut inode = vec![0; 32];
    inode[..2].copy_from_slice(&(layout << 1).to_le_bytes());
    inode[4..6].copy_from_slice(&mode.to_le_bytes());
    inode[8..12].copy_from_slice(&size.to_le_bytes());
    inode[16..20].copy_from_slice(&word.to_le_bytes());
    image.extend(inode);
    image.extend(data);
    image
}

#[test]
fn a_hole_far_larger_than_the_image_is_refused() {
    // One chunk of 2^31 blocks that holds no data.
    let report = scan(single(4, 0o100_644, u32::MAX, 0x1f, &[0xff; 4]));
    assert_eq!(report.codes(), ["ratio-limit"]);
    assert!(report.path("f")["sha256"].is_null());
}

#[test]
fn a_link_target_longer_than_a_path_is_not_read() {
    let report = scan(single(2, 0o120_777, 5000, 0, &[b't'; 5000]));
    assert_eq!(report.codes(), ["malformed"]);
    assert!(report.path("f")["attributes"]["target"].is_null());
}

#[test]
fn torture_images() {
    for image in [NONE, CHUNKS, LZ4, ZTAIL, FRAGMENTS, LZMA] {
        torment(image);
    }
}
