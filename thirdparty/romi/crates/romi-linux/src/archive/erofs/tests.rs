use crate::archive::bits::{CRC32C, crc32};
use crate::archive::testkit::*;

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
        assert_eq!(attributes["uuid"], "01234567-89AB-CDEF-0123-456789ABCDEF");
        assert_eq!(attributes["created"], "2023-11-14T22:13:20Z");
    }
}

#[test]
fn compressed_files() {
    for image in [LZ4, LEGACY, LZMA, DEFLATE, ZSTD, ZTAIL, FRAGMENTS] {
        check_tree(&scan(image), Stored::all(BIG));
    }
    assert_eq!(scan(LZMA).root()["attributes"]["compression"][0], "lzma");
}

#[test]
fn damage_is_named() {
    // `mkfs.erofs` leaves out the checksum for blocks of 512 bytes, so it is
    // added here: CRC32-C of the superblock block with the field zero.
    let mut sealed = patched(NONE, 1024 + 8, &[NONE[1024 + 8] | 1]);
    let sum = crc32(CRC32C, &[&sealed[1024..1028], &[0; 4], &sealed[1032..1536]]);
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

#[test]
fn torture_images() {
    for image in [NONE, CHUNKS, LZ4, ZTAIL, FRAGMENTS, LZMA] {
        torment(image);
    }
}
