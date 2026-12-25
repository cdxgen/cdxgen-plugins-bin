use crate::archive::testkit::*;

const GZIP: &[u8] = include_bytes!("testdata/sq-gzip");
const XZ: &[u8] = include_bytes!("testdata/sq-xz");
const ZSTD: &[u8] = include_bytes!("testdata/sq-zstd");
const LZO: &[u8] = include_bytes!("testdata/sq-lzo");
const LZ4: &[u8] = include_bytes!("testdata/sq-lz4");
const LZMA: &[u8] = include_bytes!("testdata/sq-lzma");
const V3_LITTLE: &[u8] = include_bytes!("testdata/sq-v3-le");
const V3_BIG: &[u8] = include_bytes!("testdata/sq-v3-be");

#[test]
fn every_compressor_lists_the_tree() {
    for (name, image) in [
        ("gzip", GZIP),
        ("xz", XZ),
        ("zstd", ZSTD),
        ("lzo", LZO),
        ("lz4", LZ4),
        ("lzma", LZMA),
    ] {
        let report = scan(image);
        check_tree(&report, Stored::all(BIG));
        let attributes = &report.root()["attributes"];
        assert_eq!(attributes["compressors"][0], name);
        assert_eq!(attributes["formatVersion"], "4.0");
        assert_eq!(attributes["blockSize"], 4096);
        assert_eq!(attributes["inodes"], 7);
        assert_eq!(attributes["createdTime"], 1_700_000_000);
        let hard = &report.path("hard")["attributes"];
        assert_eq!(hard["links"], 2);
        assert_eq!(hard["inode"], report.path("d/hello")["attributes"]["inode"]);
    }
}

#[test]
fn version_3_in_both_byte_orders() {
    for (image, order) in [(V3_LITTLE, "little"), (V3_BIG, "big")] {
        let report = scan(image);
        check_tree(
            &report,
            Stored {
                capabilities: false,
                ..Stored::all(BIG)
            },
        );
        let attributes = &report.root()["attributes"];
        assert_eq!(attributes["formatVersion"], "3.1");
        assert_eq!(attributes["compressors"][0], "gzip");
        assert_eq!(attributes["byteOrder"], order);
    }
}

#[test]
fn unsupported_variants_are_named() {
    // Version 2.1, a vendor magic, and 4.0 in big endian.
    let mut old = patched(GZIP, 28, &[2, 0, 1, 0]);
    old[34..36].copy_from_slice(&12u16.to_le_bytes());
    let vendor = patched(V3_LITTLE, 0, b"shsq");
    let mut big = vec![0; 96];
    big[..4].copy_from_slice(b"sqsh");
    big[12..16].copy_from_slice(&4096u32.to_be_bytes());
    big[22..24].copy_from_slice(&12u16.to_be_bytes());
    big[28..30].copy_from_slice(&4u16.to_be_bytes());
    big[40..48].copy_from_slice(&96u64.to_be_bytes());
    big[64..72].copy_from_slice(&90u64.to_be_bytes());
    big[72..80].copy_from_slice(&91u64.to_be_bytes());
    for image in [old, vendor, big] {
        let report = scan(image);
        assert_eq!(report.root()["format"], "squashfs");
        assert_eq!(report.codes(), ["filesystem-unsupported"]);
        assert!(report.paths().is_empty());
    }
}

#[test]
fn damage_is_named() {
    // The compressor field.
    let unknown = scan(patched(GZIP, 20, &[9, 0]));
    assert_eq!(unknown.codes(), ["compression-unsupported"]);
    // The first data block, which follows the superblock.
    let damaged = scan(patched(GZIP, 96, &[0xff; 4]));
    assert_eq!(damaged.codes(), ["decompression-failed"]);
    assert!(damaged.path("big")["sha256"].is_null());
    assert_eq!(damaged.path("own")["size"], 1);
    let cut = scan(&GZIP[..GZIP.len() - 40]);
    assert!(cut.codes().contains(&"truncated"));
}

/// A 4.0 image without compression, with the root directory holding
/// `members`: names and the inode they point to, which is the root (0) or an
/// empty file (32).
fn uncompressed(members: &[(&[u8], u16)]) -> Vec<u8> {
    fn block(out: &mut Vec<u8>, content: &[u8]) {
        out.extend((0x8000 | content.len() as u16).to_le_bytes());
        out.extend(content);
    }
    let mut listing = Vec::new();
    listing.extend((members.len() as u32 - 1).to_le_bytes());
    listing.extend([0; 4]); // Inodes are in the first block of the table.
    listing.extend(1u32.to_le_bytes());
    for (name, offset) in members {
        listing.extend(offset.to_le_bytes());
        listing.extend([0; 2]);
        listing.extend(2u16.to_le_bytes());
        listing.extend((name.len() as u16 - 1).to_le_bytes());
        listing.extend(*name);
    }
    let mut inodes = Vec::new();
    // The root directory: type, mode, uid, gid, time, number.
    for field in [1u16, 0o755, 0, 0] {
        inodes.extend(field.to_le_bytes());
    }
    inodes.extend([0; 8]);
    inodes.extend([0; 4]); // Listing block.
    inodes.extend(2u32.to_le_bytes());
    inodes.extend((listing.len() as u16 + 3).to_le_bytes());
    inodes.extend([0; 2]);
    inodes.extend([0; 4]);
    // An empty file.
    for field in [2u16, 0o644, 0, 0] {
        inodes.extend(field.to_le_bytes());
    }
    inodes.extend([0; 8]);
    inodes.extend([0; 4]);
    inodes.extend(u32::MAX.to_le_bytes());
    inodes.extend([0; 8]);

    let mut image = vec![0; 96];
    let inode_table = image.len();
    block(&mut image, &inodes);
    let directory_table = image.len();
    block(&mut image, &listing);
    let ids = image.len();
    block(&mut image, &[0; 4]);
    let id_table = image.len();
    image.extend((ids as u64).to_le_bytes());
    let used = image.len() as u64;
    image[..4].copy_from_slice(b"hsqs");
    image[12..16].copy_from_slice(&4096u32.to_le_bytes());
    image[20..22].copy_from_slice(&1u16.to_le_bytes());
    image[22..24].copy_from_slice(&12u16.to_le_bytes());
    image[26..28].copy_from_slice(&1u16.to_le_bytes());
    image[28..30].copy_from_slice(&4u16.to_le_bytes());
    for (at, value) in [
        (40, used),
        (48, id_table as u64),
        (56, u64::MAX),
        (64, inode_table as u64),
        (72, directory_table as u64),
        (80, u64::MAX),
    ] {
        image[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    image
}

#[test]
fn loops_and_impossible_names() {
    let report = scan(uncompressed(&[
        (b"..", 32),
        (b"a/b", 32),
        (b"loop", 0),
        (b"ok", 32),
    ]));
    assert_eq!(report.paths(), ["/", "..", "ok"]);
    assert_eq!(report.codes(), ["malformed", "cycle", "unsafe-path"]);
}

#[test]
fn torture_images() {
    for image in [GZIP, XZ, V3_BIG] {
        torment(image);
    }
    torment(&uncompressed(&[(b"loop", 0), (b"ok", 32)]));
}
