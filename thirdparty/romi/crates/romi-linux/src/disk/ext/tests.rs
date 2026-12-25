//! ext2, ext4 and inline data images of `mke2fs -d`. The expected values are
//! those of the source files and of `debugfs`.

use super::superblock::Superblock;
use super::volume::Volume;
use crate::disk::testdata::unpack;
use romi_core::checksum::crc32c_raw;
use romi_core::testing::{Scanned, scan, torture};
use serde_json::json;

const MOTD: &str = "4a2423d6a37fbef51a8d8a7b8cdd4d1b9a89253b4936ad444ea528fb4f138af9";
const SPARSE: &str = "7c1d2470e87238531381c93ac00eb6f050cbe08d3139ab7fe47a82bc0dfaaca4";
const TOOL: &str = "7c9bbe5ec9b3fb774e8fa0f54247e93c34ddf8e5d16fe3073420de0ae81a262d";

fn ext(registry: &mut romi_core::Registry) {
    crate::disk::register(registry);
}

fn ext2() -> Vec<u8> {
    unpack(include_bytes!("../testdata/ext2.img.zz"))
}

fn ext4() -> Vec<u8> {
    unpack(include_bytes!("../testdata/ext4.img.zz"))
}

fn inline() -> Vec<u8> {
    unpack(include_bytes!("../testdata/inline.img.zz"))
}

/// Checks the files that all three images hold.
fn check_tree(report: &Scanned) {
    assert_eq!(report.root()["format"], "ext");
    let motd = report.path("etc/motd");
    assert_eq!(motd["sha256"], MOTD);
    assert_eq!(motd["attributes"]["mode"], "0640");
    assert_eq!(motd["attributes"]["uid"], 1000);
    assert_eq!(motd["attributes"]["gid"], 100);
    for name in ["bin/tool", "bin/same"] {
        let tool = report.path(name);
        assert_eq!(tool["sha256"], TOOL, "{name}");
        assert_eq!(tool["attributes"]["links"], 2);
        assert_eq!(
            tool["attributes"]["securityCapability"],
            "0100000200200000000000000000000000000000"
        );
    }
    assert_eq!(report.path("bin/fast")["attributes"]["target"], "tool");
    let slow = format!("/{}", "a".repeat(70));
    assert_eq!(report.path("bin/slow")["attributes"]["target"], slow);
    let console = &report.path("etc/console")["attributes"];
    assert_eq!(console["type"], "char-device");
    assert_eq!(console["deviceMajor"], 5);
    assert_eq!(console["deviceMinor"], 1);
    let paths = report.paths();
    let mut sorted = paths.clone();
    sorted.sort_by_key(|path| path.as_bytes());
    assert_eq!(paths, sorted);
    assert_eq!(
        paths.iter().filter(|p| p.starts_with("etc/entry")).count(),
        40
    );
}

#[test]
fn extents_and_metadata_checksums() {
    let report = scan(ext, ext4());
    check_tree(&report);
    let attributes = &report.root()["attributes"];
    assert_eq!(attributes["variant"], "ext4");
    assert_eq!(attributes["label"], "fixture");
    assert_eq!(attributes["uuid"], "01234567-89ab-cdef-0123-456789abcdef");
    assert_eq!(attributes["blockSize"], 1024);
    assert_eq!(report.path("etc/sparse")["size"], 400_000);
    assert_eq!(report.path("etc/sparse")["sha256"], SPARSE);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}

#[test]
fn indirect_block_maps() {
    let report = scan(ext, ext2());
    check_tree(&report);
    assert_eq!(report.root()["attributes"]["variant"], "ext2");
    assert_eq!(report.path("etc/sparse")["sha256"], SPARSE);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}

#[test]
fn inline_data() {
    let report = scan(ext, inline());
    check_tree(&report);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}

/// Offset of an inode, so that a test can damage it.
fn inode_at(image: &[u8], number: u32) -> usize {
    let sb = Superblock::read(image).unwrap();
    let mut volume = Volume::new(image, sb);
    let raw = volume.inode(number).unwrap();
    raw.as_ptr() as usize - image.as_ptr() as usize
}

fn inode_of(report: &Scanned, path: &str) -> u32 {
    u32::try_from(report.path(path)["attributes"]["inode"].as_u64().unwrap()).unwrap()
}

/// Rewrites the superblock checksum after a change.
fn seal(image: &mut [u8]) {
    let crc = crc32c_raw(!0, &image[1024..1024 + 0x3fc]);
    image[1024 + 0x3fc..2048].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn superblock_checksum_features_and_recovery() {
    let mut image = ext4();
    image[1024 + 0x78] ^= 1;
    assert_eq!(scan(ext, image).codes(), ["checksum-mismatch"]);

    let mut image = ext4();
    image[1024 + 0x60] |= 0x4;
    seal(&mut image);
    let report = scan(ext, image);
    assert_eq!(report.root()["attributes"]["needsRecovery"], true);

    let mut image = ext4();
    image[1024 + 0x63] |= 0x80;
    seal(&mut image);
    let report = scan(ext, image);
    assert_eq!(report.codes(), ["filesystem-unsupported"]);
    assert!(report.paths().is_empty());
}

#[test]
fn encrypted_files_and_directories() {
    let image = ext2();
    let clean = scan(ext, image.clone());
    let file = inode_at(&image, inode_of(&clean, "etc/motd"));
    let mut damaged = image.clone();
    damaged[file + 0x21] |= 0x08;
    let report = scan(ext, damaged);
    assert_eq!(report.codes(), ["encrypted"]);
    assert_eq!(report.path("etc/motd")["attributes"]["encrypted"], true);
    assert!(report.path("etc/motd")["sha256"].is_null());

    let directory = inode_at(&image, inode_of(&clean, "bin"));
    let mut damaged = image;
    damaged[directory + 0x21] |= 0x08;
    let report = scan(ext, damaged);
    assert!(report.codes().contains(&"encrypted"));
    assert!(!report.paths().contains(&"bin/tool"));
}

#[test]
fn a_directory_that_holds_the_root_is_a_cycle() {
    let mut image = ext2();
    let root = inode_at(&image, 2);
    let block = u32::from_le_bytes(image[root + 0x28..root + 0x2c].try_into().unwrap());
    let start = block as usize * 1024;
    let name = image[start..start + 1024]
        .windows(3)
        .position(|window| window == b"bin")
        .unwrap();
    // The inode number is eight bytes before the name.
    image[start + name - 8..start + name - 4].copy_from_slice(&2_u32.to_le_bytes());
    assert_eq!(scan(ext, image).codes(), ["cycle"]);
}

#[test]
fn impossible_structures_are_diagnosed() {
    let image = ext4();
    let clean = scan(ext, image.clone());
    let sparse = inode_at(&image, inode_of(&clean, "etc/sparse"));

    // An extent tree that points back into itself.
    let mut damaged = image.clone();
    damaged[sparse + 0x28 + 6] = 9;
    let report = scan(ext, damaged);
    assert_eq!(report.codes(), ["malformed"]);
    assert_eq!(
        report.path("etc/sparse")["attributes"]["declaredSize"],
        400_000
    );

    // A size far beyond the filesystem.
    let mut damaged = image.clone();
    damaged[sparse + 0x6c] = 1;
    assert_eq!(scan(ext, damaged).codes(), ["section-budget"]);

    // A directory entry of length zero.
    let mut damaged = image.clone();
    let tool = damaged.windows(4).position(|w| w == b"tool").unwrap();
    damaged[tool - 4..tool - 2].copy_from_slice(&[0, 0]);
    assert!(scan(ext, damaged).codes().contains(&"malformed"));
}

#[test]
fn a_cut_image_keeps_what_it_can() {
    let mut image = ext2();
    image.truncate(200 * 1024);
    let report = scan(ext, image);
    assert!(report.codes().contains(&"truncated"));
    assert_eq!(report.root()["format"], "ext");
}

#[test]
fn a_backup_superblock_is_not_a_filesystem() {
    let mut image = ext4();
    image[1024 + 0x5a] = 1;
    assert_eq!(scan(ext, image).root()["format"], "unknown");
}

#[test]
fn the_features_are_listed_by_name() {
    let report = scan(ext, inline());
    let features = report.root()["attributes"]["features"].as_array().unwrap();
    assert!(features.contains(&json!("inline_data")));
    assert!(features.contains(&json!("metadata_csum")));
}

#[test]
fn damaged_filesystems_never_panic() {
    torture(ext, &ext4());
    torture(ext, &ext2());
    torture(ext, &inline());
}
