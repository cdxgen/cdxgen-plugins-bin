//! A FAT12 image of `mkfs.vfat` and `mcopy`, and small FAT32 volumes built
//! here.

use crate::disk::testdata::unpack;
use romi_core::testing::{scan, torture};
use serde_json::json;

const LONG: &str = "4a2423d6a37fbef51a8d8a7b8cdd4d1b9a89253b4936ad444ea528fb4f138af9";
const KERNEL: &str = "1e668e6b850b1eb4bb89dc81d727b07b973d7d19e8fc87bcc55ab21c0a88da7a";

fn fat(registry: &mut romi_core::Registry) {
    crate::disk::register(registry);
}

fn fat12() -> Vec<u8> {
    unpack(include_bytes!("../testdata/fat12.img.zz"))
}

#[test]
fn names_attributes_and_content() {
    let report = scan(fat, fat12());
    assert_eq!(report.root()["format"], "fat");
    let attributes = &report.root()["attributes"];
    assert_eq!(attributes["variant"], "fat12");
    assert_eq!(attributes["label"], "ROMIBOOT");
    assert_eq!(attributes["volumeId"], "0x1234abcd");
    assert_eq!(
        report.paths(),
        [
            "EMPTY",
            "KERNEL.IMG",
            "Long Directory Name",
            "Long Directory Name/a long file name.txt",
            "config.txt",
            "Ünïcode ✓.txt",
        ]
    );
    let long = report.path("Long Directory Name/a long file name.txt");
    assert_eq!(long["sha256"], LONG);
    assert_eq!(report.path("KERNEL.IMG")["sha256"], KERNEL);
    assert_eq!(report.path("KERNEL.IMG")["size"], 3000);
    assert_eq!(
        report.path("config.txt")["attributes"]["fatAttributes"],
        json!(["readOnly", "hidden", "archive"])
    );
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}

/// Where the 32-byte entry whose short name is `name` starts.
fn entry(image: &[u8], name: &[u8; 11]) -> usize {
    image.windows(11).position(|w| w == name).unwrap()
}

fn cluster_of(image: &[u8], name: &[u8; 11]) -> usize {
    let at = entry(image, name);
    usize::from(u16::from_le_bytes([image[at + 26], image[at + 27]]))
}

/// Writes a FAT12 table entry in the first table.
fn link(image: &mut [u8], cluster: usize, value: u16) {
    let at = 512 + cluster + cluster / 2;
    let mut pair = u16::from_le_bytes([image[at], image[at + 1]]);
    pair = if cluster.is_multiple_of(2) {
        pair & 0xf000 | value
    } else {
        pair & 0x000f | value << 4
    };
    image[at..at + 2].copy_from_slice(&pair.to_le_bytes());
}

#[test]
fn broken_cluster_chains() {
    let image = fat12();
    let first = cluster_of(&image, b"KERNEL  IMG");

    let mut looped = image.clone();
    link(&mut looped, first, first as u16);
    assert_eq!(scan(fat, looped).codes(), ["cycle"]);

    let mut short = image.clone();
    link(&mut short, first, 0xfff);
    let report = scan(fat, short);
    assert_eq!(report.codes(), ["truncated"]);
    assert_eq!(
        report.path("KERNEL.IMG")["attributes"]["declaredSize"],
        3000
    );

    let mut free = image;
    link(&mut free, first, 0);
    assert_eq!(scan(fat, free).codes(), ["malformed"]);
}

#[test]
fn a_long_name_with_a_wrong_checksum_is_replaced() {
    let mut image = fat12();
    let at = entry(&image, b"ALONGF~1TXT");
    image[at - 32 + 13] ^= 1;
    let report = scan(fat, image);
    assert_eq!(report.codes(), ["checksum-mismatch"]);
    assert!(report.paths().contains(&"Long Directory Name/ALONGF~1.TXT"));
}

#[test]
fn a_directory_that_holds_itself_is_a_cycle() {
    let mut image = fat12();
    let directory = cluster_of(&image, b"LONGDI~1   ");
    // Turn the file inside into a directory that starts at its parent.
    let at = entry(&image, b"ALONGF~1TXT");
    image[at + 11] = 0x10;
    image[at + 26..at + 28].copy_from_slice(&(directory as u16).to_le_bytes());
    assert_eq!(scan(fat, image).codes(), ["cycle"]);
}

/// A FAT32 volume with one file, `A.TXT`, in the root directory.
fn fat32() -> Vec<u8> {
    let mut image = vec![0; 16 * 512];
    image[..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
    image[11..13].copy_from_slice(&512_u16.to_le_bytes());
    image[13] = 1;
    image[14] = 1;
    image[16] = 1;
    image[21] = 0xf8;
    image[32..36].copy_from_slice(&16_u32.to_le_bytes());
    image[36] = 1;
    image[44] = 2;
    image[510..512].copy_from_slice(&[0x55, 0xaa]);
    let table = [0x0fff_fff8_u32, 0x0fff_ffff, 0x0fff_ffff, 0x0fff_ffff];
    for (index, value) in table.iter().enumerate() {
        image[512 + index * 4..516 + index * 4].copy_from_slice(&value.to_le_bytes());
    }
    // Cluster 2 is the root directory and cluster 3 the file.
    let entry = 2 * 512;
    image[entry..entry + 11].copy_from_slice(b"A       TXT");
    image[entry + 11] = 0x20;
    image[entry + 26] = 3;
    image[entry + 28] = 5;
    image[3 * 512..3 * 512 + 5].copy_from_slice(b"hello");
    image
}

#[test]
fn fat32_and_exfat() {
    let report = scan(fat, fat32());
    assert_eq!(report.root()["attributes"]["variant"], "fat32");
    assert_eq!(
        report.path("A.TXT")["sha256"],
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert!(report.codes().is_empty(), "{:?}", report.codes());

    let mut exfat = vec![0; 1024];
    exfat[..11].copy_from_slice(b"\xeb\x76\x90EXFAT   ");
    exfat[72] = 2;
    exfat[108] = 9;
    exfat[510..512].copy_from_slice(&[0x55, 0xaa]);
    let report = scan(fat, exfat);
    assert_eq!(report.root()["format"], "fat");
    assert_eq!(report.codes(), ["filesystem-unsupported"]);
}

#[test]
fn a_volume_larger_than_the_data_is_reported() {
    let mut image = fat32();
    image.truncate(10 * 512);
    let report = scan(fat, image);
    assert_eq!(report.codes(), ["truncated"]);
    assert_eq!(report.paths(), ["A.TXT"]);
}

#[test]
fn damaged_volumes_never_panic() {
    torture(fat, &fat32());
    torture(fat, &fat12()[..20 * 1024]);
    torture(fat, &fat12());
}

#[test]
fn the_high_cluster_word_is_for_fat32_only() {
    let mut image = fat12();
    let at = entry(&image, b"KERNEL  IMG");
    image[at + 20] = 1;
    let report = scan(fat, image);
    assert_eq!(report.path("KERNEL.IMG")["sha256"], KERNEL);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}
