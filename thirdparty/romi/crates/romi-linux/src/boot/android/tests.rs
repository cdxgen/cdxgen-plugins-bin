//! Images are laid out as `bootimg.h` and `sparse_format.h` describe them.

use crate::boot::testutil::{attribute, scan, torture};
use romi_core::Limits;
use romi_core::testing::scan_with;

fn pad(out: &mut Vec<u8>, page: usize) {
    out.resize(out.len().next_multiple_of(page), 0);
}

fn text(out: &mut Vec<u8>, value: &str, size: usize) {
    let end = out.len() + size;
    out.extend(value.as_bytes());
    out.resize(end, 0);
}

fn words(out: &mut Vec<u8>, values: &[u32]) {
    out.extend(values.iter().flat_map(|value| value.to_le_bytes()));
}

/// Version 14.0.0, patch level 2024-03.
const OS_VERSION: u32 = 14 << 25 | (24 << 4 | 3);

fn boot_v2() -> Vec<u8> {
    let page = 2048;
    let mut out = b"ANDROID!".to_vec();
    words(&mut out, &[6, 0x1000_8000, 7, 0x1100_0000, 0, 0x10f0_0000]);
    words(&mut out, &[0x1000_0100, page, 2, OS_VERSION]);
    text(&mut out, "board", 16);
    text(&mut out, "console=ttyS0", 512);
    out.extend([0xab; 32]);
    text(&mut out, "", 1024);
    words(&mut out, &[0, 0, 0, 1660, 3]);
    out.extend(0x11f0_0000_u64.to_le_bytes());
    for part in [&b"kernel"[..], b"ramdisk", b"dtb"] {
        pad(&mut out, 2048);
        out.extend(part);
    }
    pad(&mut out, 2048);
    out
}

#[test]
fn version_two_lists_each_section() {
    let report = scan(boot_v2());
    let root = report.root();
    assert_eq!(root["format"], "android-boot");
    assert_eq!(attribute(root, "headerVersion"), 2);
    assert_eq!(attribute(root, "osVersion"), "14.0.0");
    assert_eq!(attribute(root, "osPatchLevel"), "2024-03");
    assert_eq!(attribute(root, "commandLine"), "console=ttyS0");
    assert_eq!(attribute(root, "boardName"), "board");
    for (name, offset, size) in [("kernel", 2048, 6), ("ramdisk", 4096, 7), ("dtb", 6144, 3)] {
        let node = report.named(name);
        assert_eq!(
            (&node["offset"], &node["size"]),
            (&offset.into(), &size.into())
        );
    }
    assert!(report.codes().is_empty());
}

#[test]
fn version_four_uses_pages_of_4096_bytes() {
    let mut image = b"ANDROID!".to_vec();
    words(&mut image, &[5, 3, OS_VERSION, 1584, 0, 0, 0, 0, 4]);
    text(&mut image, "quiet", 1536);
    words(&mut image, &[4]);
    for part in [&b"vmlin"[..], b"ram", b"sign"] {
        pad(&mut image, 4096);
        image.extend(part);
    }
    pad(&mut image, 4096);
    let report = scan(image);
    assert_eq!(attribute(report.root(), "headerVersion"), 4);
    assert_eq!(report.named("kernel")["offset"], 4096);
    assert_eq!(report.named("ramdisk")["offset"], 8192);
    assert_eq!(report.named("signature")["offset"], 12288);
}

fn vendor_v4() -> Vec<u8> {
    let mut out = b"VNDRBOOT".to_vec();
    words(&mut out, &[4, 2048, 0x1000_8000, 0x1100_0000, 10]);
    text(&mut out, "vendor=1", 2048);
    words(&mut out, &[0x1000_0100]);
    text(&mut out, "vb", 16);
    words(&mut out, &[2128, 3]);
    out.extend(0_u64.to_le_bytes());
    words(&mut out, &[2 * 108, 2, 108, 8]);
    pad(&mut out, 2048);
    out.extend(b"firstsecnd");
    pad(&mut out, 2048);
    out.extend(b"dtb");
    pad(&mut out, 2048);
    for (size, offset, kind, name) in [(5, 0, 1, ""), (5, 5, 3, "dlkm")] {
        words(&mut out, &[size, offset, kind]);
        text(&mut out, name, 32);
        out.extend([0; 64]);
    }
    pad(&mut out, 2048);
    out.extend(b"a.b=c\nd=e\n");
    out.truncate(out.len() - 2);
    pad(&mut out, 2048);
    out
}

#[test]
fn vendor_ramdisks_follow_their_table() {
    let report = scan(vendor_v4());
    assert_eq!(attribute(report.root(), "variant"), "vendor");
    let first = report.named("vendor-ramdisk");
    assert_eq!(attribute(first, "ramdiskType"), "platform");
    assert_eq!(first["size"], 5);
    let second = report.named("vendor-ramdisk-dlkm");
    assert_eq!(attribute(second, "ramdiskType"), "dlkm");
    assert_eq!(second["offset"], 4096 + 5);
    let config = report.named("bootconfig");
    assert_eq!(attribute(config, "parameters")[0], "a.b=c");
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}

#[test]
fn unknown_versions_and_page_sizes_are_not_accepted() {
    let mut version = boot_v2();
    version[40] = 9;
    assert_eq!(scan(version).root()["format"], "unknown");
    let mut page = boot_v2();
    page[36] = 1;
    assert_eq!(scan(page).root()["format"], "unknown");
}

const BLOCK: usize = 512;

/// Three blocks: stored, filled with a word and left out, and a CRC chunk.
fn sparse(crc: u32) -> Vec<u8> {
    let mut out = 0xed26_ff3a_u32.to_le_bytes().to_vec();
    out.extend([1, 0, 0, 0, 28, 0, 12, 0]);
    words(&mut out, &[BLOCK as u32, 3, 4, 0]);
    let mut chunk = |kind: u16, blocks: u32, body: &[u8]| {
        out.extend(kind.to_le_bytes());
        out.extend([0, 0]);
        words(&mut out, &[blocks, 12 + body.len() as u32]);
        out.extend(body);
    };
    chunk(0xcac1, 1, &[7; BLOCK]);
    chunk(0xcac2, 1, b"abcd");
    chunk(0xcac3, 1, &[]);
    chunk(0xcac4, 0, &crc.to_le_bytes());
    out
}

fn raw() -> Vec<u8> {
    let mut out = vec![7; BLOCK];
    out.extend(b"abcd".repeat(BLOCK / 4));
    out.resize(3 * BLOCK, 0);
    out
}

#[test]
fn a_sparse_image_is_expanded() {
    let report = scan(sparse(romi_core::checksum::crc32(&raw())));
    assert_eq!(report.root()["format"], "android-sparse");
    let image = report.named("raw image");
    assert_eq!(image["sha256"], crate::boot::testutil::sha256(&raw()));
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    assert_eq!(scan(sparse(1)).codes(), ["checksum-mismatch"]);
}

#[test]
fn a_damaged_chunk_is_malformed() {
    let mut image = sparse(0);
    image[28] = 0;
    assert_eq!(scan(image).codes(), ["malformed"]);
}

#[test]
fn a_huge_sparse_image_is_refused() {
    let mut image = sparse(0);
    image[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    let limits = Limits {
        max_section: 1 << 20,
        ..Limits::default()
    };
    let report = scan_with(crate::boot::register, image, &limits);
    assert_eq!(report.codes(), ["ratio-limit"]);
}

#[test]
fn images_survive_damage() {
    torture(&boot_v2());
    torture(&vendor_v4());
    torture(&sparse(0));
}

#[test]
fn many_ramdisks_keep_their_first_ones() {
    let mut image = vendor_v4();
    // One entry too many, and no bootconfig behind the longer table.
    let table = 4 * 2048;
    let entries: Vec<u8> = image[table..table + 108].repeat(65);
    image[2112..2116].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    image[2116..2120].copy_from_slice(&65_u32.to_le_bytes());
    image[2124..2128].fill(0);
    image.truncate(table);
    image.extend(entries);
    pad(&mut image, 2048);
    let report = scan(image);
    assert_eq!(report.codes(), ["item-limit"]);
    assert_eq!(report.format("unknown").len(), 64 + 1);
}

#[test]
fn a_tiny_header_cannot_claim_a_large_image() {
    let mut image = sparse(0);
    image.truncate(28);
    image[16..20].copy_from_slice(&(1_u32 << 19).to_le_bytes());
    image[20..24].fill(0);
    let report = scan(image);
    assert_eq!(report.codes(), ["ratio-limit"]);
}

#[test]
fn every_crc_chunk_covers_the_image_before_it() {
    const COUNT: u32 = 1000;
    let mut image = 0xed26_ff3a_u32.to_le_bytes().to_vec();
    image.extend([1, 0, 0, 0, 28, 0, 12, 0]);
    words(&mut image, &[BLOCK as u32, COUNT, 2 * COUNT, 0]);
    let mut raw = Vec::new();
    for index in 0..COUNT {
        image.extend([0xc2, 0xca, 0, 0]);
        words(&mut image, &[1, 16, index]);
        raw.extend(index.to_le_bytes().repeat(BLOCK / 4));
        image.extend([0xc4, 0xca, 0, 0]);
        words(&mut image, &[0, 16, romi_core::checksum::crc32(&raw)]);
    }
    let report = scan(image);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    let expanded = report.named("raw image");
    assert_eq!(expanded["sha256"], crate::boot::testutil::sha256(&raw));
}

#[test]
fn secrets_on_command_lines_are_masked() {
    let mut image = boot_v2();
    let line = b"console=ttyS0 password=hunter2";
    image[64..64 + line.len()].copy_from_slice(line);
    let report = scan(image);
    assert_eq!(
        attribute(report.root(), "commandLine"),
        "console=ttyS0 password=***"
    );
    let mut vendor = vendor_v4();
    let config = b"a.psk = \"x y\"\n";
    let at = 5 * 2048;
    vendor[2124..2128].copy_from_slice(&(config.len() as u32).to_le_bytes());
    vendor[at..at + config.len()].copy_from_slice(config);
    let report = scan(vendor);
    let parameters = attribute(report.named("bootconfig"), "parameters");
    assert_eq!(parameters, &serde_json::json!(["a.psk = ***"]));
}
