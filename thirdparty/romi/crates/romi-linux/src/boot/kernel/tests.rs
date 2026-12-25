//! Images are laid out as the Linux boot documentation describes them.

use super::banner::banners;
use crate::boot::testutil::{attribute, formats, gzip, scan, scan_file, torture};

const BANNER: &str = "Linux version 6.1.0-18-arm64 (debian-kernel@lists.debian.org) \
    (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) \
    #1 SMP Debian 6.1.76-1 (2024-02-01)";

const CONFIG: &str = "CONFIG_A=y\nCONFIG_B=m\n# CONFIG_C is not set\nCONFIG_D=y\n";

/// The text of a kernel: the banner and the embedded configuration.
fn text() -> Vec<u8> {
    let mut out = vec![0x55; 100];
    out.extend(b"Linux version %s (%s)\n\0");
    out.extend(BANNER.as_bytes());
    out.extend(b"\n\0IKCFG_ST");
    out.extend(gzip(CONFIG.as_bytes()));
    out.extend(b"IKCFG_ED\0");
    out
}

fn arm64() -> Vec<u8> {
    let mut out = vec![0; 64];
    out[16..24].copy_from_slice(&0x10_0000_u64.to_le_bytes());
    out[24] = 0x0a;
    out[56..60].copy_from_slice(b"ARM\x64");
    out.extend(text());
    out
}

fn zimage(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 0x30];
    out.extend(payload);
    out[0x24..0x28].copy_from_slice(&0x016f_2818_u32.to_le_bytes());
    let end = out.len() as u32;
    out[0x2c..0x30].copy_from_slice(&end.to_le_bytes());
    out
}

fn bzimage() -> Vec<u8> {
    let payload = gzip(&text());
    let mut out = vec![0; 1024];
    out[0x1f1] = 1;
    out[0x1fe..0x200].copy_from_slice(&0xaa55_u16.to_le_bytes());
    out[0x202..0x206].copy_from_slice(b"HdrS");
    out[0x206..0x208].copy_from_slice(&0x020f_u16.to_le_bytes());
    out[0x20e..0x210].copy_from_slice(&0x100_u16.to_le_bytes());
    out[0x300..0x330].copy_from_slice(&[0; 0x30]);
    out[0x300..0x300 + 25].copy_from_slice(b"6.1.0-x (b@h) #1 SMP date");
    out[0x248..0x24c].copy_from_slice(&0_u32.to_le_bytes());
    out[0x24c..0x250].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend(&payload);
    out.resize(out.len().next_multiple_of(16), 0);
    let protected = (out.len() - 1024) as u32 / 16;
    out[0x1f4..0x1f8].copy_from_slice(&protected.to_le_bytes());
    out
}

#[test]
fn the_banner_is_split_into_its_parts() {
    let found = banners(&text());
    assert_eq!(found.len(), 1);
    let banner = &found[0];
    assert_eq!(banner.release, "6.1.0-18-arm64");
    assert_eq!(
        banner.builder.as_deref(),
        Some("debian-kernel@lists.debian.org")
    );
    assert_eq!(
        banner.compiler.as_deref(),
        Some("gcc-12 (Debian 12.2.0-14) 12.2.0")
    );
    assert_eq!(
        banner.linker.as_deref(),
        Some("GNU ld (GNU Binutils for Debian) 2.40")
    );
    assert_eq!(banner.build, "#1 SMP Debian 6.1.76-1 (2024-02-01)");
}

#[test]
fn an_arm64_image_reports_its_banner_and_configuration() {
    let report = scan(arm64());
    let root = report.root();
    assert_eq!(root["format"], "linux-kernel");
    assert_eq!(attribute(root, "arch"), "arm64");
    assert_eq!(attribute(root, "pageSize"), 4096);
    let identity = &report.identities()[0];
    assert_eq!(identity["name"], "linux");
    assert_eq!(identity["subject"], "program");
    assert_eq!(identity["version"], "6.1.0-18-arm64");
    assert_eq!(identity["evidence"][0]["offset"], 64 + 100 + 23);
    let config = report.named(".config");
    assert_eq!(config["format"], "kernel-config");
    assert_eq!(config["decodedSize"], CONFIG.len());
    assert_eq!(attribute(config, "builtIn"), 2);
    assert_eq!(attribute(config, "modules"), 1);
}

#[test]
fn a_zimage_is_decompressed_and_its_appended_tree_opened() {
    let mut image = zimage(&gzip(&text()));
    let end = image.len();
    image.extend(include_bytes!("../testdata/board.dtb"));
    let report = scan(image);
    assert_eq!(
        formats(&report),
        [
            "composite",
            "linux-kernel",
            "gzip",
            "linux-kernel",
            "kernel-config",
            "device-tree"
        ]
    );
    assert_eq!(report.identities()[0]["version"], "6.1.0-18-arm64");
    assert_eq!(report.named("Fixture Board")["offset"], end);
}

#[test]
fn a_zimage_file_keeps_its_appended_tree() {
    let mut image = zimage(&gzip(&text()));
    let end = image.len();
    image.extend(include_bytes!("../testdata/board.dtb"));
    let report = scan_file("boot/zImage", &image);
    assert_eq!(report.path("boot/zImage")["format"], "composite");
    assert_eq!(report.named("Fixture Board")["offset"], end);
}

#[test]
fn a_zimage_without_a_payload_is_reported() {
    let report = scan(zimage(&[0; 32]));
    assert_eq!(report.codes(), ["compression-unsupported"]);
}

#[test]
fn a_bzimage_gives_its_header_version_and_payload() {
    let report = scan(bzimage());
    let root = report.root();
    assert_eq!(attribute(root, "bootProtocol"), "2.15");
    assert_eq!(
        attribute(root, "kernelVersion"),
        "6.1.0-x (b@h) #1 SMP date"
    );
    assert_eq!(report.named("payload")["format"], "gzip");
    let versions: Vec<_> = report
        .identities()
        .iter()
        .filter_map(|identity| identity["version"].as_str())
        .collect();
    assert_eq!(versions, ["6.1.0-x", "6.1.0-18-arm64"]);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}

#[test]
fn a_compressed_kernel_without_a_header_is_recognized() {
    let report = scan(gzip(&text()));
    assert_eq!(formats(&report), ["gzip", "linux-kernel", "kernel-config"]);
}

#[test]
fn a_cut_bzimage_is_truncated() {
    let image = bzimage();
    let report = scan(&image[..1056]);
    assert!(report.codes().contains(&"truncated"));
}

#[test]
fn kernels_survive_damage() {
    torture(&arm64());
    torture(&zimage(&gzip(&text())));
    torture(&bzimage());
}

#[test]
fn a_payload_that_a_limit_stops_is_reported_as_that() {
    let image = zimage(&gzip(&vec![0; 3 << 20]));
    let limits = romi_core::Limits {
        max_section: 1 << 20,
        ..romi_core::Limits::default()
    };
    let report = romi_core::testing::scan_with(crate::boot::register, image, &limits);
    assert_eq!(report.codes(), ["section-budget"]);
}
