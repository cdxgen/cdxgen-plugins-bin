//! The environment fixtures were made with mkenvimage.

use crate::boot::testutil::{attribute, formats, scan, torture};

const ENV: &[u8] = include_bytes!("../testdata/env.bin");
const REDUNDANT: &[u8] = include_bytes!("../testdata/env-redundant.bin");
const BOARD: &[u8] = include_bytes!("../testdata/board.dtb");

fn program(parts: &[&str]) -> Vec<u8> {
    let mut out = vec![0x13; 256];
    for part in parts {
        out.extend(part.as_bytes());
        out.push(0);
    }
    out.extend([0x13; 64]);
    out
}

#[test]
fn environments_report_names_and_safe_values_only() {
    for (image, redundant) in [(ENV, false), (REDUNDANT, true)] {
        let report = scan(image);
        let root = report.root();
        assert_eq!(root["format"], "u-boot-env");
        assert_eq!(attribute(root, "redundant"), redundant);
        assert_eq!(attribute(root, "environmentSize"), 1024);
        assert_eq!(
            attribute(root, "variableNames"),
            &serde_json::json!([
                "baudrate", "bootargs", "bootcmd", "ethaddr", "secret", "ver"
            ])
        );
        let values = attribute(root, "variables");
        assert_eq!(values["bootcmd"], "run boot");
        assert_eq!(values["ver"], "U-Boot 2024.01");
        assert!(values.get("secret").is_none());
        assert!(!report.0.to_string().contains("hunter2"));
    }
}

#[test]
fn an_environment_with_a_wrong_checksum_is_not_one() {
    let mut image = ENV.to_vec();
    image[10] ^= 1;
    assert_eq!(scan(image).root()["format"], "unknown");
}

#[test]
fn every_u_boot_banner_is_reported_with_its_tree() {
    let mut image = program(&[
        "U-Boot SPL 2024.01 (Jan 08 2024 - 12:00:00 +0000)",
        "U-Boot 2024.01-rc1 (Jan 08 2024 - 12:00:00 +0000)",
        "U-Boot %s is here",
    ]);
    image.resize(image.len().next_multiple_of(4), 0);
    let at = image.len();
    image.extend(BOARD);
    let report = scan(image);
    assert_eq!(report.root()["format"], "u-boot");
    assert_eq!(
        attribute(report.root(), "stages"),
        &serde_json::json!(["u-boot", "spl"])
    );
    let versions: Vec<_> = report
        .identities()
        .iter()
        .filter_map(|identity| identity["version"].as_str())
        .collect();
    assert_eq!(versions, ["2024.01-rc1", "2024.01"]);
    assert_eq!(attribute(report.root(), "version"), "2024.01-rc1");
    assert_eq!(
        attribute(report.root(), "versions"),
        &serde_json::json!(versions)
    );
    assert_eq!(report.named("Fixture Board")["offset"], at);
}

#[test]
fn each_loader_is_known_by_its_strings() {
    for (format, parts, version) in [
        (
            "barebox",
            vec!["barebox 2024.01.0 #1 Mon Jan 8 12:00:00 UTC 2024"],
            "2024.01.0",
        ),
        (
            "grub",
            vec!["GNU GRUB  version %s", "2.06-13+deb12u2"],
            "2.06-13+deb12u2",
        ),
        ("opensbi", vec!["v1.8.1", "\nOpenSBI %s\n"], "1.8.1"),
        (
            "skiboot",
            vec!["OPAL %s%s starting...\n", "v7.1-106-g785a5e307"],
            "7.1-106-g785a5e307",
        ),
    ] {
        let report = scan(program(&parts));
        assert_eq!(report.root()["format"], format);
        let identity = report.identities().first().expect(format);
        assert_eq!(identity["name"], format);
        assert_eq!(identity["version"], version);
        assert!(identity["evidence"][0]["offset"].as_u64().unwrap() >= 256);
    }
}

#[test]
fn a_string_in_a_disk_image_does_not_name_the_image() {
    let mut image = program(&["U-Boot 2024.01 (Jan 08 2024 - 12:00:00 +0000)"]);
    image.resize(4096, 0);
    image.extend(b"hsqs");
    image.resize(8192, 0);
    assert_eq!(scan(image).root()["format"], "unknown");
}

fn optee(version: u8) -> Vec<u8> {
    let mut out = b"OPTE".to_vec();
    out.extend([version, 1, 0, 0]);
    let words: &[u32] = if version == 1 {
        &[5, 0, 0x6300_0000, 0x1000, 3]
    } else {
        &[2, 0, 0x6300_0000, 0, 5, u32::MAX, u32::MAX, 1, 3]
    };
    out.extend(words.iter().flat_map(|word| word.to_le_bytes()));
    out.extend(b"pagerpgd");
    out
}

#[test]
fn an_optee_header_splits_its_images() {
    for version in [1, 2] {
        let report = scan(optee(version));
        assert_eq!(report.root()["format"], "op-tee");
        assert_eq!(attribute(report.root(), "loadAddress"), "0x63000000");
        assert_eq!(report.named("pager")["size"], 5);
        assert_eq!(report.named("paged")["size"], 3);
        assert_eq!(formats(&report).len(), 3);
    }
}

#[test]
fn loaders_survive_damage() {
    torture(&program(&["U-Boot 2024.01 (Jan 08 2024 - 12:00:00 +0000)"]));
    torture(ENV);
    torture(&optee(2));
}

#[test]
fn an_environment_at_the_start_needs_no_usual_variable() {
    let mut body = b"addip=1\0bootcmd=setenv serverpass hunter2; boot\0\0".to_vec();
    body.resize(1020, 0);
    let mut image = romi_core::checksum::crc32(&body).to_le_bytes().to_vec();
    image.extend(body);
    let report = scan(image);
    let root = report.root();
    assert_eq!(root["format"], "u-boot-env");
    assert_eq!(
        attribute(root, "variables")["bootcmd"],
        "setenv serverpass ***; boot"
    );
    assert!(!report.0.to_string().contains("hunter2"));
}

#[test]
fn a_loader_before_another_part_is_found() {
    let banner = "U-Boot 2024.01 (Jan 08 2024 - 12:00:00 +0000)";
    let mut image = program(&[banner]);
    image.resize(4096, 0x13);
    image.extend(BOARD);
    // Too large to be taken for a loader as a whole.
    image.resize(5 << 20, 0xff);
    let report = scan(image);
    let formats = formats(&report);
    assert_eq!(formats[..2], ["composite", "u-boot"]);
    assert!(formats.contains(&"device-tree"));
    assert_eq!(report.identities()[0]["version"], "2024.01");
}
