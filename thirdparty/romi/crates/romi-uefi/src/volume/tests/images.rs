use super::super::debug_path::{self, Module};
use super::super::guid::Guid;
use super::build::*;
use super::{attributes, report};
use romi_core::testing::torture;
use serde_json::json;

/// The GUID of UefiPxeBcDxe in EDK II's NetworkPkg.
const PXE: Guid = Guid::new(
    0xb95e_9fda,
    0x26de,
    0x48d2,
    [0x88, 0x07, 0x1f, 0x91, 0x07, 0xac, 0x5e, 0x3a],
);
const PATH: &str = "/build/edk2-x/edk2-2024.02/Build/ArmVirtQemu-AARCH64/RELEASE_GCC5/AARCH64/NetworkPkg/UefiPxeBcDxe/UefiPxeBcDxe/DEBUG/UefiPxeBcDxe.dll";

#[test]
fn debug_paths_of_edk2_builds() {
    assert_eq!(
        debug_path::parse(PATH).unwrap(),
        Module {
            name: "UefiPxeBcDxe".into(),
            release: Some("edk2-2024.02".into()),
            platform: Some("ArmVirtQemu-AARCH64".into()),
            target: Some("RELEASE_GCC5".into()),
            architecture: Some("AARCH64".into()),
            package: Some("NetworkPkg".into()),
            directory: Some("NetworkPkg/UefiPxeBcDxe".into()),
        }
    );
    let windows = debug_path::parse(r"c:\a\edk2-stable202402\X64\Foo.pdb").unwrap();
    assert_eq!(windows.name, "Foo");
    assert_eq!(windows.release.as_deref(), Some("edk2-stable202402"));
    assert_eq!(windows.package, None);
    assert_eq!(debug_path::parse(""), None);
}

/// A volume with one driver that has a PE image and a name.
fn driver(path: Option<&str>, name: &str) -> Vec<u8> {
    let parts = [
        section(0x10, &pe(11, path, &[])),
        ui(name),
        version(0, "1.0"),
    ];
    Volume::new(vec![File::new(PXE, 0x07, sections(&parts))]).bytes()
}

#[test]
fn every_signal_is_recorded_strongest_first() {
    let report = report(driver(Some(PATH), "UefiPxeBcDxe"));
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    let identity = &report.identities()[0];
    assert_eq!(identity["name"], "UefiPxeBcDxe");
    assert_eq!(identity["version"], "edk2-2024.02");
    assert_eq!(identity["group"], "NetworkPkg");
    assert_eq!(identity["purl"], json!(null));
    assert_eq!(identity["node"], report.format("ffs-file")[0]["id"]);
    let sources: Vec<_> = identity["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["source"].as_str().unwrap())
        .collect();
    assert_eq!(
        sources,
        [
            "debug-path",
            "version-section",
            "ui-section",
            "guid-database",
            "pe-header"
        ]
    );
    let image = report.format("pe")[0];
    assert_eq!(image["name"], "UefiPxeBcDxe");
    assert_eq!(attributes(image, "machine"), "aarch64");
    assert_eq!(attributes(image, "subsystem"), "efi-boot-service-driver");
    assert_eq!(attributes(image, "debugPath"), PATH);
}

#[test]
fn without_a_debug_path_the_names_that_remain_are_used() {
    let report = report(driver(None, "UefiPxeBcDxe"));
    let identity = &report.identities()[0];
    assert_eq!(identity["name"], "UefiPxeBcDxe");
    assert_eq!(identity["version"], "1.0");
    assert_eq!(identity["group"], "NetworkPkg");
    assert_eq!(identity["evidence"][0]["source"], "version-section");
}

#[test]
fn a_guid_that_names_something_else_is_a_conflict() {
    let report = report(driver(None, "Shell"));
    assert_eq!(report.codes(), ["identity-conflict"]);
    // An architecture or phase suffix is not a conflict.
    for name in ["uefipxebcdxe", "UefiPxeBc", "UefiPxeBcDxeX64"] {
        assert!(
            super::report(driver(None, name)).codes().is_empty(),
            "{name}"
        );
    }
}

#[test]
fn the_database_holds_the_modules_of_edk2() {
    let found = super::super::database::lookup("B95E9FDA-26DE-48D2-8807-1F9107AC5E3A");
    assert_eq!(found[0].name, "UefiPxeBcDxe");
    assert_eq!(
        found[0].inf_path,
        "NetworkPkg/UefiPxeBcDxe/UefiPxeBcDxe.inf"
    );
    assert!(super::super::database_version().starts_with("edk2-stable201903.."));
}

#[test]
fn an_image_by_itself_is_recognized() {
    let report = report(pe(10, Some(PATH), &[(".sbom", b"tag")]));
    assert_eq!(report.root()["format"], "pe");
    assert_eq!(report.identities()[0]["name"], "UefiPxeBcDxe");
    // No parser for CoSWID is registered here.
    assert_eq!(
        report.0["diagnostics"][0]["message"],
        "no parser for coswid"
    );
    let tag = report.named(".sbom");
    assert_eq!(tag["size"], 3);
    assert_eq!(tag["offset"], 0x400);
}

#[test]
fn a_terse_image_keeps_the_offsets_of_the_original() {
    let report = report(te(PATH));
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    assert_eq!(report.root()["format"], "te");
    assert_eq!(attributes(report.root(), "debugPath"), PATH);
    assert_eq!(attributes(report.root(), "machine"), "x86-64");
}

#[test]
fn images_that_are_not_plausible_are_not_recognized() {
    for data in [
        &b"MZ is how this text starts"[..],
        b"VZ and so does this one",
    ] {
        assert_eq!(report(data.to_vec()).root()["format"], "unknown");
    }
    let mut image = pe(10, Some(PATH), &[]);
    image[0x58 + 112 + 6 * 8 + 1] = 0x7f;
    let report = romi_core::testing::scan(
        crate::volume::register,
        Volume::new(vec![File::new(PXE, 0x07, section(0x10, &image))]).bytes(),
    );
    assert_eq!(report.codes(), ["malformed"]);
}

#[test]
fn damaged_images_do_not_panic() {
    torture(crate::volume::register, &driver(Some(PATH), "UefiPxeBcDxe"));
    torture(crate::volume::register, &te(PATH));
}

/// A file GUID that the database does not know.
const ONLY: Guid = Guid::new(1, 2, 3, [4, 5, 6, 7, 8, 9, 10, 11]);

#[test]
fn a_path_without_the_layout_of_a_build_yields_to_the_ui_name() {
    let path = Some("C:\\out\\other.pdb");
    let named = report(driver(path, "UefiPxeBcDxe"));
    let identity = &named.identities()[0];
    assert_eq!(identity["name"], "UefiPxeBcDxe");
    assert_eq!(identity["confidence"], 0.7);

    let unnamed = Volume::new(vec![File::new(
        ONLY,
        0x07,
        section(0x10, &pe(11, path, &[])),
    )]);
    let identity = &report(unnamed.bytes()).identities()[0].clone();
    assert_eq!(identity["name"], "other");
    assert_eq!(identity["confidence"], 0.55);
}

#[test]
fn a_long_ui_name_is_cut_wherever_it_is_repeated() {
    let mut parts = vec![large_section(0x15, &utf16(&"A".repeat(100_000)))];
    parts.extend((0..3).map(|_| section(0x10, &pe(11, None, &[]))));
    let report = report(Volume::new(vec![File::new(ONLY, 0x07, sections(&parts))]).bytes());
    // 4096 bytes and the three of the ellipsis.
    for node in report.format("pe") {
        assert_eq!(node["name"].as_str().map(str::len), Some(4099));
    }
    assert_eq!(
        report.identities()[0]["name"].as_str().map(str::len),
        Some(4099)
    );
}
