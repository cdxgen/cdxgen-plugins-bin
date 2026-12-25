use super::super::guid::{self, Guid};
use super::build::*;
use super::{attributes, report};
use romi_core::testing::torture;

const ONE: Guid = Guid::new(1, 2, 3, [4, 5, 6, 7, 8, 9, 10, 11]);

#[test]
fn guids_are_written_as_the_specification_does() {
    assert_eq!(
        guid::FFS2.to_string(),
        "8C8CE578-8A3D-4F1C-9935-896185C32DD3"
    );
    assert_eq!(&guid::FFS2.0[..4], [0x78, 0xe5, 0x8c, 0x8c]);
}

fn sample() -> Vec<u8> {
    let mut checked = File::new(ONE, 0x07, sections(&[ui("Checked"), version(3, "2.1")]));
    checked.attributes = 0x40;
    let mut volume = Volume::new(vec![
        checked,
        pad_file(32),
        File::new(ONE, 0x02, sections(&[ui("Second")])),
    ]);
    volume.name = Some(guid::FFS3);
    volume.bytes()
}

#[test]
fn files_and_free_space_are_listed() {
    let report = report(sample());
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    let root = report.root();
    assert_eq!(root["format"], "uefi-volume");
    assert_eq!(root["kind"], "volume");
    assert_eq!(attributes(root, "fileSystemName"), "ffs2");
    assert_eq!(attributes(root, "volumeName"), guid::FFS3.to_string());
    let files = report.format("ffs-file");
    let types: Vec<_> = files.iter().map(|f| attributes(f, "type")).collect();
    assert_eq!(types, ["driver", "pad", "freeform"]);
    assert_eq!(files[0]["name"], "Checked");
    // Files follow the 20 bytes of the extended header, at a multiple of 8.
    assert_eq!(files[0]["offset"], 96);
    assert_eq!(
        attributes(files[0], "guid"),
        "00000001-0002-0003-0405-060708090A0B"
    );
    assert_eq!(attributes(files[0], "state"), "data-valid");
    let padding = report.format("padding");
    assert_eq!(padding.len(), 1);
    assert_eq!(padding[0]["size"], 64);
}

#[test]
fn erase_polarity_zero_and_large_files() {
    let mut file = File::new(ONE, 0x07, sections(&[large_section(0x15, &utf16("Big"))]));
    file.large = true;
    let mut volume = Volume::new(vec![file]);
    volume.file_system = guid::FFS3;
    volume.erased = 0;
    let report = report(volume.bytes());
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    assert_eq!(report.format("ffs-file")[0]["name"], "Big");
    assert_eq!(report.format("ffs-section")[0]["size"], 16);
    assert_eq!(report.format("padding")[0]["attributes"]["fill"], "0x00");
}

#[test]
fn wrong_checksums_are_reported_and_the_walk_goes_on() {
    let mut checked = File::new(ONE, 0x07, ui("Data"));
    checked.attributes = 0x40;
    let next = File::new(ONE, 0x07, ui("Next"));
    let mut volume = Volume::new(vec![checked, next]).bytes();
    // A byte of the data of the first file, and its header checksum.
    volume[72 + 24 + 4] ^= 1;
    volume[72 + 16] = volume[72 + 16].wrapping_add(1);
    let damaged = report(volume.clone());
    assert_eq!(damaged.codes(), ["checksum-mismatch"]);
    assert_eq!(damaged.0["diagnostics"][0]["count"], 2);
    assert_eq!(damaged.format("ffs-file")[1]["name"], "Next");

    // A volume with a wrong header checksum is not found by searching, and is
    // still read when its parent says that it is a volume.
    volume = Volume::new(Vec::new()).bytes();
    volume[50] ^= 1;
    assert_eq!(report(volume.clone()).root()["format"], "unknown");
    let body = section(0x17, &volume);
    let outer = Volume::new(vec![File::new(ONE, 0x0b, body)]).bytes();
    assert_eq!(report(outer).codes(), ["checksum-mismatch"]);
}

#[test]
fn deleted_files_are_listed_and_not_opened() {
    let mut deleted = File::new(ONE, 0x07, ui("Gone"));
    deleted.state = 0x17;
    let report = report(Volume::new(vec![deleted]).bytes());
    assert_eq!(attributes(report.format("ffs-file")[0], "state"), "deleted");
    assert!(report.format("ffs-section").is_empty());
    assert!(report.identities().is_empty());
}

#[test]
fn damaged_files_and_headers_are_named() {
    let mut image = Volume::new(vec![File::new(ONE, 0x07, ui("Long"))]).bytes();
    image[72 + 20] = 0xf0;
    image[72 + 21] = 0xff;
    let report = report(image);
    assert_eq!(report.codes(), ["truncated"]);

    let mut image = Volume::new(Vec::new()).bytes();
    image[60] += 1;
    seal(&mut image);
    let report = super::report(image);
    assert_eq!(report.codes(), ["malformed"]);
}

#[test]
fn other_file_systems() {
    let unknown = raw_volume(ONE, 0x800, 0, &[0x55; 32]);
    let report = report(unknown);
    assert_eq!(report.codes(), ["format-unsupported"]);
    assert_eq!(report.nodes()[1]["size"], 32);

    let store = raw_volume(guid::NV_DATA, 0x800, 0, &[0x55; 32]);
    let report = super::report(store);
    let diagnostic = &report.0["diagnostics"][0];
    assert_eq!(diagnostic["message"], "no parser for uefi-variables");
    assert_eq!(report.nodes()[1]["offset"], 72);
}

#[test]
fn damaged_volumes_do_not_panic() {
    torture(crate::volume::register, &sample());
}
