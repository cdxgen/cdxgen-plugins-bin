//! `testdata/package.fip` was made with fiptool; `package.fip.txt` is the
//! output of `fiptool info`.

use crate::boot::testutil::{attribute, scan, torture};

const PACKAGE: &[u8] = include_bytes!("../testdata/package.fip");

#[test]
fn entries_have_the_names_that_fiptool_gives_them() {
    let report = scan(PACKAGE);
    assert_eq!(report.root()["format"], "fip");
    let boot = report.named("tb-fw");
    assert_eq!((&boot["offset"], &boot["size"]), (&0x88.into(), &9.into()));
    assert_eq!(attribute(boot, "description"), "Trusted Boot Firmware BL2");
    assert_eq!(
        attribute(boot, "uuid"),
        "5ff9ec0b-4d22-3e4d-a544-c39d81c73f0a"
    );
    let runtime = report.named("soc-fw");
    assert_eq!(
        (&runtime["offset"], &runtime["size"]),
        (&0x91.into(), &10.into())
    );
    assert!(report.codes().is_empty());
}

#[test]
fn unknown_entries_are_named_by_their_uuid() {
    let mut package = PACKAGE.to_vec();
    package[16] ^= 1;
    let report = scan(package);
    assert_eq!(
        report.named("5ef9ec0b-4d22-3e4d-a544-c39d81c73f0a")["size"],
        9
    );
}

#[test]
fn entries_outside_the_package_are_not_accepted() {
    let mut package = PACKAGE.to_vec();
    package[39] = 1;
    assert_eq!(scan(package).root()["format"], "unknown");
}

#[test]
fn packages_survive_damage() {
    torture(PACKAGE);
}
