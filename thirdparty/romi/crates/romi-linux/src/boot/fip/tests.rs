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
        attribute(boot, "typeUuid"),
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

#[test]
fn a_long_table_keeps_its_first_entries() {
    let count = 257_u64;
    let data = 16 + (count + 1) * 40;
    let mut package = 0xaa64_0001_u32.to_le_bytes().to_vec();
    package.extend(1_u32.to_le_bytes());
    package.extend(0_u64.to_le_bytes());
    for index in 0..count {
        let mut uuid = [1; 16];
        uuid[..2].copy_from_slice(&(index as u16).to_le_bytes());
        package.extend(uuid);
        for value in [data + index, 1, 0] {
            package.extend(value.to_le_bytes());
        }
    }
    package.extend([0; 16]);
    for value in [data + count, 0, 0] {
        package.extend(value.to_le_bytes());
    }
    package.resize((data + count) as usize, 7);
    let report = scan(package);
    assert_eq!(report.codes(), ["item-limit"]);
    assert_eq!(report.nodes().len(), 1 + 256);
}
