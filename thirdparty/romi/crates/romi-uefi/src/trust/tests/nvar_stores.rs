//! NVAR stores built after the layout that the parsers of UEFITool and fiano
//! read. No redistributable vendor image was found to compare with.

use super::{TEST_PK, wrapped};
use crate::trust::register;
use romi_core::testing::{Scanned, scan, torture};

const GUIDS: [[u8; 16]; 2] = [[0x61; 16], [0x62; 16]];
const ERASED: u32 = 0x00ff_ffff;

fn entry(attributes: u8, next: u32, body: &[u8]) -> Vec<u8> {
    let mut out = b"NVAR".to_vec();
    out.extend((10 + body.len() as u16).to_le_bytes());
    out.extend(&next.to_le_bytes()[..3]);
    out.push(attributes);
    out.extend(body);
    out
}

/// An entry that names its GUID by index and has an ASCII name.
fn named(index: u8, name: &str, data: &[u8], next: u32) -> Vec<u8> {
    let mut body = vec![index];
    body.extend(name.bytes().chain([0]));
    body.extend(data);
    entry(0x82, next, &body)
}

/// Appends a checksum so that the sum that NVAR defines is zero.
fn with_checksum(attributes: u8, data: &[u8], good: bool) -> Vec<u8> {
    let mut body = vec![0];
    body.extend(b"Sum\0");
    body.extend(data);
    // Flags, eight bytes of time, checksum, size.
    body.push(0x01);
    body.extend([0; 8]);
    body.push(0);
    body.extend(12_u16.to_le_bytes());
    let mut out = entry(attributes | 0x10, ERASED, &body);
    let sum = out
        .iter()
        .enumerate()
        .skip(4)
        .filter(|(index, _)| !(6..9).contains(index))
        .fold(0_u8, |sum, (_, byte)| sum.wrapping_add(*byte));
    let at = out.len() - 3;
    out[at] = 0_u8.wrapping_sub(sum).wrapping_add(u8::from(!good));
    out
}

fn store(entries: &[Vec<u8>], size: usize) -> Vec<u8> {
    let mut out: Vec<u8> = entries.concat();
    out.resize(size - 32, 0xff);
    // GUID 0 is the last one.
    out.extend(GUIDS[1]);
    out.extend(GUIDS[0]);
    out
}

fn example() -> Vec<u8> {
    let first = named(0, "Setup", b"old value", ERASED);
    let length = first.len() as u32;
    let first = named(0, "Setup", b"old value", length);
    let update = entry(0x88, ERASED, b"new value!");
    let mut full = GUIDS[1].to_vec();
    full.extend([b'P', 0, b'K', 0, 0, 0]);
    full.extend(TEST_PK);
    let local_guid = entry(0x84, ERASED, &full);
    let dead = entry(0x02, ERASED, b"gone");
    let defaults = store(&[named(0, "Inner", b"default", ERASED)], 128);
    store(
        &[
            first,
            update,
            local_guid,
            dead,
            with_checksum(0x82, b"ok", true),
            named(1, "StdDefaults", &defaults, ERASED),
        ],
        2048,
    )
}

fn by_name<'a>(report: &'a Scanned, name: &str) -> Vec<&'a serde_json::Value> {
    let found = report.format("uefi-variable");
    found.into_iter().filter(|v| v["name"] == name).collect()
}

#[test]
fn entries_take_their_names_from_the_chain_and_the_guid_store() {
    let report = scan(register, example());
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    let store = &report.root()["attributes"];
    assert_eq!(store["storeType"], "ami-nvar");
    assert_eq!(store["guidCount"], 2);

    let setup = by_name(&report, "Setup");
    assert_eq!(setup.len(), 2);
    assert_eq!(setup[0]["attributes"]["state"], "superseded");
    assert_eq!(setup[1]["attributes"]["state"], "added");
    assert_eq!(setup[1]["attributes"]["dataSize"], 10);
    assert_eq!(
        setup[1]["attributes"]["vendorGuid"],
        "61616161-6161-6161-6161-616161616161"
    );

    let invalid = report
        .format("uefi-variable")
        .into_iter()
        .find(|v| v["attributes"]["state"] == "invalid")
        .unwrap();
    assert_eq!(invalid["attributes"]["nvarAttributes"], "0x02");

    assert_eq!(
        by_name(&report, "Sum")[0]["attributes"]["checksumValid"],
        true
    );
    assert_eq!(by_name(&report, "Sum")[0]["attributes"]["dataSize"], 2);
    let inner = by_name(&report, "Inner");
    assert_eq!(inner[0]["attributes"]["dataSize"], 7);
}

#[test]
fn a_platform_key_in_nvar_is_read_when_the_vendor_is_the_global_one() {
    let mut full = vec![
        0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b,
        0x8c,
    ];
    full.extend([b'P', 0, b'K', 0, 0, 0]);
    let list_size = 28 + 16 + TEST_PK.len() as u32;
    full.extend([
        0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0,
        0x72,
    ]);
    full.extend(list_size.to_le_bytes());
    full.extend(0_u32.to_le_bytes());
    full.extend((16 + TEST_PK.len() as u32).to_le_bytes());
    full.extend([0; 16]);
    full.extend(TEST_PK);
    let image = store(&[entry(0x84, ERASED, &full)], 1024);
    let report = scan(register, image);
    assert!(report.codes().is_empty());
    let certificate = report.named("DO NOT TRUST - AMI Test PK");
    assert_eq!(certificate["format"], "x509");
}

#[test]
fn damage_is_named() {
    let image = store(&[with_checksum(0x82, b"ok", false)], 512);
    assert_eq!(scan(register, image).codes(), ["checksum-mismatch"]);

    let orphan = entry(0x88, ERASED, b"data");
    let image = store(&[orphan], 512);
    let report = scan(register, image);
    let variable = report.format("uefi-variable")[0];
    assert_eq!(variable["attributes"]["state"], "invalid-link");

    let unterminated = entry(0x86, ERASED, &[0; 3]);
    let image = store(&[unterminated], 512);
    assert_eq!(scan(register, image).codes(), ["truncated"]);

    let far = named(200, "Far", b"", ERASED);
    let image = store(&[far], 512);
    assert_eq!(scan(register, image).codes(), ["malformed"]);

    let mut long = named(0, "Long", b"x", ERASED);
    long[4..6].copy_from_slice(&600_u16.to_le_bytes());
    let image = store(&[named(0, "Ok", b"", ERASED), long], 512);
    assert_eq!(
        scan(wrapped("uefi-variables"), image).codes(),
        ["truncated"]
    );
}

#[test]
fn damaged_stores_do_not_panic() {
    torture(register, &example());
}

#[test]
fn an_inherited_name_is_cut_in_every_entry() {
    let name = "N".repeat(60_000);
    let length = named(0, &name, b"", ERASED).len() as u32;
    let mut entries = vec![named(0, &name, b"", length)];
    entries.extend((0..3).map(|_| entry(0x88, 10, b"")));
    entries.push(entry(0x88, ERASED, b""));
    let report = scan(register, store(&entries, 0x1_0000));
    let names: Vec<_> = report
        .format("uefi-variable")
        .iter()
        .map(|node| node["name"].as_str().unwrap().len())
        .collect();
    // 4096 bytes and the three of the ellipsis.
    assert_eq!(names, [4099; 5]);
}
