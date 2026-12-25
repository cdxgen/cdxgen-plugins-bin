//! Stores built after `VariableFormat.h` and `SystemNvDataGuid.h` of EDK II.

use super::{RSA, TEST_PK};
use crate::trust::register;
use romi_core::testing::{Scanned, scan, torture};
use sha2::{Digest, Sha256};

const AUTHENTICATED: &str = "aaf32c78-947b-439a-a180-2e144ec37792";
const PLAIN: &str = "ddcf3616-3275-4164-98b6-fe85707ffe7d";
const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const IMAGE_SECURITY: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";
const WORKING_BLOCK: &str = "9e58292b-7c68-497d-a0ce-6500fd9f1b95";
const X509: &str = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072";
const SHA256: &str = "c1c41626-504c-4092-aca9-41f936934328";
const X509_SHA256: &str = "3bd2a492-96c0-4079-b420-fcf98ef103ed";

/// The stored form of a GUID (UEFI specification appendix A).
fn guid(text: &str) -> Vec<u8> {
    let hex: String = text.split('-').collect();
    let mut bytes: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    bytes[0..4].reverse();
    bytes[4..6].reverse();
    bytes[6..8].reverse();
    bytes
}

fn utf16(text: &str) -> Vec<u8> {
    let units = text.encode_utf16().chain([0]);
    units.flat_map(u16::to_le_bytes).collect()
}

struct Variable<'a> {
    name: &'a str,
    vendor: &'a str,
    state: u8,
    data: Vec<u8>,
}

impl<'a> Variable<'a> {
    fn new(name: &'a str, vendor: &'a str, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name,
            vendor,
            state: 0x3f,
            data: data.into(),
        }
    }

    fn state(mut self, state: u8) -> Self {
        self.state = state;
        self
    }
}

fn list(kind: &str, entries: &[Vec<u8>]) -> Vec<u8> {
    let size = entries.first().map_or(16, |entry| 16 + entry.len());
    let mut out = guid(kind);
    out.extend((28 + size as u32 * entries.len() as u32).to_le_bytes());
    out.extend(0_u32.to_le_bytes());
    out.extend((size as u32).to_le_bytes());
    for entry in entries {
        out.extend(guid(GLOBAL));
        out.extend(entry);
    }
    out
}

fn store(signature: &str, variables: &[Variable<'_>]) -> Vec<u8> {
    let authenticated = signature == AUTHENTICATED;
    let mut out = vec![0; 28];
    for variable in variables {
        while !out.len().is_multiple_of(4) {
            out.push(0xff);
        }
        let name = utf16(variable.name);
        out.extend(0x55aa_u16.to_le_bytes());
        out.extend([variable.state, 0]);
        out.extend(0x27_u32.to_le_bytes());
        if authenticated {
            out.extend(7_u64.to_le_bytes());
            // 2024-03-05 06:07:08, with no nanoseconds and no offset.
            out.extend(2024_u16.to_le_bytes());
            out.extend([3, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend(2_u32.to_le_bytes());
        }
        out.extend((name.len() as u32).to_le_bytes());
        out.extend((variable.data.len() as u32).to_le_bytes());
        out.extend(guid(variable.vendor));
        out.extend(name);
        out.extend(&variable.data);
    }
    out.resize(out.len() + 64, 0xff);
    let size = out.len() as u32;
    out[..16].copy_from_slice(&guid(signature));
    out[16..20].copy_from_slice(&size.to_le_bytes());
    out[20..28].copy_from_slice(&[0x5a, 0xfe, 0, 0, 0, 0, 0, 0]);
    out
}

/// A working block whose checksum is the one that EDK II would store, and a
/// spare area.
fn with_write_area(mut image: Vec<u8>) -> Vec<u8> {
    let start = image.len().next_multiple_of(8);
    image.resize(start, 0xff);
    let mut block = guid(WORKING_BLOCK);
    block.extend([0xff; 8]);
    block.extend(0x20_u64.to_le_bytes());
    let crc = {
        let mut crc = flate2::Crc::new();
        crc.update(&block);
        crc.sum()
    };
    block[16..20].copy_from_slice(&crc.to_le_bytes());
    block[20] = 0xfe;
    image.extend(block);
    image.resize(image.len() + 0x20, 0xff);
    image.resize(image.len() + 128, 0xff);
    image
}

fn hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn example() -> Vec<u8> {
    let hashes: Vec<Vec<u8>> = (0..10).map(|i| vec![i; 32]).collect();
    let mut revoked = vec![0xab; 32];
    revoked.extend([0; 16]);
    let mut dbx = list(SHA256, &hashes);
    dbx.extend(list(X509_SHA256, &[revoked]));
    dbx.extend(list("11111111-2222-3333-4444-555555555555", &[vec![9; 4]]));
    let mut db = list(X509, &[TEST_PK.to_vec()]);
    db.extend(list(X509, &[RSA.to_vec()]));
    with_write_area(store(
        AUTHENTICATED,
        &[
            Variable::new("PK", GLOBAL, list(X509, &[TEST_PK.to_vec()])),
            Variable::new("db", IMAGE_SECURITY, db).state(0x3e),
            Variable::new("dbx", IMAGE_SECURITY, dbx),
            Variable::new("Password", PLAIN, *b"hunter2-secret").state(0x3d),
            // Not a signature database: the vendor is another one.
            Variable::new("db", PLAIN, *b"x").state(0x7f),
        ],
    ))
}

fn variables(report: &Scanned) -> Vec<&serde_json::Value> {
    report.format("uefi-variable")
}

#[test]
fn an_authenticated_store_is_read() {
    let report = scan(register, example());
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    let store = &report.root()["attributes"];
    assert_eq!(report.root()["format"], "uefi-variables");
    assert_eq!(store["storeType"], "edk2-authenticated");
    assert_eq!(store["variableCount"], 5);

    let found = variables(&report);
    let names: Vec<_> = found.iter().map(|v| v["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["PK", "db", "dbx", "Password", "db"]);
    let states: Vec<_> = found
        .iter()
        .map(|v| v["attributes"]["state"].as_str().unwrap())
        .collect();
    assert_eq!(
        states,
        [
            "added",
            "in-deleted-transition",
            "added",
            "deleted",
            "header-valid-only"
        ]
    );

    let pk = &found[0]["attributes"];
    assert_eq!(pk["vendorGuid"], GLOBAL.to_uppercase());
    assert_eq!(pk["attributes"], "0x27");
    assert_eq!(pk["monotonicCount"], 7);
    assert_eq!(pk["publicKeyIndex"], 2);
    assert_eq!(pk["authenticationTime"], "2024-03-05T06:07:08Z");
    assert_eq!(pk["signatureCount"], 1);
    let certificate = report.named("DO NOT TRUST - AMI Test PK");
    assert_eq!(certificate["format"], "x509");
    assert_eq!(certificate["attributes"]["publicKeyCurve"], "P-256");
    assert_eq!(report.format("x509").len(), 3);

    let dbx = &found[2]["attributes"];
    assert_eq!(dbx["signatureCount"], 12);
    let types = dbx["signatureTypes"].as_array().unwrap();
    assert_eq!(types[0]["type"], "sha256");
    assert_eq!(types[0]["count"], 10);
    assert_eq!(types[0]["samples"].as_array().map(Vec::len), Some(8));
    assert_eq!(types[0]["samples"][1]["value"], "01".repeat(32));
    assert_eq!(types[1]["type"], "x509Sha256");
    assert_eq!(types[1]["samples"][0]["value"], "ab".repeat(32));
    assert_eq!(types[2]["type"], "11111111-2222-3333-4444-555555555555");

    let other = &found[4]["attributes"];
    assert!(other.get("signatureCount").is_none());
}

#[test]
fn content_of_other_variables_stays_out_of_the_report() {
    let report = scan(register, example());
    let text = report.0.to_string();
    assert!(!text.contains("hunter2"));
    let secret = &variables(&report)[3]["attributes"];
    assert_eq!(secret["dataSize"], 14);
    assert_eq!(secret["dataSha256"], hex(b"hunter2-secret"));
}

#[test]
fn the_write_area_is_described() {
    let report = scan(register, example());
    let block = report.format("ftw-working-block")[0];
    assert_eq!(block["size"], 64);
    assert_eq!(block["attributes"]["crc32Matches"], true);
    assert_eq!(block["attributes"]["valid"], true);
    assert_eq!(block["attributes"]["writeQueueSize"], 32);
    assert_eq!(report.format("ftw-spare")[0]["size"], 128);

    let mut image = example();
    let at = image.len() - 128 - 0x20 - 32 + 16;
    image[at] ^= 1;
    assert_eq!(scan(register, image).codes(), ["checksum-mismatch"]);
}

#[test]
fn a_plain_store_has_shorter_headers() {
    let image = store(PLAIN, &[Variable::new("Lang", GLOBAL, *b"eng")]);
    let report = scan(register, image);
    assert_eq!(report.root()["attributes"]["storeType"], "edk2");
    let variable = variables(&report)[0];
    assert_eq!(variable["size"], 32 + 10 + 3);
    assert!(variable["attributes"].get("monotonicCount").is_none());
}

#[test]
fn damage_is_named() {
    let pk = || Variable::new("PK", GLOBAL, list(X509, &[TEST_PK.to_vec()]));

    let mut cut = store(AUTHENTICATED, &[pk()]);
    cut.truncate(100);
    let report = scan(register, cut);
    assert_eq!(report.codes(), ["truncated"]);

    let mut sizes = list(SHA256, &[vec![0; 32]]);
    sizes[24] = 3;
    let image = store(AUTHENTICATED, &[Variable::new("KEK", GLOBAL, sizes)]);
    assert_eq!(scan(register, image).codes(), ["malformed"]);

    let bad = list(X509, &[b"not a certificate".to_vec()]);
    let image = store(AUTHENTICATED, &[Variable::new("KEK", GLOBAL, bad)]);
    assert_eq!(scan(register, image).codes(), ["signature-malformed"]);

    let mut unformatted = store(AUTHENTICATED, &[pk()]);
    unformatted[20] = 0;
    let report = scan(super::wrapped("uefi-variables"), unformatted);
    assert_eq!(report.codes(), ["malformed"]);

    let mut leftovers = store(AUTHENTICATED, &[pk()]);
    let end = leftovers.len();
    leftovers[end - 8] = 0x12;
    assert_eq!(scan(register, leftovers).codes(), ["malformed"]);

    let report = scan(super::wrapped("uefi-variables"), vec![1; 64]);
    assert_eq!(report.codes(), ["format-unsupported"]);
}

#[test]
fn random_data_is_not_a_store() {
    let mut image = guid(AUTHENTICATED);
    image.extend([1; 64]);
    let report = scan(register, image);
    assert_eq!(report.root()["format"], "unknown");
}

#[test]
fn damaged_stores_do_not_panic() {
    torture(register, &example());
    torture(super::wrapped("uefi-variables"), &example());
}

#[test]
fn local_time_is_utc_minus_the_time_zone() {
    let time = |zone: i16| {
        let mut data = [0; 16];
        data[..7].copy_from_slice(&[0xe8, 0x07, 3, 5, 6, 7, 8]);
        data[12..14].copy_from_slice(&zone.to_le_bytes());
        crate::trust::time::efi(&data).unwrap().unwrap()
    };
    assert_eq!(time(480), "2024-03-05T06:07:08-08:00");
    assert_eq!(time(-330), "2024-03-05T06:07:08+05:30");
    assert_eq!(time(0), "2024-03-05T06:07:08Z");
    assert_eq!(time(0x07ff), "2024-03-05T06:07:08");
}
