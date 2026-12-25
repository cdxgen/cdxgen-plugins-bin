use super::super::testkit::*;

/// SHA-256 of the three bytes `abc`, from FIPS 180-2.
const ABC_SHA256: [u8; 32] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];

fn be32(image: &mut Vec<u8>, at: usize, value: u32) {
    put(image, at, &value.to_be_bytes());
}

fn attribute(tag: u32, body: &[u8]) -> Vec<u8> {
    let mut attribute = Vec::new();
    be32(&mut attribute, 0, tag);
    be32(&mut attribute, 4, 8 + body.len() as u32);
    put(&mut attribute, 8, body);
    attribute
}

/// Appends a file at the next aligned offset.
fn file(image: &mut Vec<u8>, name: &str, kind: u32, attributes: &[u8], data: &[u8]) {
    let at = image.len().next_multiple_of(64);
    let attributes_at = 24 + (name.len() + 1).next_multiple_of(16);
    let offset = attributes_at + attributes.len();
    put(image, at, b"LARCHIVE");
    be32(image, at + 8, data.len() as u32);
    be32(image, at + 12, kind);
    be32(
        image,
        at + 16,
        if attributes.is_empty() {
            0
        } else {
            attributes_at as u32
        },
    );
    be32(image, at + 20, offset as u32);
    put(image, at + 24, name.as_bytes());
    put(image, at + attributes_at, attributes);
    put(image, at + offset, data);
}

fn payload() -> Vec<u8> {
    let mut data = Vec::new();
    // A code segment and the entry point.
    for (index, (kind, offset, load, length)) in [
        (0x434f_4445, 56, 0x10_0000u64, 4),
        (0x454e_5452, 0, 0x10_0010, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let at = index * 28;
        be32(&mut data, at, kind);
        be32(&mut data, at + 8, offset);
        put(&mut data, at + 12, &load.to_be_bytes());
        be32(&mut data, at + 20, length);
        be32(&mut data, at + 24, length);
    }
    put(&mut data, 56, b"code");
    data
}

fn image() -> Vec<u8> {
    let mut image = Vec::new();
    let mut hash = 2u32.to_be_bytes().to_vec();
    hash.extend(ABC_SHA256);
    file(
        &mut image,
        "hashed",
        0x50,
        &attribute(0x6873_6148, &hash),
        b"abc",
    );
    file(
        &mut image,
        "revision",
        0x50,
        &[],
        b"#define COREBOOT_VERSION \"24.02\"\n",
    );
    file(
        &mut image,
        "build_info",
        0x50,
        &[],
        b"COREBOOT_VERSION: 24.12\nMAINBOARD_VENDOR: Emulation\nMAINBOARD_PART_NUMBER: QEMU\n",
    );
    let mut stage = 0x0200_0000u64.to_be_bytes().to_vec();
    stage.extend(0x40u32.to_be_bytes());
    stage.extend(0x1000u32.to_be_bytes());
    file(
        &mut image,
        "fallback/romstage",
        0x11,
        &attribute(0x5374_6748, &stage),
        b"stage",
    );
    file(&mut image, "fallback/payload", 0x20, &[], &payload());
    image
}

#[test]
fn lists_files_and_identifies_coreboot() {
    let image = image();
    let report = scan(image.clone());
    assert_eq!(report.root()["format"], "cbfs");
    let root = &report.root()["attributes"];
    assert_eq!(root["fileCount"], 5);
    assert_eq!(root["corebootVersion"], "24.12");
    assert_eq!(root["mainboardVendor"], "Emulation");
    assert_eq!(report.identities()[0]["name"], "coreboot");
    assert_eq!(report.identities()[0]["version"], "24.12");
    let hashed = &report.named("hashed")["attributes"];
    assert_eq!(hashed["hashAlgorithm"], "sha256");
    assert_eq!(hashed["hashMatches"], true);
    assert_eq!(hashed["type"], "raw");
    let stage = &report.named("fallback/romstage")["attributes"];
    assert_eq!(stage["loadAddress"], "0x2000000");
    assert_eq!(stage["entryOffset"], "0x40");
    assert_eq!(
        report.named("fallback/payload")["attributes"]["entryAddress"],
        "0x100010"
    );
    assert_eq!(report.named("code")["size"], 4);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    torture(&image);
}

#[test]
fn reports_a_wrong_hash_and_unsupported_compression() {
    let mut image = image();
    let at = image.windows(3).position(|w| w == b"abc").unwrap();
    image[at] = b'x';
    assert_eq!(scan(image).codes(), ["checksum-mismatch"]);

    let mut compressed = Vec::new();
    let mut attributes = 9u32.to_be_bytes().to_vec();
    attributes.extend(10u32.to_be_bytes());
    file(
        &mut compressed,
        "x",
        0x50,
        &attribute(0x4243_5a4c, &attributes),
        b"abcd",
    );
    assert_eq!(scan(compressed).codes(), ["compression-unsupported"]);
}

#[test]
fn decompresses_lz4_files() {
    // An LZ4 frame of one stored block holding "hello".
    let frame = [
        0x04, 0x22, 0x4d, 0x18, 0x60, 0x40, 0x82, 0x05, 0x00, 0x00, 0x80, b'h', b'e', b'l', b'l',
        b'o', 0, 0, 0, 0,
    ];
    let mut attributes = 2u32.to_be_bytes().to_vec();
    attributes.extend(5u32.to_be_bytes());
    let mut image = Vec::new();
    file(
        &mut image,
        "packed",
        0x50,
        &attribute(0x4243_5a4c, &attributes),
        &frame,
    );
    let report = scan(image);
    assert_eq!(report.named("packed")["decodedSize"], 5);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}

#[test]
fn reports_bad_headers_and_payloads() {
    let mut image = image();
    let second = 128;
    be32(&mut image, second + 20, 3);
    assert!(scan(image).codes().contains(&"malformed"));

    let mut bad = Vec::new();
    file(&mut bad, "p", 0x20, &[], &[9; 28]);
    assert_eq!(scan(bad).codes(), ["malformed"]);
}

#[test]
fn reads_the_master_header_and_its_pointer() {
    let mut header = b"ORBC1112".to_vec();
    for (index, value) in [0x80_0000u32, 0x1_0000, 64, 0x200, 1]
        .into_iter()
        .enumerate()
    {
        be32(&mut header, 8 + index * 4, value);
    }
    let mut image = Vec::new();
    file(&mut image, "cbfs master header", 2, &[], &header);
    file(&mut image, "header pointer", 2, &[], &[0x40, 0, 0x80, 0xff]);
    let report = scan(image);
    let a = &report.named("cbfs master header")["attributes"];
    assert_eq!(a["flashSize"], 0x80_0000);
    assert_eq!(a["architecture"], "x86");
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}

#[test]
fn bytes_between_files_are_listed() {
    let mut image = Vec::new();
    file(&mut image, "first", 0x50, &[], b"one");
    let end = image.len();
    image.resize(end.next_multiple_of(64), 0xff);
    image.extend(b"hidden".repeat(32));
    file(&mut image, "second", 0x50, &[], b"two");
    // An area of an FMAP hands all of its data to the filesystem.
    let area = image.len().next_multiple_of(64);
    image.resize(area, 0xff);
    let mut map = b"__FMAP__\x01\x01".to_vec();
    le32(&mut map, 18, area as u32 + 256);
    put(&mut map, 22, b"FLASH");
    le16(&mut map, 54, 1);
    le32(&mut map, 60, area as u32);
    put(&mut map, 64, b"COREBOOT");
    le16(&mut map, 96, 0);
    map.resize(256, 0xff);
    image.extend(map);
    let report = scan(image);
    let gap = report
        .nodes()
        .iter()
        .find(|node| node["offset"] == end && node["format"] == "unknown");
    assert!(gap.is_some(), "{:?}", report.nodes());
}

#[test]
fn skips_over_the_notes_of_older_payloads() {
    let mut data = Vec::new();
    // Notes, a code segment and the entry point.
    for (index, (kind, offset, length)) in [
        (0x5041_5241, 84, 4),
        (0x434f_4445, 88, 4),
        (0x454e_5452, 0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let at = index * 28;
        be32(&mut data, at, kind);
        be32(&mut data, at + 8, offset);
        be32(&mut data, at + 20, length);
        be32(&mut data, at + 24, length);
    }
    put(&mut data, 84, b"notecode");
    let mut image = Vec::new();
    file(&mut image, "fallback/payload", 0x20, &[], &data);
    let report = scan(image);
    assert_eq!(report.named("parameters")["size"], 4);
    assert_eq!(report.named("code")["size"], 4);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}
