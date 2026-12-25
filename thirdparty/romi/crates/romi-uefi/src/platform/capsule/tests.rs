use super::super::testkit::*;

const FMP_GUID: [u8; 16] = [
    0xed, 0xd5, 0xcb, 0x6d, 0x2d, 0xe8, 0x44, 0x4c, 0xbd, 0xa1, 0x71, 0x94, 0x19, 0x9a, 0xd9, 0x2a,
];
const PKCS7_GUID: [u8; 16] = [
    0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7,
];
const IMAGE_TYPE: [u8; 16] = [0x11; 16];

fn capsule(guid: [u8; 16], flags: u32, body: &[u8]) -> Vec<u8> {
    let mut image = guid.to_vec();
    le32(&mut image, 16, 28);
    le32(&mut image, 20, flags);
    le32(&mut image, 24, 28 + body.len() as u32);
    put(&mut image, 28, body);
    image
}

/// A version 3 payload item with the given headers and image.
fn item(support: u64, content: &[u8]) -> Vec<u8> {
    let mut item = Vec::new();
    le32(&mut item, 0, 3);
    put(&mut item, 4, &IMAGE_TYPE);
    put(&mut item, 20, &[2, 0, 0, 0]);
    le32(&mut item, 24, content.len() as u32);
    le32(&mut item, 28, 3);
    le64(&mut item, 32, 0x1234);
    le64(&mut item, 40, support);
    put(&mut item, 48, content);
    put(&mut item, 48 + content.len(), b"vnd");
    item
}

fn mss1(version: u32, lowest: u32) -> Vec<u8> {
    let mut header = b"MSS1".to_vec();
    le32(&mut header, 4, 16);
    le32(&mut header, 8, version);
    le32(&mut header, 12, lowest);
    put(&mut header, 16, b"firmware");
    header
}

fn fmp(drivers: &[&[u8]], items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    le32(&mut body, 0, 1);
    le16(&mut body, 4, drivers.len() as u16);
    le16(&mut body, 6, items.len() as u16);
    let all: Vec<&[u8]> = drivers
        .iter()
        .copied()
        .chain(items.iter().map(Vec::as_slice))
        .collect();
    let mut at = 8 + 8 * all.len();
    for (index, part) in all.iter().enumerate() {
        le64(&mut body, 8 + 8 * index, at as u64);
        put(&mut body, at, part);
        at += part.len();
    }
    body
}

fn authenticated() -> Vec<u8> {
    let mut content = Vec::new();
    le64(&mut content, 0, 9);
    le32(&mut content, 8, 24 + 4);
    le16(&mut content, 12, 0x0200);
    le16(&mut content, 14, 0x0ef1);
    put(&mut content, 16, &PKCS7_GUID);
    put(&mut content, 32, b"\x30\x02\x05\x00");
    // A dependency of one version push and END.
    put(&mut content, 36, &[0x01, 5, 0, 0, 0, 0x0d]);
    put(&mut content, 42, &mss1(0x0001_0002, 1));
    content
}

#[test]
fn reads_an_fmp_capsule() {
    let items = [item(3, &authenticated())];
    let image = capsule(FMP_GUID, 0x0005_0000, &fmp(&[b"driver"], &items));
    let report = scan(image.clone());
    let root = &report.root()["attributes"];
    assert_eq!(report.root()["format"], "uefi-capsule");
    assert_eq!(root["capsuleGuid"], "6DCBD5ED-E82D-4C44-BDA1-7194199AD92A");
    assert_eq!(root["flagNames"][0], "persistAcrossReset");
    assert_eq!(root["flagNames"][1], "initiateReset");
    assert_eq!(root["embeddedDriverCount"], 1);
    let payload = &report.named("payload 0")["attributes"];
    assert_eq!(
        payload["imageTypeId"],
        "11111111-1111-1111-1111-111111111111"
    );
    assert_eq!(payload["imageIndex"], 2);
    assert_eq!(payload["hardwareInstance"], "0x1234");
    assert_eq!(payload["monotonicCount"], "9");
    assert_eq!(
        payload["certificateTypeGuid"],
        "4AAFD29D-68DF-49EE-8AA9-347D375665A7"
    );
    assert_eq!(payload["dependency"][0], "PUSH_VERSION 0x00000005");
    assert_eq!(payload["firmwareVersion"], "0x00010002");
    assert_eq!(payload["lowestSupportedVersion"], "0x00000001");
    assert_eq!(report.named("driver 0")["size"], 6);
    assert_eq!(report.named("image")["size"], 8);
    assert_eq!(report.named("vendorCode")["size"], 3);
    assert_eq!(report.identities()[0]["version"], "0x00010002");
    // The signature reader is not written yet, which is reported.
    assert_eq!(report.codes(), ["signature-malformed"]);
    torture(&image);
}

#[test]
fn reads_older_item_versions() {
    let mut old = item(0, &mss1(7, 7));
    // Version 1 has neither the hardware instance nor the support bits.
    old.splice(32..48, []);
    old[0] = 1;
    let report = scan(capsule(FMP_GUID, 0, &fmp(&[], &[old])));
    let payload = &report.named("payload 0")["attributes"];
    assert_eq!(payload["headerVersion"], 1);
    assert!(payload.get("hardwareInstance").is_none());
    assert_eq!(payload["firmwareVersion"], "0x00000007");
    assert!(report.codes().is_empty());
}

#[test]
fn recognizes_vendor_and_platform_capsules() {
    let mut aptio = Vec::new();
    le16(&mut aptio, 0, 40);
    le16(&mut aptio, 2, 36);
    put(&mut aptio, 12, b"rom");
    let guid = [
        0x8b, 0xa6, 0x3c, 0x4a, 0x23, 0x77, 0xfb, 0x48, 0x80, 0x3d, 0x57, 0x8c, 0xc1, 0xfe, 0xc4,
        0x4d,
    ];
    let report = scan(capsule(guid, 0, &aptio));
    let root = &report.root()["attributes"];
    assert_eq!(root["wrapper"], "ami-aptio");
    assert_eq!(root["signed"], true);
    assert_eq!(root["romImageOffset"], 40);
    assert_eq!(report.named("body")["offset"], 40);

    let report = scan(capsule([0x42; 16], 0, b"platform body"));
    assert_eq!(report.root()["attributes"]["wrapper"], "platform");

    let mut toshiba = [
        0x62, 0x70, 0xe0, 0x3b, 0x51, 0x1d, 0xd2, 0x45, 0x83, 0x2b, 0xf0, 0x93, 0x25, 0x7e, 0xd4,
        0x61,
    ]
    .to_vec();
    le32(&mut toshiba, 16, 28);
    le32(&mut toshiba, 20, 32);
    le32(&mut toshiba, 24, 0);
    put(&mut toshiba, 28, b"body");
    assert_eq!(scan(toshiba).root()["attributes"]["wrapper"], "toshiba");
}

#[test]
fn reports_damage() {
    let mut image = capsule(FMP_GUID, 0, &fmp(&[], &[item(0, b"x")]));
    le32(&mut image, 24, 100_000);
    assert_eq!(scan(image).codes(), ["truncated"]);

    let mut body = fmp(&[], &[item(0, b"x")]);
    body[0] = 2;
    assert_eq!(
        scan(capsule(FMP_GUID, 0, &body)).codes(),
        ["format-unsupported"]
    );

    let mut body = fmp(&[], &[item(0, b"x")]);
    le64(&mut body, 8, 4);
    assert_eq!(scan(capsule(FMP_GUID, 0, &body)).codes(), ["malformed"]);

    let mut unknown = item(0, b"x");
    unknown[0] = 9;
    let report = scan(capsule(FMP_GUID, 0, &fmp(&[], &[unknown])));
    assert_eq!(report.codes(), ["format-unsupported"]);
}

#[test]
fn reports_vendor_code_that_is_cut_short() {
    let mut cut = item(0, b"x");
    le32(&mut cut, 28, 100);
    let report = scan(capsule(FMP_GUID, 0, &fmp(&[], &[cut])));
    assert_eq!(report.codes(), ["truncated"]);
    assert_eq!(report.named("vendorCode")["size"], 3);
}
