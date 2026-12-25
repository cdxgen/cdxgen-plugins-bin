use crate::boot::testutil::{attribute, formats, scan, torture};

/// A chunk as fwtool appends it to sysupgrade images.
fn chunk(json: &str) -> Vec<u8> {
    let mut out = vec![0; 8];
    out.extend(json.as_bytes());
    let size = out.len() as u32 + 16;
    out.extend(b"FWx0");
    out.extend(0x1234_5678_u32.to_be_bytes());
    out.extend([1, 0, 0, 0]);
    out.extend(size.to_be_bytes());
    out
}

const JSON: &str = r#"{  "metadata_version": "1.1", "compat_version": "1.0",
    "supported_devices":["openwrt,one"],
    "version": { "dist": "OpenWrt", "version": "25.12.5", "revision": "r33051",
    "target": "mediatek/filogic", "board": "openwrt_one" } }"#;

#[test]
fn the_metadata_after_an_image_names_the_release() {
    let mut image = vec![0x5a; 4096];
    image.extend(chunk(JSON));
    let report = scan(image);
    assert_eq!(
        formats(&report),
        ["composite", "padding", "openwrt-metadata"]
    );
    let node = &report.nodes()[2];
    assert_eq!(attribute(node, "board"), "openwrt_one");
    assert_eq!(attribute(node, "imageCrc32"), "0x12345678");
    assert_eq!(attribute(node, "supportedDevices")[0], "openwrt,one");
    let identity = &report.identities()[0];
    assert_eq!(identity["subject"], "firmware");
    assert_eq!(identity["name"], "OpenWrt");
    assert_eq!(identity["version"], "25.12.5");
}

#[test]
fn metadata_that_is_not_json_is_malformed() {
    let report = scan(chunk(r#"{  "metadata_version": "1.1", broken"#));
    assert_eq!(report.codes(), ["malformed"]);
}

#[test]
fn chunks_survive_damage() {
    torture(&chunk(JSON));
}
