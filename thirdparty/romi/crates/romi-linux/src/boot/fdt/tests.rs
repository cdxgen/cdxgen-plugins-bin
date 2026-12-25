//! The fixtures were made with dtc, mkimage and openssl; the expected hashes are
//! those that `mkimage -l` prints (`testdata/*.fit.txt`).

use crate::boot::testutil::{attribute, scan, sha256, torture};

const BOARD: &[u8] = include_bytes!("../testdata/board.dtb");
const CONTROL: &[u8] = include_bytes!("../testdata/control.dtb");
const INLINE: &[u8] = include_bytes!("../testdata/inline.fit");
const EXTERNAL: &[u8] = include_bytes!("../testdata/external.fit");
const PAYLOAD: &[u8] = include_bytes!("../testdata/payload.txt");

const HASHES: [(&str, &str); 6] = [
    ("crc32", "7c8df25a"),
    ("sha1", "dce7ed3edfd17114df76b665c0592f52c79061a9"),
    (
        "sha256",
        "6c68c0c02790bc5afed39e68fabd919ea7a93459d28a8d7d5726300581246782",
    ),
    ("md5", "0d77cd729085e962c6b4fceac92c8c53"),
    (
        "sha384",
        "b4fd0ff7005bce9d45e4f60c828700c350d18c775bdd48888e7b340c488da735dd64df97fe7747a158d96982ae3b7029",
    ),
    (
        "sha512",
        "5031dfa865834813ecb7e9adeb9c9e8e1b0097e388083ac618c94b39049bff25690ec820c87f49935d543e6af8ccb750cf66987e146a506c1bc6a031b33e9067",
    ),
];

#[test]
fn a_device_tree_names_the_board() {
    let report = scan(BOARD);
    let root = report.root();
    assert_eq!(root["format"], "device-tree");
    assert_eq!(root["name"], "Fixture Board");
    assert_eq!(attribute(root, "model"), "Fixture Board");
    assert_eq!(
        attribute(root, "compatible"),
        &serde_json::json!(["fixture,board", "fixture,soc"])
    );
    assert_eq!(attribute(root, "serialNumber"), "0001");
    assert_eq!(attribute(root, "bootargs"), "console=ttyS0");
}

#[test]
fn a_control_tree_lists_the_required_keys() {
    let report = scan(CONTROL);
    let keys = attribute(report.root(), "verificationKeys");
    assert_eq!(keys[0]["name"], "key-dev");
    assert_eq!(keys[0]["required"], "conf");
    assert_eq!(keys[0]["algorithm"], "sha256,rsa2048");
    assert_eq!(keys[0]["keyNameHint"], "dev");
}

#[test]
fn fit_images_are_opened_and_hashes_verified() {
    for (image, signed) in [(INLINE, true), (EXTERNAL, false)] {
        let report = scan(image);
        let root = report.root();
        assert_eq!(root["format"], "fit");
        assert!(report.codes().is_empty(), "{:?}", report.codes());
        let configuration = &attribute(root, "configurations")[0];
        assert_eq!(attribute(root, "defaultConfiguration"), "conf-1");
        assert_eq!(configuration["kernel"], "kernel-1");
        assert_eq!(configuration["fdt"][0], "fdt-1");
        let signature = &configuration["signatures"][0];
        assert_eq!(signature["algorithm"], "sha256,rsa2048");
        assert_eq!(signature["keyNameHint"], "dev");
        assert_eq!(signature["valueSize"] == 256, signed);

        let kernel = report.named("kernel-1");
        assert_eq!(kernel["format"], "gzip");
        assert_eq!(kernel["decodedSha256"], sha256(PAYLOAD));
        assert_eq!(attribute(kernel, "entryPoint"), "0x40080040");
        assert_eq!(report.named("fdt-1")["format"], "device-tree");
        assert_eq!(report.named("ramdisk-1")["size"], 13);

        let found: Vec<_> = report
            .nodes()
            .iter()
            .filter_map(|node| attribute(node, "hashes").as_array())
            .flatten()
            .collect();
        assert_eq!(found.len(), HASHES.len());
        for (hash, (algorithm, value)) in found.iter().zip(HASHES) {
            assert_eq!(hash["algorithm"], algorithm);
            assert_eq!(hash["value"], value);
            assert_eq!(hash["verified"], true);
        }
    }
}

#[test]
fn changed_image_data_fails_its_hashes() {
    let mut image = INLINE.to_vec();
    let at = image
        .windows(13)
        .position(|w| w == b"ramdisk-bytes")
        .unwrap();
    image[at] ^= 1;
    let report = scan(image);
    assert_eq!(report.codes(), ["checksum-mismatch"]);
    assert_eq!(
        attribute(report.named("ramdisk-1"), "hashes")[0]["verified"],
        false
    );
}

#[test]
fn unknown_hash_algorithms_are_reported() {
    let mut image = INLINE.to_vec();
    let at = image.windows(4).position(|w| w == b"md5\0").unwrap();
    image[at] = b'x';
    assert_eq!(scan(image).codes(), ["format-unsupported"]);
}

#[test]
fn a_cut_tree_is_truncated() {
    let report = scan(&BOARD[..BOARD.len() - 8]);
    assert_eq!(report.codes(), ["truncated"]);
}

#[test]
fn an_unbalanced_tree_is_malformed() {
    let mut image = BOARD.to_vec();
    // Turn the last END_NODE into a NOP.
    let end = image
        .windows(4)
        .rposition(|w| w == 2_u32.to_be_bytes())
        .unwrap();
    image[end + 3] = 4;
    assert_eq!(scan(image).codes(), ["malformed"]);
}

#[test]
fn images_that_overlap_are_reported() {
    let mut image = EXTERNAL.to_vec();
    // The `data-offset` of the second image is 104. Point it at the first.
    let property = [3_u32, 4].map(u32::to_be_bytes).concat();
    let at = (0..image.len() - 16)
        .step_by(4)
        .find(|at| {
            image[*at..].starts_with(&property) && image[at + 12..at + 16] == 104_u32.to_be_bytes()
        })
        .unwrap();
    image[at + 12..at + 16].fill(0);
    assert_eq!(scan(image).codes(), ["malformed"]);
}

#[test]
fn trees_survive_damage() {
    torture(BOARD);
    torture(INLINE);
    torture(EXTERNAL);
}

#[test]
fn a_tree_that_is_too_deep_does_not_end_the_walk() {
    let words = |values: &[u32]| -> Vec<u8> {
        values
            .iter()
            .flat_map(|value| value.to_be_bytes())
            .collect()
    };
    let mut structure = Vec::new();
    for _ in 0..65 {
        structure.extend(words(&[1]));
        structure.extend(b"a\0\0\0");
    }
    structure.extend(words(&[2; 65]));
    structure.extend(words(&[9]));
    let total = 56 + structure.len() as u32 + 4;
    let strings = total - 4;
    let size = structure.len() as u32;
    let mut image = words(&[0xd00d_feed, total, 56, strings, 40, 17, 16, 0, 4, size]);
    image.resize(56, 0);
    image.extend(structure);
    image.resize(4096, 0x11);
    image.extend(crate::boot::testutil::gzip(PAYLOAD));
    let report = scan(image);
    assert_eq!(report.codes(), ["item-limit"]);
    assert_eq!(report.format("gzip").len(), 1);
}
