use crate::archive::testkit::*;

const NEWC: &[u8] = include_bytes!("testdata/cpio-newc");
const CRC: &[u8] = include_bytes!("testdata/cpio-crc");
const ODC: &[u8] = include_bytes!("testdata/cpio-odc");

#[test]
fn archives_of_gnu_cpio() {
    for (image, format) in [(NEWC, "newc"), (CRC, "crc"), (ODC, "odc")] {
        let report = scan(image);
        check_tree(
            &report,
            Stored {
                capabilities: false,
                ..Stored::all(SMALL)
            },
        );
        assert_eq!(report.root()["attributes"]["variant"], format);
        assert_eq!(report.root()["attributes"]["archiveCount"], 1);
    }
}

/// One entry of the `newc` format, as `cpio(5)` describes it.
fn entry(out: &mut Vec<u8>, name: &str, mode: u32, inode: u32, links: u32, data: &[u8]) {
    out.extend(b"070701");
    let fields = [
        inode,
        mode,
        0,
        0,
        links,
        0,
        data.len() as u32,
        0,
        0,
        0,
        0,
        name.len() as u32 + 1,
        0,
    ];
    for field in fields {
        out.extend(format!("{field:08x}").bytes());
    }
    out.extend(name.bytes());
    out.push(0);
    out.resize(out.len().next_multiple_of(4), 0);
    out.extend(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn trailer(out: &mut Vec<u8>) {
    entry(out, "TRAILER!!!", 0, 0, 1, b"");
}

#[test]
fn concatenated_archives_and_a_tail() {
    let mut image = Vec::new();
    entry(
        &mut image,
        "kernel/x86/microcode.bin",
        0o100_644,
        1,
        1,
        b"ucode",
    );
    trailer(&mut image);
    image.resize(image.len().next_multiple_of(512), 0);
    entry(&mut image, "init", 0o100_755, 1, 1, b"#!/bin/sh\n");
    trailer(&mut image);
    image.resize(image.len().next_multiple_of(512), 0);
    let tail = image.len();
    image.extend(b"compressed data of another parser");
    let report = scan(image);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    assert_eq!(report.root()["attributes"]["archiveCount"], 2);
    assert_eq!(report.paths(), ["init", "kernel/x86/microcode.bin"]);
    let rest = report.nodes().last().expect("nodes");
    assert_eq!(rest["offset"], tail);
    assert_eq!(rest["size"], 33);
}

#[test]
fn hard_links_share_the_data_of_the_last() {
    let mut image = Vec::new();
    entry(&mut image, "a", 0o100_644, 7, 3, b"");
    entry(&mut image, "b", 0o100_644, 7, 3, b"");
    entry(&mut image, "c", 0o100_644, 7, 3, b"hello world\n");
    trailer(&mut image);
    let report = scan(image);
    for path in ["a", "b", "c"] {
        assert_eq!(report.path(path)["sha256"], HELLO);
        assert_eq!(report.path(path)["size"], 12);
    }
    assert_eq!(report.path("a")["attributes"]["contentFrom"], "c");
    assert!(report.path("c")["attributes"]["contentFrom"].is_null());
}

#[test]
fn the_last_data_of_a_hard_link_is_that_of_all() {
    let mut image = Vec::new();
    entry(&mut image, "a", 0o100_644, 7, 2, b"first");
    entry(&mut image, "b", 0o100_644, 7, 2, b"hello world\n");
    trailer(&mut image);
    let report = scan(image);
    assert_eq!(report.path("a")["sha256"], HELLO);
    assert_eq!(report.path("a")["attributes"]["contentFrom"], "b");
    assert_eq!(report.path("a")["attributes"]["inode"], 7);
    assert_eq!(report.path("a")["attributes"]["links"], 2);
}

#[test]
fn a_long_name_is_not_repeated_without_bound() {
    let mut image = Vec::new();
    for index in 0..17_000 {
        entry(&mut image, &format!("{index}"), 0o100_644, 7, 2, b"");
    }
    entry(&mut image, &"n".repeat(4000), 0o100_644, 7, 2, b"x");
    trailer(&mut image);
    let report = scan(image);
    assert_eq!(report.codes(), ["item-limit"]);
    assert_eq!(report.path("16999")["size"], 1);
}

#[test]
fn names_end_at_their_first_nul() {
    let mut image = Vec::new();
    entry(&mut image, "init\0hidden", 0o100_644, 1, 1, b"x");
    trailer(&mut image);
    let report = scan(image);
    assert_eq!(report.paths(), ["init"]);
    assert_eq!(report.codes(), ["malformed"]);
}

#[test]
fn an_unaligned_second_archive_is_a_payload_of_its_own() {
    let mut image = Vec::new();
    entry(&mut image, "a", 0o100_644, 1, 1, b"x");
    trailer(&mut image);
    image.push(0);
    let tail = image.len();
    let mut next = Vec::new();
    entry(&mut next, "b", 0o100_644, 1, 1, b"hello world\n");
    trailer(&mut next);
    image.extend(next);
    let report = scan(image);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    assert_eq!(report.format("cpio")[1]["offset"], tail);
    assert_eq!(report.path("b")["sha256"], HELLO);
}

#[test]
fn what_linux_would_not_read_is_named() {
    let mut image = Vec::new();
    let target = "t".repeat(5000);
    entry(&mut image, "link", 0o120_777, 1, 1, target.as_bytes());
    entry(&mut image, "a", 0o100_644, 2, 1, b"x");
    entry(&mut image, "TRAILER!!!", 0, 0, 1, b"hidden");
    let report = scan(image);
    assert!(report.path("link")["attributes"]["target"].is_null());
    assert_eq!(report.path("a")["size"], 1);
    let diagnostics = &report.0["diagnostics"];
    assert_eq!(report.codes(), ["malformed"]);
    assert_eq!(diagnostics[0]["count"], 2);
}

#[test]
fn damage_is_named() {
    // The stored checksum of the last character of `big`.
    let at = CRC.windows(4).position(|w| w == b"tail").expect("big");
    let changed = scan(patched(CRC, at, b"T"));
    assert_eq!(changed.codes(), ["checksum-mismatch"]);
    let cut = scan(&NEWC[..NEWC.len() / 2]);
    assert!(cut.codes().contains(&"truncated"), "{:?}", cut.codes());

    let mut image = Vec::new();
    entry(&mut image, "../escape", 0o100_644, 1, 1, b"x");
    entry(&mut image, "odd", 0o130_000, 2, 1, b"");
    let report = scan(image.clone());
    assert_eq!(report.codes(), ["malformed", "unsafe-path", "truncated"]);
    image.extend(b"not a header at all, but long enough to be read as one....");
    image.resize(400, b'.');
    assert!(scan(image).codes().contains(&"malformed"));
}

#[test]
fn torture_images() {
    for image in [NEWC, CRC, ODC] {
        torment(image);
    }
}
