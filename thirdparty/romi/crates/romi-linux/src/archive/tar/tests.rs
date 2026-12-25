//! Archives built as `tar(5)` and the POSIX description of `pax` say.

use crate::archive::testkit::*;

fn octal(field: &mut [u8], value: u64) {
    let text = format!("{value:0width$o}\0", width = field.len() - 1);
    field.copy_from_slice(text.as_bytes());
}

/// A header with its checksum, and the data padded to 512 bytes.
fn member(out: &mut Vec<u8>, name: &str, kind: u8, link: &str, data: &[u8]) {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    octal(&mut header[100..108], 0o644);
    octal(&mut header[108..116], 1000);
    octal(&mut header[116..124], 100);
    octal(&mut header[124..136], data.len() as u64);
    header[156] = kind;
    header[157..157 + link.len()].copy_from_slice(link.as_bytes());
    header[257..265].copy_from_slice(b"ustar\x0000");
    seal(&mut header);
    out.extend(header);
    out.extend(data);
    out.resize(out.len().next_multiple_of(512), 0);
}

fn seal(header: &mut [u8; 512]) {
    header[148..156].fill(b' ');
    let sum: u64 = header.iter().map(|b| u64::from(*b)).sum();
    octal(&mut header[148..155], sum);
}

fn end(out: &mut Vec<u8>) {
    out.resize(out.len() + 1024, 0);
}

fn record(name: &str, value: &str) -> String {
    let rest = name.len() + value.len() + 3;
    let mut length = rest + 1;
    while length != rest + length.to_string().len() {
        length = rest + length.to_string().len();
    }
    format!("{length} {name}={value}\n")
}

fn archive() -> Vec<u8> {
    let mut out = Vec::new();
    member(&mut out, "dir/", b'5', "", b"");
    member(&mut out, "dir/hello", b'0', "", b"hello world\n");
    member(&mut out, "dir/hard", b'1', "dir/hello", b"");
    member(&mut out, "soft", b'2', "dir/hello", b"");
    let long = "l".repeat(150);
    member(
        &mut out,
        "././@LongLink",
        b'L',
        "",
        format!("{long}\0").as_bytes(),
    );
    member(&mut out, "short", b'0', "", b"x");
    let records = record("path", "from/pax") + &record("uid", "4000000000");
    member(&mut out, "header", b'x', "", records.as_bytes());
    member(&mut out, "other", b'0', "", b"hello world\n");
    end(&mut out);
    out
}

#[test]
fn names_links_and_extensions() {
    let report = scan(archive());
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    let long = "l".repeat(150);
    assert_eq!(
        report.paths(),
        ["dir", "dir/hard", "dir/hello", "from/pax", &long, "soft"]
    );
    assert_eq!(report.root()["attributes"]["variant"], "ustar");
    assert_eq!(report.path("dir/hard")["sha256"], HELLO);
    assert_eq!(
        report.path("dir/hard")["attributes"]["hardLinkTo"],
        "dir/hello"
    );
    assert_eq!(
        report.path("from/pax")["attributes"]["uid"],
        4_000_000_000_u64
    );
    assert_eq!(report.path("from/pax")["attributes"]["gid"], 100);
    assert_eq!(report.path("from/pax")["sha256"], HELLO);
    assert_eq!(report.path("soft")["attributes"]["target"], "dir/hello");
}

#[test]
fn sparse_files_of_pax() {
    let mut out = Vec::new();
    let records = record("GNU.sparse.major", "1")
        + &record("GNU.sparse.minor", "0")
        + &record("GNU.sparse.name", "sparse")
        + &record("GNU.sparse.realsize", "16");
    member(&mut out, "h", b'x', "", records.as_bytes());
    // One part of five bytes at offset 4, then the padded map and the data.
    let mut data = b"1\n4\n5\n".to_vec();
    data.resize(512, 0);
    data.extend(b"abcde");
    member(&mut out, "s", b'0', "", &data);
    end(&mut out);
    let report = scan(out);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    assert_eq!(report.path("sparse")["size"], 16);
    // `shasum -a 256` of four zero bytes, `abcde` and seven zero bytes.
    assert_eq!(
        report.path("sparse")["sha256"],
        "1d4b0afcc31d1f49645a5d95831471b4686b284a740c9125f8fb0257a058ac29"
    );
}

#[test]
fn data_after_the_end_is_a_child() {
    let mut out = archive();
    let at = out.len();
    out.extend(b"metadata");
    let report = scan(out);
    let rest = report.nodes().last().expect("nodes");
    assert_eq!(rest["offset"], at);
    assert_eq!(rest["size"], 8);
}

#[test]
fn inside_a_filesystem_only_tar_names_are_archives() {
    let mut inner = Vec::new();
    member(&mut inner, "f", b'0', "", b"x");
    end(&mut inner);
    let mut outer = Vec::new();
    member(&mut outer, "a.tar", b'0', "", &inner);
    member(&mut outer, "b.bin", b'0', "", &inner);
    end(&mut outer);
    let report = scan(outer);
    assert_eq!(report.paths(), ["a.tar", "f", "b.bin"]);
}

#[test]
fn damage_is_named() {
    let mut bad = archive();
    bad[512] ^= 1;
    assert_eq!(scan(bad).codes(), ["checksum-mismatch"]);
    let cut = scan(&archive()[..1100]);
    assert!(cut.codes().contains(&"truncated"), "{:?}", cut.codes());
    let mut odd = Vec::new();
    member(&mut odd, "what", b'Z', "", b"");
    member(&mut odd, "gone", b'1', "missing", b"");
    end(&mut odd);
    let report = scan(odd);
    assert_eq!(report.codes(), ["section-unsupported", "malformed"]);
    assert_eq!(report.paths(), ["gone"]);
}

#[test]
fn oversized_global_records_are_refused() {
    // Every later entry would carry a copy of them.
    let mut out = Vec::new();
    let records = record("path", &"p".repeat(9000));
    member(&mut out, "g", b'g', "", records.as_bytes());
    member(&mut out, "f", b'0', "", b"x");
    end(&mut out);
    let report = scan(out);
    assert_eq!(report.codes(), ["item-limit"]);
}

#[test]
fn hard_links_follow_what_the_name_holds() {
    let mut out = Vec::new();
    member(&mut out, "a", b'0', "", b"hello world\n");
    member(&mut out, "b", b'1', "a", b"");
    member(&mut out, "c", b'1', "b", b"");
    member(&mut out, "a", b'2', "elsewhere", b"");
    member(&mut out, "d", b'1', "a", b"");
    end(&mut out);
    let report = scan(out);
    assert_eq!(report.path("c")["sha256"], HELLO);
    // `a` is a symbolic link by now, so there is no content to give.
    assert!(report.path("d")["sha256"].is_null());
    assert_eq!(report.codes(), ["malformed"]);
}

#[test]
fn content_that_cannot_be_read_has_no_hash() {
    let mut out = Vec::new();
    member(&mut out, "gone", b'1', "missing", b"");
    let records = record("GNU.sparse.major", "0") + &record("GNU.sparse.map", "0,1");
    member(&mut out, "h", b'x', "", records.as_bytes());
    member(&mut out, "old", b'0', "", b"x");
    end(&mut out);
    let report = scan(out);
    for path in ["gone", "old"] {
        assert!(report.path(path)["sha256"].is_null(), "{path}");
    }
    assert_eq!(report.codes(), ["malformed", "section-unsupported"]);
}

/// A sparse file of PAX 1.0 named `s`, of `size` bytes.
fn sparse(size: u64, map: &str, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let records = record("GNU.sparse.major", "1")
        + &record("GNU.sparse.minor", "0")
        + &record("GNU.sparse.realsize", &size.to_string());
    member(&mut out, "h", b'x', "", records.as_bytes());
    let mut stored = map.as_bytes().to_vec();
    stored.resize(512, 0);
    stored.extend(data);
    member(&mut out, "s", b'0', "", &stored);
    member(&mut out, "after", b'0', "", b"hello world\n");
    end(&mut out);
    out
}

#[test]
fn a_sparse_file_far_larger_than_the_archive_is_refused() {
    let report = scan(sparse(1 << 50, "0\n", b""));
    assert_eq!(report.codes(), ["ratio-limit"]);
    assert_eq!(report.path("after")["sha256"], HELLO);
}

#[test]
fn a_sparse_map_stays_within_its_entry() {
    let report = scan(sparse(2048, "1\n0\n2048\n", b"abc"));
    assert_eq!(report.codes(), ["malformed"]);
    assert!(report.path("s")["sha256"].is_null());
    let hidden = scan(sparse(1, "1\n0\n1\n", b"abc"));
    assert_eq!(hidden.codes(), ["malformed"]);
    assert_eq!(hidden.path("s")["size"], 1);
}

#[test]
fn a_global_size_applies_to_later_entries() {
    let mut out = Vec::new();
    member(&mut out, "g", b'g', "", record("size", "1").as_bytes());
    member(&mut out, "f", b'0', "", b"xy");
    end(&mut out);
    assert_eq!(scan(out).path("f")["size"], 1);
}

#[test]
fn the_name_of_a_hard_link_target_is_cut() {
    let mut out = Vec::new();
    let long = "n".repeat(10_000);
    member(&mut out, "k", b'K', "", long.as_bytes());
    member(&mut out, "f", b'1', "short", b"");
    end(&mut out);
    let report = scan(out);
    let name = report.path("f")["attributes"]["hardLinkTo"].as_str();
    assert!(name.is_some_and(|name| name.len() < 4200));
}

#[test]
fn torture_archives() {
    torment(&archive());
}
