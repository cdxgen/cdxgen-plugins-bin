//! The fixtures in `testdata` were made with gzip, xz, zstd, bzip2, lz4 and
//! lzop from `payload.txt`.

use crate::boot::testutil::{attribute, formats, gzip, scan, scan_file, sha256, torture};

const PAYLOAD: &[u8] = include_bytes!("../testdata/payload.txt");
const GZ: &[u8] = include_bytes!("../testdata/payload.gz");
const LZOP: &[u8] = include_bytes!("../testdata/payload.lzo");
const LZMA: &[u8] = include_bytes!("../testdata/payload.lzma");

const STREAMS: [(&str, &[u8]); 10] = [
    ("gzip", GZ),
    ("xz", include_bytes!("../testdata/payload.xz")),
    ("lzma", LZMA),
    ("zstd", include_bytes!("../testdata/payload.zst")),
    ("bzip2", include_bytes!("../testdata/payload.bz2")),
    ("lz4", include_bytes!("../testdata/payload.lz4")),
    ("lz4", include_bytes!("../testdata/payload.lz4l")),
    ("lzop", LZOP),
    ("lzop", include_bytes!("../testdata/payload-crc32.lzo")),
    ("gzip", include_bytes!("../testdata/named.gz")),
];

#[test]
fn every_format_gives_the_payload() {
    for (format, stream) in STREAMS {
        let report = scan(stream);
        assert_eq!(report.root()["format"], format);
        assert_eq!(report.root()["decodedSha256"], sha256(PAYLOAD), "{format}");
        assert_eq!(report.nodes()[1]["size"], PAYLOAD.len());
        assert!(report.codes().is_empty(), "{format}: {:?}", report.codes());
    }
}

#[test]
fn headers_give_names_and_properties() {
    let named = scan(STREAMS[9].1);
    assert_eq!(attribute(named.root(), "originalName"), "payload");
    let lzma = scan(LZMA);
    assert_eq!(attribute(lzma.root(), "properties"), "lc3 lp0 pb2");
    let lzop = scan(STREAMS[8].1);
    assert_eq!(attribute(lzop.root(), "originalName"), "payload");
}

#[test]
fn members_that_follow_each_other_are_one_content() {
    let mut joined = GZ.to_vec();
    joined.extend(GZ);
    let report = scan(joined);
    assert_eq!(attribute(report.root(), "members"), 2);
    assert_eq!(report.root()["decodedSize"], 2 * PAYLOAD.len());
}

#[test]
fn bytes_after_a_stream_are_reported() {
    let mut padded = GZ.to_vec();
    padded.extend([0; 16]);
    let report = scan(padded);
    assert_eq!(attribute(report.root(), "trailingPadding"), 16);
    assert_eq!(report.nodes().len(), 2);

    let mut trailing = GZ.to_vec();
    trailing.extend(b"something else");
    let report = scan(trailing);
    assert_eq!(attribute(report.root(), "trailingOffset"), GZ.len());
    assert_eq!(report.named("trailing data")["size"], 14);

    let mut sized = GZ.to_vec();
    sized.extend((PAYLOAD.len() as u32).to_le_bytes());
    let report = scan(sized);
    assert_eq!(attribute(report.root(), "appendedSize"), PAYLOAD.len());
}

#[test]
fn damaged_streams_are_named() {
    let report = scan(&GZ[..GZ.len() - 4]);
    assert_eq!(report.codes(), ["decompression-failed"]);

    let mut damaged = LZOP.to_vec();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    let report = scan(damaged);
    assert!(!report.codes().is_empty());

    // A wrong header checksum means that this is not an lzop file.
    let mut header = LZOP.to_vec();
    header[20] ^= 1;
    assert_eq!(scan(header).root()["format"], "unknown");
}

#[test]
fn weak_magic_needs_a_plausible_header() {
    let mut dictionary = LZMA.to_vec();
    dictionary[1] = 1;
    assert_eq!(scan(dictionary).root()["format"], "unknown");
    let mut reserved = GZ.to_vec();
    reserved[3] = 0x80;
    assert_eq!(scan(reserved).root()["format"], "unknown");
}

#[test]
fn files_are_only_opened_when_they_may_boot() {
    for (path, opened) in [
        ("usr/share/man/man1/ls.1.gz", false),
        ("usr/share/doc/benefit.gz", false),
        ("boot/initrd.img", true),
        ("lib/firmware/ath/board.gz", true),
        ("tmp/uImage", true),
    ] {
        let report = scan_file(path, GZ);
        let format = if opened { "gzip" } else { "entry" };
        assert_eq!(report.path(path)["format"], format, "{path}");
    }
}

#[test]
fn streams_survive_damage() {
    torture(GZ);
    torture(LZOP);
    torture(LZMA);
    torture(STREAMS[1].1);
}

#[test]
fn search_finds_streams_between_other_bytes() {
    let mut image = vec![0x11; 64];
    image.extend(gzip(PAYLOAD));
    let report = scan(image);
    assert_eq!(formats(&report)[..3], ["composite", "padding", "gzip"]);
    assert_eq!(report.nodes()[2]["carved"], "medium");
}

#[test]
fn joined_members_share_the_limit_of_one_payload() {
    let two = [GZ, GZ].concat();
    let codes = |max_section| {
        let limits = romi_core::Limits {
            max_section,
            ..romi_core::Limits::default()
        };
        let report = romi_core::testing::scan_with(crate::register, two.clone(), &limits);
        report
            .codes()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    assert!(codes(2 * PAYLOAD.len() as u64).is_empty());
    assert_eq!(codes(2 * PAYLOAD.len() as u64 - 1), ["section-budget"]);
}
