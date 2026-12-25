//! Limits, search and extraction, with a small format made for the purpose.
#![cfg(feature = "testing")]

use romi_core::testing::{extract, scan, scan_with};
use romi_core::*;
use std::path::PathBuf;
use std::time::Duration;

/// `BOX!`, a type byte, a 32-bit size, then the payload.
struct Boxes;

const MAGICS: &[Magic] = &[Magic {
    bytes: b"BOX!",
    offset: 0,
    align: 1,
}];

fn boxed(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = b"BOX!".to_vec();
    out.push(kind);
    out.extend((payload.len() as u32).to_le_bytes());
    out.extend(payload);
    out
}

impl Parser for Boxes {
    fn format(&self) -> Format {
        Format {
            id: "box",
            kind: Kind::Image,
            version: 1,
            description: "test",
        }
    }

    fn magics(&self) -> &'static [Magic] {
        MAGICS
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        let mut reader = Reader::at(data, 5).ok()?;
        Some(Match::new(
            Confidence::Medium,
            Some(9 + u64::from(reader.u32_le().ok()?)),
        ))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let data = cx.data().clone();
        let mut reader = Reader::at(&data, 4)?;
        let kind = reader.u8()?;
        let size = reader.u32_le()?;
        let payload = slice(&data, 9, size)?;
        match kind {
            b'n' => cx.child(Child::new(Kind::Blob, "unknown"), 9u32, size, |cx| {
                cx.descend(Mode::Search)
            }),
            b'z' => {
                let decoded = cx.decode(Algo::Zlib, &payload)?;
                cx.set_decoded(Algo::Zlib, decoded.data);
                Ok(())
            }
            b'l' => cx.decode(Algo::Lzma, &payload).map(|_| ()),
            b'w' => loop {
                cx.tick()?;
            },
            b'c' => {
                for _ in 0..size {
                    cx.child(Child::new(Kind::Blob, "unknown"), 0u32, 0u32, |_| Ok(()))?;
                }
                Ok(())
            }
            // The same long name for many nodes.
            b'r' => {
                let name = "x".repeat(1 << 20);
                for _ in 0..Reader::new(&payload).u32_le()? {
                    let child = Child::new(Kind::Blob, "unknown").name(&name[..]);
                    cx.child(child, 0u32, 0u32, |_| Ok(()))?;
                }
                Ok(())
            }
            b'f' => {
                for line in payload
                    .split(|byte| *byte == b'\n')
                    .filter(|line| !line.is_empty())
                {
                    let mut parts = line.splitn(3, |byte| *byte == b'|');
                    let (Some(kind), Some(path), Some(value)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        return Err(Error::malformed("a line needs three fields"));
                    };
                    let kind = match kind {
                        b"d" => EntryKind::Directory,
                        b"l" => EntryKind::Symlink,
                        b"c" => EntryKind::CharDevice,
                        _ => EntryKind::File,
                    };
                    let entry = Entry {
                        mode: Some(0o4755),
                        size: value.len() as u64,
                        target: (kind == EntryKind::Symlink).then_some(value),
                        ..Entry::new(path, kind)
                    };
                    cx.entry(entry, |out| {
                        out.write(value)?;
                        match value {
                            b"damaged" => Err(Error::malformed("unreadable")),
                            _ => Ok(()),
                        }
                    })?;
                }
                Ok(())
            }
            _ => Err(Error::malformed("unknown type")),
        }
    }
}

fn boxes(registry: &mut Registry) {
    registry.add(Boxes);
}

fn deflate(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn ids_offsets_and_gaps_account_for_the_input() {
    let mut image = vec![0xff; 16];
    image.extend(boxed(b'n', &boxed(b'z', &deflate(b"hello"))));
    image.extend(b"trailing words");
    let report = scan(boxes, image);
    assert_eq!(report.root()["format"], "composite");
    let summary: Vec<_> = report
        .nodes()
        .iter()
        .map(|node| (&node["id"], &node["format"]))
        .collect();
    assert_eq!(
        serde_json::to_string(&summary).unwrap(),
        r#"[["0","composite"],["0.0","padding"],["0.1","box"],["0.1.0","box"],["0.2","unknown"]]"#
    );
    assert_eq!(report.nodes()[2]["offset"], 16);
    assert_eq!(report.nodes()[2]["carved"], "medium");
    assert_eq!(report.nodes()[3]["compression"], "zlib");
    assert_eq!(report.nodes()[3]["decodedSize"], 5);
    assert!(report.codes().is_empty());
    assert_eq!(report.0["stats"]["complete"], true);
}

#[test]
fn limits_are_named_and_siblings_survive() {
    let small = Limits {
        max_section: 1 << 20,
        ..Limits::default()
    };
    let mut image = boxed(b'z', &deflate(&vec![0; 2 << 20]));
    image.extend(boxed(b'z', &deflate(b"fine")));
    let report = scan_with(boxes, image.clone(), &small);
    assert_eq!(report.codes(), ["section-budget"]);
    assert_eq!(report.nodes()[2]["decodedSize"], 4);
    assert_eq!(report.0["stats"]["complete"], false);

    let total = Limits {
        max_total: 1 << 20,
        ..Limits::default()
    };
    assert_eq!(scan_with(boxes, image, &total).codes()[0], "input-budget");

    let ratio = Limits {
        max_ratio: 100,
        ..Limits::default()
    };
    let bomb = boxed(b'z', &deflate(&vec![0; 32 << 20]));
    assert_eq!(scan_with(boxes, bomb, &ratio).codes(), ["ratio-limit"]);

    let mut nested = boxed(b'n', b"");
    for _ in 0..100 {
        nested = boxed(b'n', &nested);
    }
    let report = scan(boxes, nested);
    assert_eq!(report.codes(), ["depth-limit"]);
    assert_eq!(report.nodes().len(), 65);

    let nodes = Limits {
        max_nodes: 50,
        ..Limits::default()
    };
    let mut image = boxed(b'c', &[0; 200]);
    image.extend(boxed(b'n', b""));
    let report = scan_with(boxes, image, &nodes);
    assert!(report.codes().iter().all(|code| *code == "node-limit"));
    assert_eq!(report.nodes().len(), 50);

    let time = Limits {
        max_time: Duration::from_millis(50),
        ..Limits::default()
    };
    assert!(
        scan_with(boxes, boxed(b'w', b""), &time)
            .codes()
            .contains(&"time-limit")
    );
}

#[test]
fn an_lzma_header_cannot_ask_for_a_large_window() {
    let mut payload = vec![0x5d];
    payload.extend(u32::MAX.to_le_bytes());
    payload.extend(u64::MAX.to_le_bytes());
    payload.extend([0; 32]);
    let limits = Limits {
        max_section: 1 << 20,
        ..Limits::default()
    };
    let report = scan_with(boxes, boxed(b'l', &payload), &limits);
    assert_eq!(report.codes().len(), 1);
}

struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("romi-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
#[test]
fn extraction_stays_inside_the_destination() {
    use std::os::unix::fs::PermissionsExt;
    let temp = Temp::new("extract");
    let dest = temp.0.join("out");
    let image = boxed(
        b'f',
        b"d|etc|\nf|etc/passwd|root\nf|../../escape|x\nf|/abs|absolute\n\
          l|out|../../../..\nf|out/written|through\nl|sh|/bin/busybox\n\
          c|dev/null|\nf|etc/passwd|second\nf|new/dir/file|deep\n",
    );
    let report = extract(boxes, image, &Limits::default(), &dest);
    let root = dest.join("filesystems/0");
    assert_eq!(std::fs::read(root.join("etc/passwd")).unwrap(), b"root");
    assert_eq!(std::fs::read(root.join("abs")).unwrap(), b"absolute");
    assert_eq!(std::fs::read(root.join("new/dir/file")).unwrap(), b"deep");
    assert_eq!(
        std::fs::read_link(root.join("sh")).unwrap(),
        PathBuf::from("bin/busybox")
    );
    assert_eq!(
        std::fs::read_link(root.join("out")).unwrap(),
        PathBuf::from(".")
    );
    let mode = std::fs::metadata(root.join("abs"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7000, 0);
    assert!(!root.join("dev/null").exists());
    assert_eq!(std::fs::read_dir(&temp.0).unwrap().count(), 1);
    let mut codes = report.codes();
    codes.sort_unstable();
    assert_eq!(
        codes,
        [
            "duplicate-entry",
            "duplicate-entry",
            "special-file",
            "unsafe-link",
            "unsafe-path"
        ]
    );
    assert_eq!(
        report.path("etc/passwd")["extractedTo"],
        "filesystems/0/etc/passwd"
    );

    let limits = Limits {
        max_extract: 3,
        ..Limits::default()
    };
    let report = extract(
        boxes,
        boxed(b'f', b"f|a|1234\n"),
        &limits,
        &temp.0.join("two"),
    );
    assert_eq!(report.codes(), ["extract-budget"]);
    assert!(!temp.0.join("two/filesystems/0/a").exists());
}

#[test]
fn the_destination_must_be_empty() {
    let temp = Temp::new("occupied");
    std::fs::write(temp.0.join("file"), b"").unwrap();
    assert!(Extractor::create(&temp.0, &Select::ALL, 0).is_err());
}

#[test]
fn damaged_input_never_panics() {
    let image = boxed(
        b'n',
        &[boxed(b'z', &deflate(b"hello")), boxed(b'f', b"f|a|b\n")].concat(),
    );
    testing::torture(boxes, &image);
}

#[test]
fn a_readable_copy_replaces_a_damaged_one() {
    let temp = Temp::new("copies");
    let image = boxed(b'f', b"f|a|damaged\nf|a|good\nf|a|late\n");
    let report = extract(boxes, image, &Limits::default(), &temp.0.join("out"));
    assert_eq!(report.codes(), ["malformed", "duplicate-entry"]);
    let file = std::fs::read(temp.0.join("out/filesystems/0/a")).unwrap();
    assert_eq!(file, b"good");
}

#[test]
fn a_long_name_cannot_fill_the_memory() {
    let image = boxed(b'r', &(1_u32 << 20).to_le_bytes());
    let report = scan(boxes, image);
    assert_eq!(report.codes(), ["node-limit"]);
    assert!(report.nodes().len() < 70_000);
}

#[test]
fn a_file_with_several_parts_is_read_to_its_end() {
    let part = boxed(b'f', b"");
    let mut file = b"f|a|".to_vec();
    file.extend([&part[..], b"between", &part].concat());
    file.extend(b"\nf|b|text");
    file.extend(&part);
    let report = scan(boxes, boxed(b'f', &file));
    assert_eq!(report.path("a")["format"], "composite");
    // A file that starts with nothing known is not searched.
    assert_eq!(report.path("b")["format"], "entry");
    let formats: Vec<_> = report
        .nodes()
        .iter()
        .map(|node| node["format"].as_str().unwrap())
        .collect();
    assert_eq!(
        formats,
        ["box", "composite", "box", "unknown", "box", "entry"]
    );
}
