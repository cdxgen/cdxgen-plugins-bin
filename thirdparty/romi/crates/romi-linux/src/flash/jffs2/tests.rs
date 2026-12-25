use crate::flash::register;
use romi_core::checksum::crc32_raw;
use romi_core::testing::{Scanned, scan, torture};

#[derive(Clone, Copy)]
struct Builder {
    big: bool,
}

impl Builder {
    fn u16(&self, value: u16) -> [u8; 2] {
        if self.big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    }

    fn u32(&self, value: u32) -> [u8; 4] {
        if self.big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    }

    fn header(&self, kind: u16, length: u32) -> Vec<u8> {
        let mut out = self.u16(0x1985).to_vec();
        out.extend(self.u16(kind));
        out.extend(self.u32(length));
        let crc = crc32_raw(0, &out);
        out.extend(self.u32(crc));
        out
    }

    fn padded(mut node: Vec<u8>) -> Vec<u8> {
        while !node.len().is_multiple_of(4) {
            node.push(0xff);
        }
        node
    }

    fn dirent(&self, parent: u32, version: u32, inode: u32, kind: u8, name: &str) -> Vec<u8> {
        let mut out = self.header(0xe001, 40 + name.len() as u32);
        for value in [parent, version, inode, 0] {
            out.extend(self.u32(value));
        }
        out.extend([name.len() as u8, kind, 0, 0]);
        let crc = crc32_raw(0, &out);
        out.extend(self.u32(crc));
        out.extend(self.u32(crc32_raw(0, name.as_bytes())));
        out.extend(name.as_bytes());
        Self::padded(out)
    }

    fn inode(&self, node: &Node<'_>) -> Vec<u8> {
        let mut out = self.header(0xe002, 68 + node.data.len() as u32);
        out.extend(self.u32(node.inode));
        out.extend(self.u32(node.version));
        out.extend(self.u32(node.mode));
        out.extend(self.u16(1000));
        out.extend(self.u16(1001));
        for value in [
            node.file_size,
            0,
            0,
            0,
            node.offset,
            node.data.len() as u32,
            node.size,
        ] {
            out.extend(self.u32(value));
        }
        out.extend([node.compression, node.compression, 0, 0]);
        out.extend(self.u32(crc32_raw(0, node.data)));
        let crc = crc32_raw(0, &out[..60]);
        out.extend(self.u32(crc));
        out.extend(node.data);
        Self::padded(out)
    }

    fn xattr(&self, id: u32, version: u32, prefix: u8, name: &str, value: &[u8]) -> Vec<u8> {
        let mut data = name.as_bytes().to_vec();
        data.push(0);
        data.extend(value);
        let mut out = self.header(0xe008, 32 + data.len() as u32);
        out.extend(self.u32(id));
        out.extend(self.u32(version));
        out.extend([prefix, name.len() as u8]);
        out.extend(self.u16(value.len() as u16));
        out.extend(self.u32(crc32_raw(0, &data)));
        let crc = crc32_raw(0, &out);
        out.extend(self.u32(crc));
        out.extend(data);
        Self::padded(out)
    }

    fn xref(&self, inode: u32, id: u32, sequence: u32) -> Vec<u8> {
        let mut out = self.header(0xe009, 28);
        for value in [inode, id, sequence] {
            out.extend(self.u32(value));
        }
        let crc = crc32_raw(0, &out);
        out.extend(self.u32(crc));
        out
    }

    fn marker(&self) -> Vec<u8> {
        self.header(0x2003, 12)
    }
}

struct Node<'a> {
    inode: u32,
    version: u32,
    mode: u32,
    file_size: u32,
    offset: u32,
    /// Size of the range before compression.
    size: u32,
    compression: u8,
    data: &'a [u8],
}

impl<'a> Node<'a> {
    /// Stored data of a regular file that is `file_size` bytes long.
    fn file(inode: u32, version: u32, file_size: u32, offset: u32, data: &'a [u8]) -> Self {
        Self {
            inode,
            version,
            mode: 0o100_644,
            file_size,
            offset,
            size: data.len() as u32,
            compression: 0,
            data,
        }
    }

    fn special(inode: u32, mode: u32, data: &'a [u8]) -> Self {
        Self {
            inode,
            version: 1,
            mode,
            file_size: data.len() as u32,
            offset: 0,
            size: data.len() as u32,
            compression: 0,
            data,
        }
    }
}

/// A filesystem that was written and then changed.
fn sample(builder: Builder) -> Vec<u8> {
    let mut image = builder.marker();
    let nodes = [
        builder.inode(&Node::special(1, 0o040_755, b"")),
        builder.dirent(1, 1, 2, 4, "dir"),
        builder.inode(&Node::special(2, 0o040_755, b"")),
        builder.dirent(2, 1, 3, 8, "file"),
        builder.inode(&Node::file(3, 1, 10, 0, b"0123456789")),
        // Overwrite the middle, truncate, then write past the end.
        builder.inode(&Node::file(3, 2, 10, 4, b"AB")),
        builder.inode(&Node::file(3, 3, 6, 0, b"")),
        builder.inode(&Node::file(3, 4, 12, 10, b"yz")),
        // A hard link, a file that is renamed and one that is removed.
        builder.dirent(2, 2, 3, 8, "again"),
        builder.dirent(1, 2, 4, 8, "old"),
        builder.inode(&Node::file(4, 1, 3, 0, b"new")),
        builder.dirent(1, 3, 4, 8, "renamed"),
        builder.dirent(1, 4, 0, 8, "old"),
        builder.dirent(1, 5, 5, 8, "gone"),
        builder.inode(&Node::file(5, 1, 4, 0, b"gone")),
        builder.dirent(1, 6, 0, 8, "gone"),
        builder.dirent(1, 7, 6, 10, "link"),
        builder.inode(&Node::special(6, 0o120_777, b"dir/file")),
        builder.dirent(1, 8, 7, 2, "tty"),
        builder.inode(&Node::special(
            7,
            0o020_600,
            &if builder.big { [5, 1] } else { [1, 5] },
        )),
        builder.xattr(1, 0, 1, "note", b"old value"),
        builder.xref(3, 1, 0),
        // The value is replaced: a new one, and the old reference removed.
        builder.xattr(2, 0, 1, "note", b"new value"),
        builder.xref(3, 2, 0),
        builder.xref(3, 1, 3),
        builder.xattr(3, 0, 2, "capability", &[1, 2]),
        builder.xref(3, 3, 0),
    ];
    for node in nodes {
        image.extend(node);
    }
    image
}

fn file_hash(content: &[u8]) -> String {
    let builder = Builder { big: false };
    let mut image = builder.dirent(1, 1, 2, 8, "x");
    for (index, part) in content.chunks(4096).enumerate() {
        let node = Node::file(
            2,
            index as u32 + 1,
            (index * 4096 + part.len()) as u32,
            index as u32 * 4096,
            part,
        );
        image.extend(builder.inode(&node));
    }
    sha(&scan(register, image), "x")
}

fn sha(report: &Scanned, path: &str) -> String {
    report.path(path)["sha256"].as_str().unwrap().to_owned()
}

fn check(report: &Scanned, endian: &str) {
    assert!(report.codes().is_empty(), "{}", report.0["diagnostics"]);
    assert_eq!(report.root()["format"], "jffs2");
    assert_eq!(report.root()["attributes"]["byteOrder"], endian);
    assert_eq!(report.root()["attributes"]["unlinkedInodes"], 1);
    assert_eq!(
        report.paths(),
        ["dir", "dir/again", "dir/file", "link", "renamed", "tty"]
    );
    // "0123AB" after the truncation, then a hole and "yz".
    let expected = b"0123AB\0\0\0\0yz";
    assert_eq!(sha(report, "dir/file"), file_hash(expected));
    assert_eq!(sha(report, "dir/again"), sha(report, "dir/file"));
    assert_eq!(sha(report, "renamed"), file_hash(b"new"));
    let file = report.path("dir/file");
    assert_eq!(file["attributes"]["links"], 2);
    assert_eq!(file["attributes"]["uid"], 1000);
    assert_eq!(file["attributes"]["gid"], 1001);
    assert_eq!(file["attributes"]["xattrs"]["user.note"], "new value");
    assert_eq!(
        file["attributes"]["xattrs"]["security.capability"]["hex"],
        "0102"
    );
    assert_eq!(file["attributes"]["securityCapability"], "0102");
    assert_eq!(report.path("link")["attributes"]["target"], "dir/file");
    assert_eq!(report.path("tty")["attributes"]["deviceMajor"], 5);
    assert_eq!(report.path("tty")["attributes"]["deviceMinor"], 1);
}

#[test]
fn a_changed_filesystem_of_either_byte_order() {
    check(&scan(register, sample(Builder { big: false })), "little");
    check(&scan(register, sample(Builder { big: true })), "big");
}

/// A file made of one compressed node.
fn compressed(compression: u8, size: u32, data: &[u8]) -> Scanned {
    let builder = Builder { big: false };
    let mut image = builder.dirent(1, 1, 2, 8, "x");
    let mut node = Node::file(2, 1, size, 0, data);
    node.size = size;
    node.compression = compression;
    image.extend(builder.inode(&node));
    scan(register, image)
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn each_compression_as_mkfs_wrote_it() {
    // The first block of a sparse file, "begin" and zeros, as compressed by
    // mkfs.jffs2 with rtime, zlib and LZO.
    let mut block = b"begin".to_vec();
    block.resize(4096, 0);
    let rtime = "62006500670069006e00000000ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff\
                 00ff00ff00f9";
    let zlib = "785eecd031090000080030b30a223ef63fed215b8465f56c60c0800103060c183060c0800103\
                060c7c1b3801840c00020c005dba0206";
    let lzo = "17626567696e002000000000000000e600002000000000000000e00000110000";
    for (compression, data) in [(2, rtime), (6, zlib), (7, lzo)] {
        let report = compressed(compression, 4096, &unhex(data));
        assert!(report.codes().is_empty(), "{}", report.0["diagnostics"]);
        assert_eq!(sha(&report, "x"), file_hash(&block), "type {compression}");
    }
    // /etc/passwd as OpenWrt's mkfs.jffs2 compresses it with LZMA.
    let lzma = "00391d4a29971bdb918e9e1d6c2a0723caa93d3754e07c87bc00";
    let report = compressed(8, 30, &unhex(lzma));
    assert_eq!(
        sha(&report, "x"),
        file_hash(b"root:x:0:0:root:/root:/bin/sh\n")
    );
}

#[test]
fn holes_and_unsupported_compression() {
    // A hole may be longer than a memory page.
    let report = compressed(1, 100_000, b"");
    assert!(report.codes().is_empty());
    assert_eq!(sha(&report, "x"), file_hash(&vec![0; 100_000]));
    for compression in [3, 5, 9] {
        let report = compressed(compression, 4, b"abcd");
        assert_eq!(report.codes(), ["compression-unsupported"]);
    }
    assert_eq!(
        compressed(6, 4, b"not zlib").codes(),
        ["decompression-failed"]
    );
    assert_eq!(compressed(0, 100_000, b"ab").codes(), ["malformed"]);
}

#[test]
fn damage_is_named() {
    let builder = Builder { big: false };
    let good = sample(builder);
    // A damaged node header.
    let mut bad = good.clone();
    bad[12 + 68 + 4] ^= 1;
    let report = scan(register, bad);
    assert!(report.codes().contains(&"checksum-mismatch"));

    // Damaged data: the node is left out.
    let mut image = good.clone();
    let mut node = builder.inode(&Node::file(9, 1, 3, 0, b"abc"));
    let end = node.len();
    node[end - 2] ^= 1;
    image.extend(node);
    image.extend(builder.dirent(1, 9, 9, 8, "lost"));
    let report = scan(register, image);
    assert_eq!(
        report.codes(),
        ["checksum-mismatch", "malformed", "malformed"]
    );

    // A directory entry that names a directory without a name of its own.
    let mut image = good;
    image.extend(builder.dirent(50, 1, 3, 8, "orphan"));
    let report = scan(register, image);
    assert_eq!(report.codes(), ["malformed"]);
    assert_eq!(
        report.path(".orphan-50/orphan")["attributes"]["orphan"],
        true
    );
}

#[test]
fn unknown_and_obsolete_nodes() {
    let builder = Builder { big: false };
    let mut image = builder.marker();
    image.extend(builder.header(0xe00f, 16));
    image.extend([0; 4]);
    image.extend(builder.header(0x200f, 16));
    image.extend([0; 4]);
    // An obsolete node keeps the CRC of its accurate type.
    let mut obsolete = builder.dirent(1, 1, 2, 8, "no");
    obsolete[3] &= !0x20;
    image.extend(obsolete);
    let report = scan(register, image);
    assert_eq!(
        report.codes(),
        ["format-unsupported", "section-unsupported"]
    );
    assert_eq!(report.root()["attributes"]["obsoleteNodes"], 1);
    assert!(report.paths().is_empty());
}

#[test]
fn the_filesystem_ends_before_what_follows_it() {
    let builder = Builder { big: false };
    let mut image = sample(builder);
    let length = image.len();
    image.resize(length + 1024, 0xff);
    image.extend((0..100_000u32).flat_map(|value| (value | 1).to_le_bytes()));
    let report = scan(register, image);
    assert_eq!(report.format("jffs2")[0]["size"], length);
}

#[test]
fn damaged_input_never_panics() {
    torture(register, &sample(Builder { big: false }));
    torture(register, &sample(Builder { big: true }));
}

/// Reads the whole payload as one area, as for a file or a named format.
struct WholeArea;

impl romi_core::Parser for WholeArea {
    fn format(&self) -> romi_core::Format {
        romi_core::Format {
            id: "whole",
            kind: romi_core::Kind::Blob,
            version: 1,
            description: "test",
        }
    }

    fn probe(&self, data: &[u8], _: romi_core::Origin<'_>) -> Option<romi_core::Match> {
        data.starts_with(b"ALL!")
            .then(|| romi_core::Match::new(romi_core::Confidence::High, None))
    }

    fn parse(&self, cx: &mut romi_core::Cx<'_>) -> romi_core::Result<()> {
        let size = cx.data().len() - 4;
        let child = romi_core::Child::default();
        cx.child(child, 4, size, |cx| {
            cx.descend(romi_core::Mode::As("jffs2"))
        })
    }
}

/// A file, an erase block of `fill`, and the nodes `after` it.
fn with_block(fill: u8, after: &[u8]) -> Vec<u8> {
    let builder = Builder { big: false };
    let mut image = builder.dirent(1, 1, 2, 8, "first");
    image.extend(builder.inode(&Node::file(2, 1, 3, 0, b"old")));
    image.resize(65536, 0xff);
    image.resize(3 * 65536, fill);
    image.extend(after);
    image
}

#[test]
fn a_zero_filled_block_does_not_end_the_filesystem() {
    let builder = Builder { big: false };
    let removed = builder.dirent(1, 2, 0, 8, "first");
    let report = scan(register, with_block(0, &removed));
    assert_eq!(report.root()["format"], "jffs2");
    assert!(report.paths().is_empty(), "{:?}", report.paths());
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}

#[test]
fn a_damaged_block_is_skipped_and_noted() {
    let builder = Builder { big: false };
    let second = builder.dirent(1, 2, 3, 8, "second");
    let mut image = b"ALL!".to_vec();
    image.extend(with_block(0x5a, &second));
    let registry = |registry: &mut romi_core::Registry| {
        registry.add(WholeArea);
        register(registry);
    };
    let report = scan(registry, image);
    assert_eq!(report.paths(), ["first", "second"]);
    assert!(
        report.codes().contains(&"malformed"),
        "{:?}",
        report.codes()
    );
}

#[test]
fn many_names_of_a_file_with_many_versions_are_read_once() {
    const COUNT: u32 = 3000;
    let builder = Builder { big: false };
    let mut image = Vec::new();
    for index in 0..COUNT {
        let name = format!("n{index:05}");
        image.extend(builder.dirent(1, index + 1, 2, 8, &name));
    }
    for version in 0..COUNT {
        image.extend(builder.inode(&Node::file(2, version + 1, 1, 0, b"x")));
    }
    let limits = romi_core::Limits {
        max_time: std::time::Duration::from_secs(60),
        ..romi_core::Limits::default()
    };
    let report = romi_core::testing::scan_with(register, image, &limits);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    assert_eq!(report.paths().len(), COUNT as usize);
}
