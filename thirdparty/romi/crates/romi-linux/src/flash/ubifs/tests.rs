use super::node::{self, Key};
use super::superblock;
use crate::flash::register;
use romi_core::checksum::crc32_raw;
use romi_core::testing::{Scanned, scan, torture};
use std::io::Write;

const LEB: usize = 8192;
const LOG: u32 = 3;
const MAIN: u32 = 5;
const BUD: u32 = 6;

/// A node with its common header and CRC.
fn node(kind: u8, sequence: u64, group: u8, body: &[u8]) -> Vec<u8> {
    let mut rest = sequence.to_le_bytes().to_vec();
    rest.extend((24 + body.len() as u32).to_le_bytes());
    rest.extend([kind, group, 0, 0]);
    rest.extend(body);
    let mut out = node::MAGIC.to_vec();
    out.extend(crc32_raw(!0, &rest).to_le_bytes());
    out.extend(rest);
    out
}

/// A 16 byte key field, of which the simple format uses eight.
fn key(inode: u32, kind: u8, value: u32) -> Vec<u8> {
    let mut out = inode.to_le_bytes().to_vec();
    out.extend(((u32::from(kind) << 29) | value).to_le_bytes());
    out.resize(16, 0);
    out
}

fn superblock_node(flags: u32) -> Vec<u8> {
    let mut body = vec![0, 0, 0, 0];
    body.extend(flags.to_le_bytes());
    for value in [2048, LEB as u32, 8, 8] {
        body.extend(value.to_le_bytes());
    }
    body.extend(0u64.to_le_bytes());
    // Log, LPT and orphan blocks, journal heads, fanout and saved blocks.
    for value in [2, 0, 0, 1, 8, 0] {
        body.extend(u32::to_le_bytes(value));
    }
    body.extend(4u32.to_le_bytes());
    body.extend(1u16.to_le_bytes());
    body.resize(4096 - 24, 0);
    node(node::SUPERBLOCK, 1, 0, &body)
}

fn master_node(sequence: u64, root_offset: u32, root_length: u32) -> Vec<u8> {
    let mut body = vec![0; 8];
    body.extend(7u64.to_le_bytes());
    body.extend(0u32.to_le_bytes());
    for value in [LOG, MAIN, root_offset, root_length] {
        body.extend(value.to_le_bytes());
    }
    body.resize(512 - 24, 0);
    node(node::MASTER, sequence, 0, &body)
}

struct Inode {
    number: u32,
    mode: u32,
    size: u64,
    links: u32,
    flags: u32,
    data: Vec<u8>,
}

impl Inode {
    fn new(number: u32, mode: u32) -> Self {
        Self {
            number,
            mode,
            size: 0,
            links: 1,
            flags: 0,
            data: Vec::new(),
        }
    }

    fn node(&self, sequence: u64) -> Vec<u8> {
        let mut body = key(self.number, 0, 0);
        body.extend(0u64.to_le_bytes());
        body.extend(self.size.to_le_bytes());
        body.resize(92 - 24, 0);
        for value in [
            self.links,
            1000,
            1001,
            self.mode,
            self.flags,
            self.data.len() as u32,
        ] {
            body.extend(value.to_le_bytes());
        }
        body.resize(160 - 24, 0);
        body.extend(&self.data);
        node(node::INODE, sequence, 0, &body)
    }
}

fn entry(kind: u8, parent: u32, name: &str, child: u64, entry_type: u8, sequence: u64) -> Vec<u8> {
    let mut body = key(parent, kind, name.len() as u32);
    body.extend(child.to_le_bytes());
    body.extend([0, entry_type]);
    body.extend((name.len() as u16).to_le_bytes());
    body.extend(0u32.to_le_bytes());
    body.extend(name.as_bytes());
    body.push(0);
    let node_kind = if kind == 3 {
        node::XATTR_ENTRY
    } else {
        node::DIRECTORY_ENTRY
    };
    node(node_kind, sequence, 0, &body)
}

fn data(
    inode: u32,
    block: u32,
    compression: u16,
    size: u32,
    payload: &[u8],
    sequence: u64,
) -> Vec<u8> {
    let mut body = key(inode, 1, block);
    body.extend(size.to_le_bytes());
    body.extend(compression.to_le_bytes());
    body.extend([0, 0]);
    body.extend(payload);
    node(node::DATA, sequence, 0, &body)
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// The inode and type of the key that the index records for a node.
fn index_key(bytes: &[u8]) -> (u32, u8, u32) {
    let node = node::read(bytes, 0).unwrap();
    let key = Key::read(&mut node.at(24).unwrap()).unwrap();
    (key.inode, key.kind, key.value)
}

struct Volume {
    flags: u32,
    /// The nodes of the index, in key order.
    leaves: Vec<Vec<u8>>,
    /// Nodes of the journal bud, and whether the log refers to it.
    journal: Vec<Vec<u8>>,
}

fn put(volume: &mut [u8], leb: u32, offset: usize, bytes: &[u8]) {
    let start = leb as usize * LEB + offset;
    volume[start..start + bytes.len()].copy_from_slice(bytes);
}

impl Volume {
    fn build(&self) -> Vec<u8> {
        let mut volume = vec![0xff; 8 * LEB];
        put(&mut volume, 0, 0, &superblock_node(self.flags));
        let mut offset = 0;
        let mut branches = Vec::new();
        for leaf in &self.leaves {
            put(&mut volume, MAIN, offset, leaf);
            branches.push((offset as u32, leaf.len() as u32, index_key(leaf)));
            offset += leaf.len().next_multiple_of(8);
        }
        let mut body = (branches.len() as u16).to_le_bytes().to_vec();
        body.extend(0u16.to_le_bytes());
        for (at, length, (inode, kind, value)) in branches {
            for word in [MAIN, at, length] {
                body.extend(word.to_le_bytes());
            }
            body.extend(&key(inode, kind, value)[..8]);
        }
        let index = node(node::INDEX, 90, 0, &body);
        put(&mut volume, MAIN, offset, &index);
        for leb in [1, 2] {
            put(
                &mut volume,
                leb,
                0,
                &master_node(91, offset as u32, index.len() as u32),
            );
        }
        let start = node(node::COMMIT_START, 92, 0, &7u64.to_le_bytes());
        put(&mut volume, LOG, 0, &start);
        if !self.journal.is_empty() {
            let mut body = BUD.to_le_bytes().to_vec();
            body.extend([0; 36]);
            put(&mut volume, LOG, 32, &node(node::REFERENCE, 93, 0, &body));
            let mut offset = 0;
            for entry in &self.journal {
                put(&mut volume, BUD, offset, entry);
                offset += entry.len().next_multiple_of(8);
            }
        }
        volume
    }
}

fn directory(number: u32) -> Inode {
    Inode::new(number, 0o040_755)
}

fn sample() -> Volume {
    let mut file = Inode::new(64, 0o100_644);
    file.size = 4096 * 2 + 10;
    file.links = 2;
    let mut link = Inode::new(65, 0o120_777);
    link.data = b"file".to_vec();
    let mut device = Inode::new(66, 0o020_600);
    device.data = 0x0501u32.to_le_bytes().to_vec();
    let mut value = Inode::new(67, 0o100_000);
    value.data = b"hello".to_vec();
    value.flags = 0x20;
    Volume {
        flags: 0,
        leaves: vec![
            directory(1).node(10),
            entry(2, 1, "file", 64, 0, 11),
            entry(2, 1, "hard", 64, 0, 12),
            entry(2, 1, "link", 65, 2, 13),
            entry(2, 1, "tty", 66, 4, 14),
            file.node(15),
            data(64, 0, 2, 4096, &deflate(&[b'a'; 4096]), 16),
            // Block 1 is a hole.
            data(64, 2, 0, 10, b"tail bytes", 17),
            entry(3, 64, "user.note", 67, 0, 18),
            link.node(19),
            device.node(20),
            value.node(21),
        ],
        journal: Vec::new(),
    }
}

fn expected_file() -> Vec<u8> {
    let mut content = vec![b'a'; 4096];
    content.resize(8192, 0);
    content.extend(b"tail bytes");
    content
}

fn sha256_of(report: &Scanned, path: &str) -> String {
    report.path(path)["sha256"].as_str().unwrap().to_owned()
}

/// The hash that romi gives a file with this content.
fn hash(content: &[u8]) -> String {
    let mut inode = Inode::new(64, 0o100_644);
    inode.size = content.len() as u64;
    let volume = Volume {
        flags: 0,
        leaves: vec![
            directory(1).node(1),
            entry(2, 1, "x", 64, 0, 2),
            inode.node(3),
        ]
        .into_iter()
        .chain(
            content
                .chunks(4096)
                .enumerate()
                .map(|(block, part)| data(64, block as u32, 0, part.len() as u32, part, 4)),
        )
        .collect(),
        journal: Vec::new(),
    };
    sha256_of(&scan(register, volume.build()), "x")
}

#[test]
fn reads_the_superblock_that_mkfs_wrote() {
    // The start of the superblock of an image made with
    // `mkfs.ubifs -m 2048 -e 126976 -c 200 -x lzo`; the rest of the node is zero.
    let start = concat!(
        "31181006e94d74f8021f000000000000",
        "00100000060000000000000000000000",
        "0008000000f0010016000000c8000000",
        "00802e00000000000400000002000000",
        "01000000010000000800000000010000",
        "04000000010000000000000000000000",
        "000000000000000000ca9a3ba056c846",
        "668848719a29d40c943c57c5",
    );
    let mut image: Vec<u8> = (0..start.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&start[at..at + 2], 16).unwrap())
        .collect();
    image.resize(4096, 0);
    let found = superblock::superblock(&image).unwrap();
    assert_eq!(found.min_io, 2048);
    assert_eq!(found.leb_size, 126_976);
    assert_eq!(found.leb_count, 22);
    assert_eq!(found.max_leb_count, 200);
    assert_eq!(found.log_lebs, 4);
    assert_eq!(found.format_version, 4);
    assert_eq!(found.compression, 1);
}

#[test]
fn files_holes_links_devices_and_attributes() {
    let report = scan(register, sample().build());
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    assert_eq!(report.root()["format"], "ubifs");
    assert_eq!(report.paths(), ["file", "hard", "link", "tty"]);
    let file = report.path("file");
    assert_eq!(file["size"], 8202);
    assert_eq!(file["attributes"]["mode"], "0644");
    assert_eq!(file["attributes"]["uid"], 1000);
    assert_eq!(file["attributes"]["gid"], 1001);
    assert_eq!(file["attributes"]["links"], 2);
    assert_eq!(file["attributes"]["xattrs"]["user.note"], "hello");
    assert_eq!(sha256_of(&report, "file"), hash(&expected_file()));
    assert_eq!(report.path("hard")["sha256"], file["sha256"]);
    assert_eq!(report.path("link")["attributes"]["target"], "file");
    assert_eq!(report.path("tty")["attributes"]["deviceMajor"], 5);
    assert_eq!(report.path("tty")["attributes"]["deviceMinor"], 1);
    assert_eq!(
        report.root()["attributes"]["uuid"].as_str().unwrap().len(),
        36
    );
}

#[test]
fn the_journal_is_replayed() {
    let mut volume = sample();
    let mut grown = Inode::new(64, 0o100_600);
    grown.size = 6;
    grown.links = 2;
    let mut truncation = 64u32.to_le_bytes().to_vec();
    truncation.extend([0; 12]);
    truncation.extend(8202u64.to_le_bytes());
    truncation.extend(6u64.to_le_bytes());
    let mut new = Inode::new(70, 0o100_644);
    new.size = 3;
    let mut unlinked = Inode::new(65, 0o120_777);
    unlinked.links = 0;
    volume.journal = vec![
        // The link is removed and a file added.
        entry(2, 1, "link", 0, 2, 100),
        unlinked.node(100),
        entry(2, 1, "new", 70, 0, 101),
        new.node(102),
        data(70, 0, 0, 3, b"new", 103),
        // The file is cut short and rewritten.
        node(node::TRUNCATION, 104, 0, &truncation),
        data(64, 0, 0, 6, b"short\n", 105),
        grown.node(106),
    ];
    let report = scan(register, volume.build());
    assert!(report.codes().is_empty(), "{}", report.0["diagnostics"]);
    assert_eq!(report.paths(), ["file", "hard", "new", "tty"]);
    assert_eq!(report.root()["attributes"]["journalNodes"], 8);
    assert_eq!(report.path("file")["size"], 6);
    assert_eq!(report.path("file")["attributes"]["mode"], "0600");
    assert_eq!(sha256_of(&report, "file"), hash(b"short\n"));
    assert_eq!(sha256_of(&report, "new"), hash(b"new"));
}

#[test]
fn an_incomplete_group_and_a_damaged_tail_are_not_replayed() {
    let mut volume = sample();
    let mut half = entry(2, 1, "lost", 64, 0, 100);
    // Mark the node as one of a group that never ends.
    half[21] = 1;
    let crc = crc32_raw(!0, &half[8..]);
    half[4..8].copy_from_slice(&crc.to_le_bytes());
    volume.journal = vec![half];
    let report = scan(register, volume.build());
    assert_eq!(report.codes(), ["truncated"]);
    assert_eq!(report.paths(), ["file", "hard", "link", "tty"]);

    let mut volume = sample();
    let mut torn = entry(2, 1, "torn", 64, 0, 100);
    let last = torn.len() - 1;
    torn[last] ^= 1;
    volume.journal = vec![torn];
    let report = scan(register, volume.build());
    assert_eq!(report.codes(), ["checksum-mismatch"]);
}

#[test]
fn encrypted_directories_and_authentication_are_recognized() {
    let mut volume = sample();
    volume.flags = 0x30;
    let mut root = directory(1);
    root.flags = 0x40;
    volume.leaves[0] = root.node(10);
    let report = scan(register, volume.build());
    assert_eq!(report.codes(), ["encrypted"]);
    assert_eq!(report.root()["attributes"]["encryptedEntries"], 4);
    assert_eq!(report.root()["attributes"]["authenticated"], true);
    assert!(report.paths().is_empty());
}

#[test]
fn damage_is_named() {
    let image = sample().build();
    // One master copy is damaged: the other is used.
    let mut bad = image.clone();
    bad[LEB + 40] ^= 1;
    let report = scan(register, bad);
    assert_eq!(report.codes(), ["checksum-mismatch"]);
    assert_eq!(report.paths().len(), 4);

    let mut bad = image.clone();
    bad[LEB + 40] ^= 1;
    bad[2 * LEB + 40] ^= 1;
    assert_eq!(scan(register, bad).codes(), ["malformed"]);

    // A damaged leaf: its file has no node left, the rest is listed.
    let mut volume = sample();
    let mut leaf = volume.leaves.remove(5);
    let last = leaf.len() - 1;
    leaf[last] ^= 1;
    let mut built = sample().build();
    let offset = volume.leaves[..5]
        .iter()
        .map(|leaf| leaf.len().next_multiple_of(8))
        .sum::<usize>();
    built[MAIN as usize * LEB + offset + 30] ^= 1;
    let report = scan(register, built);
    assert!(report.codes().contains(&"checksum-mismatch"));
    assert!(report.paths().contains(&"link"));
}

#[test]
fn an_index_that_points_back_is_a_cycle() {
    let mut image = sample().build();
    let offset = sample()
        .leaves
        .iter()
        .map(|leaf| leaf.len().next_multiple_of(8))
        .sum::<usize>();
    // Replace the index by one of level one whose only branch is itself.
    let mut body = 1u16.to_le_bytes().to_vec();
    body.extend(1u16.to_le_bytes());
    let mut branch = Vec::new();
    for word in [MAIN, offset as u32, 0] {
        branch.extend(word.to_le_bytes());
    }
    branch.extend([0; 8]);
    body.extend(branch);
    let index = node(node::INDEX, 90, 0, &body);
    put(&mut image, MAIN, offset, &index);
    let report = scan(register, image);
    assert_eq!(report.codes(), ["cycle"]);
}

#[test]
fn damaged_input_never_panics() {
    let mut volume = sample();
    volume.journal = vec![entry(2, 1, "new", 64, 0, 100)];
    torture(register, &volume.build());
}

#[test]
fn an_uncompressed_node_must_have_its_stated_size() {
    let mut volume = sample();
    volume.leaves[7] = data(64, 2, 0, 10, &[b'x'; 5000], 17);
    let report = scan(register, volume.build());
    assert!(
        report.codes().contains(&"malformed"),
        "{:?}",
        report.codes()
    );
    assert!(report.path("file")["sha256"].is_null());
}
