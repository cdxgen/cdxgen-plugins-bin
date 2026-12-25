use super::layout::{self, Header, LAYOUT_VOLUME};
use crate::flash::register;
use romi_core::checksum::crc32_raw;
use romi_core::testing::{scan, torture};

const BLOCK: usize = 2048;
const VID: usize = 64;
const DATA: usize = 128;
const USABLE: usize = BLOCK - DATA;
const SEQUENCE: u32 = 7;

fn sealed(mut header: Vec<u8>) -> Vec<u8> {
    let crc = crc32_raw(!0, &header);
    header.extend(crc.to_be_bytes());
    header
}

fn erase_counter() -> Vec<u8> {
    let mut out = b"UBI#\x01\0\0\0".to_vec();
    out.extend(3u64.to_be_bytes());
    out.extend((VID as u32).to_be_bytes());
    out.extend((DATA as u32).to_be_bytes());
    out.extend(SEQUENCE.to_be_bytes());
    out.resize(60, 0);
    sealed(out)
}

/// One physical erase block holding `content` for a logical block.
struct Leb<'a> {
    volume: u32,
    number: u32,
    content: &'a [u8],
    sequence: u64,
    /// A static volume records the number of blocks of its data.
    used: Option<u32>,
    copy: bool,
}

impl<'a> Leb<'a> {
    fn new(volume: u32, number: u32, content: &'a [u8]) -> Self {
        Self {
            volume,
            number,
            content,
            sequence: 0,
            used: None,
            copy: false,
        }
    }

    fn block(&self) -> Vec<u8> {
        let is_static = self.used.is_some();
        let mut vid = vec![b'U', b'B', b'I', b'!', 1, if is_static { 2 } else { 1 }];
        vid.extend([u8::from(self.copy), 0]);
        vid.extend(self.volume.to_be_bytes());
        vid.extend(self.number.to_be_bytes());
        vid.extend([0; 4]);
        let covered = if is_static || self.copy {
            self.content
        } else {
            &[]
        };
        vid.extend((covered.len() as u32).to_be_bytes());
        vid.extend(self.used.unwrap_or(0).to_be_bytes());
        vid.extend(0u32.to_be_bytes());
        let crc = if covered.is_empty() {
            0
        } else {
            crc32_raw(!0, covered)
        };
        vid.extend(crc.to_be_bytes());
        vid.extend([0; 4]);
        vid.extend(self.sequence.to_be_bytes());
        vid.resize(60, 0);
        let mut out = erase_counter();
        out.resize(VID, 0xff);
        out.extend(sealed(vid));
        out.resize(DATA, 0xff);
        out.extend(self.content);
        out.resize(BLOCK, 0xff);
        out
    }
}

fn record(reserved: u32, volume_type: u8, name: &str, flags: u8) -> Vec<u8> {
    let mut out = reserved.to_be_bytes().to_vec();
    out.extend(1u32.to_be_bytes());
    out.extend(0u32.to_be_bytes());
    out.extend([volume_type, 0]);
    out.extend((name.len() as u16).to_be_bytes());
    out.extend(name.as_bytes());
    out.resize(144, 0);
    out.push(flags);
    out.resize(168, 0);
    sealed(out)
}

/// The volume table with `records` in the first slots.
fn table(records: &[Vec<u8>]) -> Vec<u8> {
    let empty = record(0, 0, "", 0);
    let count = USABLE / 172;
    let mut out = records.concat();
    for _ in records.len()..count {
        out.extend(&empty);
    }
    out
}

fn layout_blocks(table: &[u8]) -> Vec<u8> {
    (0..2)
        .flat_map(|number| Leb::new(LAYOUT_VOLUME, number, table).block())
        .collect()
}

fn image(records: &[Vec<u8>], blocks: &[Leb<'_>]) -> Vec<u8> {
    let mut out = layout_blocks(&table(records));
    out.extend(blocks.iter().flat_map(Leb::block));
    out
}

fn sample() -> Vec<u8> {
    let static_data: &[u8] = b"kernel image";
    image(
        &[record(4, 1, "rootfs", 1), record(2, 2, "kernel", 0)],
        &[
            Leb {
                used: Some(1),
                ..Leb::new(1, 0, static_data)
            },
            Leb::new(0, 0, b"first"),
            Leb::new(0, 2, b"third"),
        ],
    )
}

#[test]
fn reads_the_header_that_ubinize_wrote() {
    // The first 64 bytes of an image made with `ubinize -p 128KiB -m 2048 -Q 1234`.
    let mut header = vec![b'U', b'B', b'I', b'#', 1, 0, 0, 0];
    header.extend([0; 8]);
    header.extend([0, 0, 0x08, 0, 0, 0, 0x10, 0, 0, 0, 0x04, 0xd2]);
    header.resize(60, 0);
    header.extend([0x53, 0xca, 0x1d, 0x46]);
    let Header::Valid(header) = layout::erase_counter(&header) else {
        panic!("the header is valid");
    };
    assert_eq!(header.vid_offset, 2048);
    assert_eq!(header.data_offset, 4096);
    assert_eq!(header.image_seq, 1234);
}

#[test]
fn volumes_are_put_together_from_their_blocks() {
    let report = scan(register, sample());
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    let ubi = report.root();
    assert_eq!(ubi["format"], "ubi");
    assert_eq!(ubi["attributes"]["eraseBlockSize"], BLOCK);
    assert_eq!(ubi["attributes"]["imageSequence"], SEQUENCE);
    let rootfs = report.named("rootfs");
    assert_eq!(rootfs["format"], "ubi-volume");
    assert_eq!(rootfs["kind"], "volume");
    assert_eq!(rootfs["attributes"]["autoresize"], true);
    assert_eq!(rootfs["attributes"]["mappedBlocks"], 2);
    // Block 1 is not mapped and reads as erased flash.
    assert_eq!(rootfs["size"], 3 * USABLE);
    let kernel = report.named("kernel");
    assert_eq!(kernel["attributes"]["volumeType"], "static");
    assert_eq!(kernel["size"], 12);
}

#[test]
fn the_newest_copy_of_a_block_wins_unless_its_data_is_damaged() {
    let records = [record(1, 1, "data", 0)];
    let old = Leb {
        sequence: 5,
        ..Leb::new(0, 0, b"old")
    };
    let new = Leb {
        sequence: 9,
        ..Leb::new(0, 0, b"new")
    };
    let report = scan(register, image(&records, &[new, old]));
    let expected = scan(register, image(&records, &[Leb::new(0, 0, b"new")]));
    assert_eq!(
        report.named("data")["sha256"],
        expected.named("data")["sha256"]
    );
    assert_eq!(report.root()["attributes"]["supersededBlocks"], 1);

    let old = Leb {
        sequence: 5,
        ..Leb::new(0, 0, b"old")
    };
    let copy = Leb {
        sequence: 9,
        copy: true,
        ..Leb::new(0, 0, b"new")
    };
    let mut damaged = image(&records, &[old, copy]);
    let last = damaged.len() - BLOCK + DATA;
    damaged[last] ^= 1;
    let report = scan(register, damaged);
    let expected = scan(register, image(&records, &[Leb::new(0, 0, b"old")]));
    assert_eq!(
        report.named("data")["sha256"],
        expected.named("data")["sha256"]
    );
}

#[test]
fn damage_is_named() {
    // A static volume of three blocks, one of which has a bad header.
    let part = |number| Leb {
        used: Some(3),
        ..Leb::new(0, number, b"part")
    };
    let mut bad = image(&[record(3, 2, "kernel", 0)], &[part(0), part(1), part(2)]);
    bad[3 * BLOCK + 20] ^= 1;
    let report = scan(register, bad);
    assert_eq!(report.codes(), ["checksum-mismatch", "truncated"]);
    assert_eq!(report.root()["attributes"]["badBlocks"], 1);
    assert_eq!(report.named("kernel")["size"], 8);

    // Damaged data of a static volume.
    let mut bad = sample();
    bad[2 * BLOCK + DATA] ^= 1;
    assert_eq!(scan(register, bad).codes(), ["checksum-mismatch"]);

    // One copy of a volume table record is damaged: the other is used.
    let mut bad = sample();
    bad[DATA + 3] ^= 1;
    let report = scan(register, bad);
    assert_eq!(report.codes(), ["checksum-mismatch"]);
    assert_eq!(report.named("rootfs")["attributes"]["reservedBlocks"], 4);

    // Blocks of a volume that the table does not list.
    let report = scan(register, image(&[], &[Leb::new(3, 0, b"stray")]));
    assert_eq!(report.codes(), ["malformed"]);
    assert_eq!(report.format("ubi-volume")[0]["attributes"]["volumeId"], 3);

    // Blocks beyond the reserved size.
    let report = scan(
        register,
        image(&[record(1, 1, "v", 0)], &[Leb::new(0, 5, b"far")]),
    );
    assert_eq!(report.codes(), ["malformed"]);
}

#[test]
fn fastmap_and_erased_blocks_are_recognized() {
    let mut blocks = image(&[], &[Leb::new(0x7fff_f000, 0, b"map")]);
    blocks.extend([0xff; BLOCK]);
    blocks.extend(Leb::new(0x7fff_f001, 0, b"data").block());
    let report = scan(register, blocks);
    assert_eq!(report.root()["attributes"]["fastmap"], true);
    assert_eq!(report.root()["attributes"]["erasedBlocks"], 1);
    assert!(report.codes().is_empty());
}

#[test]
fn an_image_is_found_inside_other_data() {
    let mut data = vec![0x11; 128];
    data.extend(sample());
    data.extend([0x22; 100]);
    let report = scan(register, data);
    let ubi = report.format("ubi")[0];
    assert_eq!(ubi["offset"], 128);
    assert_eq!(ubi["size"], 5 * BLOCK);
}

#[test]
fn damaged_input_never_panics() {
    torture(register, &sample());
}

#[test]
fn a_volume_without_a_record_is_no_longer_than_the_flash() {
    let image = image(&[], &[Leb::new(3, 290_000, b"far away")]);
    let report = scan(register, image);
    assert_eq!(report.codes(), ["malformed"]);
    let volume = report.format("ubi-volume")[0];
    assert!(volume["size"].as_u64().unwrap() <= 3 * BLOCK as u64);
}
