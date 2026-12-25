//! Partition tables, against images of `sgdisk` and `sfdisk` and against small
//! tables built here.

use crate::disk::testdata::unpack;
use romi_core::checksum::crc32;
use romi_core::testing::{Scanned, scan, torture};
use serde_json::{Value, json};

fn disk(registry: &mut romi_core::Registry) {
    crate::disk::register(registry);
}

fn gpt_image() -> Vec<u8> {
    unpack(include_bytes!("../testdata/gpt.img.zz"))
}

fn mbr_image() -> Vec<u8> {
    unpack(include_bytes!("../testdata/mbr.img.zz"))
}

fn partitions(report: &Scanned) -> Vec<&Value> {
    report
        .nodes()
        .iter()
        .filter(|node| node["attributes"]["partitionNumber"].is_u64())
        .collect()
}

#[test]
fn an_sgdisk_table() {
    let report = scan(disk, gpt_image());
    assert_eq!(report.root()["format"], "gpt");
    let attributes = &report.root()["attributes"];
    assert_eq!(
        attributes["diskGuid"],
        "11111111-2222-3333-4444-555555555555"
    );
    assert_eq!(attributes["sectorSize"], 512);
    assert_eq!(attributes["backupHeader"], "valid");
    let found = partitions(&report);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0]["name"], "boot");
    assert_eq!(found[0]["offset"], 34 * 512);
    assert_eq!(found[0]["size"], 40 * 512);
    assert_eq!(found[0]["attributes"]["typeName"], "EFI system");
    assert_eq!(
        found[0]["attributes"]["uniqueGuid"],
        "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
    );
    assert_eq!(found[1]["name"], "root fs");
    assert_eq!(
        found[1]["attributes"]["partitionFlags"],
        "0x0000000000000004"
    );
    assert_eq!(found[1]["attributes"]["firstLba"], 100);
    assert_eq!(found[1]["attributes"]["lastLba"], 199);
    // The marker between the partitions is not lost.
    let gap = report
        .nodes()
        .iter()
        .find(|node| node["attributes"]["unallocated"] == true)
        .expect("the space between the partitions");
    assert!(gap["offset"].as_u64().is_some_and(|at| at <= 80 * 512));
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}

#[test]
fn a_damaged_primary_header_uses_the_backup() {
    let mut image = gpt_image();
    image[512 + 56] ^= 1;
    let report = scan(disk, image);
    assert_eq!(report.root()["format"], "gpt");
    assert_eq!(report.codes(), ["checksum-mismatch"]);
    assert_eq!(partitions(&report).len(), 2);
}

#[test]
fn a_damaged_entry_array_uses_the_backup() {
    let mut image = gpt_image();
    image[1024 + 56] ^= 1;
    let report = scan(disk, image);
    assert_eq!(report.codes(), ["checksum-mismatch"]);
    assert_eq!(partitions(&report)[0]["name"], "boot");
}

#[test]
fn both_headers_damaged_leaves_the_protective_record() {
    let mut image = gpt_image();
    let last = image.len() - 512;
    image[512 + 56] ^= 1;
    image[last + 56] ^= 1;
    let report = scan(disk, image);
    assert_eq!(report.root()["format"], "mbr");
    assert_eq!(report.codes(), ["malformed"]);
}

/// A table with the given partitions as (first sector, last sector).
fn build_gpt(sector: usize, sectors: usize, partitions: &[(u64, u64)]) -> Vec<u8> {
    let mut image = vec![0; sector * sectors];
    image[510..512].copy_from_slice(&[0x55, 0xaa]);
    image[446 + 4] = 0xee;
    image[446 + 8] = 1;
    image[446 + 12] = 0xff;
    let mut entries = vec![0; 128 * 4];
    for (entry, (first, last)) in entries.chunks_mut(128).zip(partitions) {
        entry[..16].copy_from_slice(&[0xaf; 16]);
        entry[16] = 1;
        entry[32..40].copy_from_slice(&first.to_le_bytes());
        entry[40..48].copy_from_slice(&last.to_le_bytes());
    }
    let start = 2 * sector;
    image[start..start + entries.len()].copy_from_slice(&entries);
    let mut header = vec![0; 92];
    header[..8].copy_from_slice(b"EFI PART");
    header[8..12].copy_from_slice(&0x0001_0000_u32.to_le_bytes());
    header[12..16].copy_from_slice(&92_u32.to_le_bytes());
    header[24..32].copy_from_slice(&1_u64.to_le_bytes());
    header[32..40].copy_from_slice(&(sectors as u64 - 1).to_le_bytes());
    header[72..80].copy_from_slice(&2_u64.to_le_bytes());
    header[80..84].copy_from_slice(&4_u32.to_le_bytes());
    header[84..88].copy_from_slice(&128_u32.to_le_bytes());
    header[88..92].copy_from_slice(&crc32(&entries).to_le_bytes());
    let crc = crc32(&header);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    image[sector..sector + 92].copy_from_slice(&header);
    image
}

#[test]
fn sectors_of_4096_bytes_and_a_missing_backup() {
    let report = scan(disk, build_gpt(4096, 16, &[(8, 9)]));
    assert_eq!(report.root()["attributes"]["sectorSize"], 4096);
    assert_eq!(report.root()["attributes"]["backupHeader"], "damaged");
    assert_eq!(partitions(&report)[0]["offset"], 8 * 4096);
    assert_eq!(partitions(&report)[0]["size"], 2 * 4096);
}

#[test]
fn partitions_outside_and_overlapping_are_diagnosed() {
    let image = build_gpt(512, 64, &[(10, 20), (15, 25), (60, 90), (100, 101)]);
    let report = scan(disk, image);
    assert_eq!(partitions(&report).len(), 4);
    let mut codes = report.codes();
    codes.sort_unstable();
    assert_eq!(codes, ["malformed", "truncated", "truncated"]);
    assert_eq!(partitions(&report)[2]["size"], 4 * 512);
}

#[test]
fn many_partitions_over_the_whole_disk_are_read_twice_at_most() {
    let image = build_gpt(512, 64, &[(1, 63), (1, 63), (1, 63), (1, 63)]);
    let report = scan(disk, image);
    let read: u64 = partitions(&report)
        .iter()
        .filter_map(|node| node["size"].as_u64())
        .sum();
    assert!(read <= 2 * 64 * 512);
    assert!(report.codes().contains(&"malformed"));
}

#[test]
fn an_sfdisk_table_with_logical_partitions() {
    let report = scan(disk, mbr_image());
    assert_eq!(report.root()["format"], "mbr");
    assert_eq!(report.root()["attributes"]["diskSignature"], "0xdeadbeef");
    assert_eq!(
        report.root()["attributes"]["extendedPartitions"],
        json!([{"firstLba": 256, "sectors": 3000}])
    );
    let found: Vec<_> = partitions(&report)
        .iter()
        .map(|node| {
            let a = &node["attributes"];
            (
                a["partitionNumber"].as_u64().unwrap(),
                a["firstLba"].as_u64().unwrap(),
                a["sectors"].as_u64().unwrap(),
                a["partitionType"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let expected = [
        (1, 64, 128, "0x0c"),
        (5, 320, 64, "0x82"),
        (6, 512, 64, "0x83"),
        (7, 640, 64, "0x83"),
    ];
    assert_eq!(found, expected.map(|(n, s, c, t)| (n, s, c, t.to_owned())));
    assert_eq!(partitions(&report)[0]["attributes"]["bootable"], true);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
}

#[test]
fn a_loop_of_extended_records_is_a_cycle() {
    let mut image = mbr_image();
    // The record at the start of the extended partition links to itself.
    let entry = 256 * 512 + 446 + 16;
    image[entry + 4] = 5;
    image[entry + 8..entry + 12].copy_from_slice(&0_u32.to_le_bytes());
    image[entry + 12..entry + 16].copy_from_slice(&1_u32.to_le_bytes());
    let report = scan(disk, image);
    assert_eq!(report.codes(), ["cycle"]);
}

#[test]
fn a_partition_at_the_first_sector_is_not_read_again() {
    let mut image = vec![0; 4096];
    image[510..512].copy_from_slice(&[0x55, 0xaa]);
    image[446 + 4] = 0x83;
    image[446 + 12] = 8;
    let report = scan(disk, image);
    assert_eq!(report.root()["format"], "mbr");
    assert_eq!(report.codes(), ["cycle"]);
}

#[test]
fn a_signature_alone_is_not_a_table() {
    let mut image = vec![0; 1024];
    image[510..512].copy_from_slice(&[0x55, 0xaa]);
    let report = scan(disk, image.clone());
    assert_eq!(report.root()["format"], "unknown");
    // Boot code where the status bytes should be.
    image[446..510].fill(0x41);
    assert_eq!(scan(disk, image).root()["format"], "unknown");
}

#[test]
fn damaged_tables_never_panic() {
    torture(disk, &gpt_image()[..64 * 512]);
    torture(disk, &gpt_image());
    torture(disk, &mbr_image()[..700 * 512]);
}

#[test]
fn a_backup_header_cannot_hide_the_disk() {
    let mut image = build_gpt(512, 2048, &[(40, 47)]);
    image[1024 * 512..1024 * 512 + 6].copy_from_slice(b"hidden");
    let mut backup = image[512..512 + 92].to_vec();
    backup[16..20].fill(0);
    backup[24..32].copy_from_slice(&2047_u64.to_le_bytes());
    backup[32..40].copy_from_slice(&1_u64.to_le_bytes());
    backup[72..80].copy_from_slice(&0_u64.to_le_bytes());
    backup[80..84].copy_from_slice(&u32::MAX.to_le_bytes());
    let crc = crc32(&backup);
    backup[16..20].copy_from_slice(&crc.to_le_bytes());
    image[2047 * 512..2047 * 512 + 92].copy_from_slice(&backup);
    let report = scan(disk, image);
    let gap = report
        .nodes()
        .iter()
        .find(|node| node["attributes"]["unallocated"] == true);
    let gap = gap.expect("the space after the partition");
    let start = gap["offset"].as_u64().unwrap();
    let end = start + gap["size"].as_u64().unwrap();
    assert!(start <= 1024 * 512 && end > 1024 * 512);
}

#[test]
fn a_table_with_too_many_entries_is_a_limit() {
    let mut image = build_gpt(512, 2048, &[(1000, 1001)]);
    let array = image[1024..1024 + 512].to_vec();
    image[1024..1024 + 2048 * 128].fill(0);
    image[1024..1024 + 512].copy_from_slice(&array);
    image[512 + 80..512 + 84].copy_from_slice(&2048_u32.to_le_bytes());
    let crc = crc32(&image[1024..1024 + 2048 * 128]);
    image[512 + 88..512 + 92].copy_from_slice(&crc.to_le_bytes());
    image[512 + 16..512 + 20].fill(0);
    let crc = crc32(&image[512..512 + 92]);
    image[512 + 16..512 + 20].copy_from_slice(&crc.to_le_bytes());
    let report = scan(disk, image);
    assert!(
        report.codes().contains(&"item-limit"),
        "{:?}",
        report.codes()
    );
}

/// Writes entry `slot` of the boot record in `sector`.
fn record_entry(image: &mut [u8], sector: usize, slot: usize, kind: u8, start: u32, count: u32) {
    image[sector * 512 + 510..sector * 512 + 512].copy_from_slice(&[0x55, 0xaa]);
    let at = sector * 512 + 446 + slot * 16;
    image[at + 4] = kind;
    image[at + 8..at + 12].copy_from_slice(&start.to_le_bytes());
    image[at + 12..at + 16].copy_from_slice(&count.to_le_bytes());
}

#[test]
fn logical_partitions_and_links_may_be_in_any_entry() {
    let mut image = vec![0; 64 * 512];
    record_entry(&mut image, 0, 0, 0x05, 8, 40);
    record_entry(&mut image, 8, 0, 0x05, 8, 8);
    record_entry(&mut image, 8, 2, 0x83, 1, 2);
    // Outside its record, so not a partition.
    record_entry(&mut image, 8, 3, 0x83, 30, 20);
    record_entry(&mut image, 16, 1, 0x83, 1, 2);
    let report = scan(disk, image);
    let starts: Vec<_> = partitions(&report)
        .iter()
        .map(|node| node["attributes"]["firstLba"].as_u64().unwrap())
        .collect();
    assert_eq!(starts, [9, 17]);
}

#[test]
fn too_many_logical_partitions_are_a_limit() {
    const RECORDS: u32 = 1025;
    let mut image = vec![0; (RECORDS as usize + 2) * 512];
    record_entry(&mut image, 0, 0, 0x05, 1, RECORDS);
    for index in 0..RECORDS {
        record_entry(&mut image, 1 + index as usize, 1, 0x05, index + 1, 1);
    }
    let report = scan(disk, image);
    assert_eq!(report.codes(), ["item-limit"]);
}
