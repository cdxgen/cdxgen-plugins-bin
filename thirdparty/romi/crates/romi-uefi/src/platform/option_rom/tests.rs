use super::super::testkit::*;

/// One image of one 512 byte block.
fn image(code_type: u8, last: bool, compression: u16) -> Vec<u8> {
    let mut rom = vec![0; 512];
    put(&mut rom, 0, &[0x55, 0xaa]);
    le16(&mut rom, 2, 1);
    if code_type == 3 {
        le32(&mut rom, 4, 0x0ef1);
        le16(&mut rom, 8, 11);
        le16(&mut rom, 10, 0x8664);
        le16(&mut rom, 12, compression);
        le16(&mut rom, 0x16, 0x40);
        put(&mut rom, 0x40, b"MZ");
    }
    le16(&mut rom, 0x18, 0x20);
    put(&mut rom, 0x20, b"PCIR");
    le16(&mut rom, 0x24, 0x8086);
    le16(&mut rom, 0x26, 0x100e);
    le16(&mut rom, 0x2a, 0x18);
    put(&mut rom, 0x2d, &[0x00, 0x00, 0x02]);
    le16(&mut rom, 0x30, 1);
    rom[0x34] = code_type;
    rom[0x35] = if last { 0x80 } else { 0 };
    rom
}

#[test]
fn reads_a_legacy_and_a_uefi_image() {
    let rom = [image(0, false, 0), image(3, true, 0)].concat();
    let report = scan(rom.clone());
    let a = &report.root()["attributes"];
    assert_eq!(report.root()["format"], "option-rom");
    assert_eq!(a["vendorId"], "0x8086");
    assert_eq!(a["deviceId"], "0x100e");
    assert_eq!(a["imageCount"], 2);
    assert_eq!(report.named("image 0")["attributes"]["codeTypeName"], "x86");
    let efi = &report.named("image 1")["attributes"];
    assert_eq!(efi["classCode"], "0x020000");
    assert_eq!(efi["machineName"], "X64");
    assert_eq!(efi["subsystemName"], "efi-boot-service-driver");
    assert_eq!(report.named("driver")["size"], 512 - 0x40);
    assert!(report.codes().is_empty(), "{:?}", report.codes());
    torture(&rom);
}

#[test]
fn reports_compression_and_damage() {
    assert_eq!(scan(image(3, true, 7)).codes(), ["compression-unsupported"]);

    let report = scan(image(0, false, 0));
    assert_eq!(report.codes(), ["truncated"]);

    let mut short = image(0, true, 0);
    short.truncate(256);
    assert_eq!(scan(short).codes(), ["truncated"]);

    let mut unsigned = image(3, true, 0);
    le32(&mut unsigned, 4, 0);
    assert_eq!(scan(unsigned).codes(), ["malformed"]);
}
