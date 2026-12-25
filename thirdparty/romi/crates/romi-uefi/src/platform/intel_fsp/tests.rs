use super::super::testkit::*;

fn header(revision: u8, component: u16) -> Vec<u8> {
    let mut image = b"FSPH".to_vec();
    le32(&mut image, 4, 0x58);
    put(&mut image, 10, &[0x23, revision]);
    le32(&mut image, 12, 0x0c_e2_8a_50);
    put(&mut image, 0x10, b"$TEST$  ");
    le32(&mut image, 0x18, 0x5000);
    le32(&mut image, 0x1c, 0xffee_0000);
    le16(&mut image, 0x20, 0);
    le16(&mut image, 0x22, component);
    le16(&mut image, 0x4c, 0x0102);
    image.resize(0x58, 0);
    image
}

#[test]
fn reads_the_information_header() {
    let mut image = header(6, 0x3003);
    put(&mut image, 0x58, b"FSPE");
    le32(&mut image, 0x5c, 0x18);
    put(&mut image, 0x62, b"INTELC");
    le32(&mut image, 0x68, 4);
    image.resize(0x70, 0);
    let report = scan(image.clone());
    let a = &report.root()["attributes"];
    assert_eq!(report.root()["format"], "intel-fsp");
    assert_eq!(a["component"], "FSP-S");
    assert_eq!(a["specificationVersion"], "2.3");
    assert_eq!(a["imageId"], "$TEST$");
    // Major 12, minor 0xe2, revision 0x018a and build 0x0250: the extended
    // revision supplies the high bytes.
    assert_eq!(a["imageRevision"], "12.226.394.592");
    assert_eq!(a["imageBase"], "0xffee0000");
    assert_eq!(a["releaseBuild"], true);
    assert_eq!(a["producerId"], "INTELC");
    assert_eq!(a["producerRevision"], 4);
    assert_eq!(report.identities()[0]["name"], "Intel FSP-S");
    torture(&image);
}

#[test]
fn older_revisions_have_no_extended_fields() {
    let report = scan(header(3, 0x2000));
    assert_eq!(
        report.root()["attributes"]["imageRevision"],
        "12.226.138.80"
    );
    assert_eq!(report.root()["attributes"]["component"], "FSP-M");
}

#[test]
fn ignores_a_header_that_is_not_one() {
    let mut image = header(3, 0);
    le32(&mut image, 4, 0x2000);
    assert!(scan(image).format("intel-fsp").is_empty());
}
