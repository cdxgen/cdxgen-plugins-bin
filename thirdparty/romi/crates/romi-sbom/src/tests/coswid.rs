use super::{ONE, ONE_DIGEST, section, wrapped};
use romi_core::testing::torture;
use romi_core::{Confidence, Cx, Entry, EntryKind, Format, Kind, Match, Origin, Parser, Registry};
use serde_json::json;

#[test]
fn a_tag_has_the_fields_that_uswid_wrote() {
    let report = section(ONE);
    assert!(report.codes().is_empty());
    let [sbom] = report.sboms() else {
        panic!("one SBOM is expected");
    };
    assert_eq!(sbom["format"], "coswid");
    assert_eq!(sbom["size"], 551);
    assert_eq!(sbom["sha256"], ONE_DIGEST);
    let tag = &sbom["document"];
    assert_eq!(tag["tagId"], "acbd84ff-9898-4922-8ade-dd4bbe2e40ba");
    assert_eq!(tag["tagVersion"], 2);
    assert_eq!(tag["softwareName"], "HughskiColorHug");
    assert_eq!(tag["softwareVersion"], "1.2.3");
    assert_eq!(tag["versionScheme"], "multipartnumeric");
    assert_eq!(tag["corpus"], true);
    assert_eq!(
        tag["entity"],
        json!([
            {"entityName": "Hughski Limited", "regId": "hughski.com", "role": ["tag-creator"]},
            {"entityName": "Richard Hughes", "regId": "hughsie.com", "role": [
                "distributor", "licensor", "maintainer", "software-creator", "aggregator"
            ]},
        ])
    );
    assert_eq!(
        tag["link"],
        json!([
            {"href": "swid:077b4576-92f7-52fd-94eb-af9fc3d52c58", "rel": -1, "uswidRel": "compiler"},
            {"href": "https://spdx.org/licenses/GPL-2.0-or-later.html", "rel": -2, "uswidRel": "license"},
            {"href": "https://github.com/hughsie/colorhug-firmware", "rel": "see-also"},
            {"href": "swid:3aab57c3-5661-5731-800d-db5a7f0886c1", "rel": "requires"},
        ])
    );
    let file = &tag["payload"]["file"][0];
    assert_eq!(file["fsName"], "ColorHug1.efi");
    assert_eq!(file["size"], 21);
    assert_eq!(file["hash"]["algorithm"], "sha-256");
    assert_eq!(
        file["hash"]["value"],
        "5525fbd0911b8dcbdc6f0c081ac27fd55b75d6d261c62fa05b9bdc0b72b481f6"
    );
    assert_eq!(
        tag["evidence"],
        json!({"date": "2023-09-15T12:34:56Z", "deviceId": "this-machine"})
    );
    let meta = &tag["softwareMeta"][0];
    assert_eq!(
        meta["colloquialVersion"],
        "b2ed6f1ed8587bf01a2951d74512a70f1a512d38"
    );
    assert_eq!(meta["edition"], "v2021+");
    assert_eq!(meta["persistentId"], "com.hughski.colorhug");
    assert_eq!(meta["revision"], "1.hughski");
    assert_eq!(meta["product"], "ColorHug");
    assert_eq!(meta["summary"], "Open Source Display Colorimeter");
}

/// `{0: "id", 1: "n", 2: {31: "e", 33: 1}}` in CBOR.
const SMALL: &[u8] = b"\xa3\x00\x62id\x01\x61n\x02\xa2\x18\x1f\x61e\x18\x21\x01";

#[test]
fn unknown_indexes_stay_numbers() {
    // {0: "id", 1: "n", 14: 9, 33: 200, 60: h'ff', -5: [1]}
    let tag = b"\xa6\x00\x62id\x01\x61n\x0e\x09\x18\x21\x18\xc8\x18\x3c\x41\xff\x24\x81\x01";
    let report = section(tag.to_vec());
    assert_eq!(
        report.sboms()[0]["document"],
        json!({"tagId": "id", "softwareName": "n", "versionScheme": 9,
               "role": [200], "60": "ff", "-5": [1]})
    );
}

#[test]
fn several_tags_and_tagged_cbor_are_read() {
    let mut payload = SMALL.to_vec();
    // The CBOR tag 1398229316 of RFC 9393.
    payload.extend(b"\xda\x53\x57\x49\x44");
    payload.extend(SMALL);
    payload.extend([0; 6]);
    let report = section(payload);
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    let [first, second] = report.sboms() else {
        panic!("two SBOMs are expected");
    };
    assert_eq!(first["size"], SMALL.len());
    assert_eq!(second["size"], SMALL.len() + 5);
    assert_eq!(second["document"]["softwareName"], "n");
}

#[test]
fn a_signed_tag_is_recognized() {
    // 18([h'a10126', {}, h'<tag>', h'00'])
    let mut signed = b"\xda\x53\x57\x49\x44\xd2\x84\x43\xa1\x01\x26\xa0\x58".to_vec();
    signed.push(SMALL.len() as u8);
    signed.extend(SMALL);
    signed.extend(b"\x41\x00");
    let report = section(signed);
    assert!(report.codes().is_empty(), "{:?}", report.0["diagnostics"]);
    assert_eq!(report.sboms()[0]["document"]["tagId"], "id");
    let node = &report.nodes()[1]["attributes"];
    assert_eq!(node["signed"], true);
    assert_eq!(node["coseAlgorithm"], -7);
}

#[test]
fn indefinite_lengths_are_read() {
    let tag = b"\xbf\x00\x7f\x61i\x61d\xff\x01\x61n\xff";
    let report = section(tag.to_vec());
    assert_eq!(report.sboms()[0]["document"]["tagId"], "id");
}

#[test]
fn damage_is_named() {
    for bad in [
        &b"\x01"[..],
        b"\xa1\x00\x62id",
        b"\xa2\x00\x62id\x01",
        b"\x9b\xff\xff\xff\xff\xff\xff\xff\xff",
        b"\xbb\xff\xff\xff\xff\xff\xff\xff\xff",
        b"\x5a\xff\xff\xff\xff",
    ] {
        let report = section(bad.to_vec());
        assert_eq!(report.codes(), ["sbom-malformed"], "{bad:02x?}");
        assert!(report.sboms().is_empty());
    }
    let mut payload = SMALL.to_vec();
    payload.extend(b"junk");
    let report = section(payload);
    assert_eq!(report.codes(), ["sbom-malformed"]);
    assert_eq!(report.sboms().len(), 1);

    let repeated = b"\xa3\x00\x61a\x00\x61b\x01\x61n";
    assert_eq!(section(repeated.to_vec()).codes(), ["sbom-malformed"]);
}

#[test]
fn a_tagged_tag_is_found_as_a_file_by_itself() {
    let mut tag = b"\xda\x53\x57\x49\x44".to_vec();
    tag.extend(ONE);
    let report = romi_core::testing::scan(crate::register, tag);
    assert_eq!(report.root()["format"], "coswid");
    assert_eq!(report.sboms().len(), 1);
}

#[test]
fn damaged_tags_do_not_panic() {
    torture(wrapped("coswid"), ONE);
}

/// A filesystem with one file, to give its content a path.
struct OneFile(&'static str);

impl Parser for OneFile {
    fn format(&self) -> Format {
        Format {
            id: "one-file",
            kind: Kind::Filesystem,
            version: 1,
            description: "test",
        }
    }

    fn probe(&self, _: &[u8], origin: Origin<'_>) -> Option<Match> {
        (!origin.carved && origin.path.is_none()).then(|| Match::new(Confidence::High, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> romi_core::Result<()> {
        let data = cx.data().clone();
        let entry = Entry {
            size: data.len() as u64,
            ..Entry::new(self.0.as_bytes(), EntryKind::File)
        };
        cx.entry(entry, |out| out.write(&data))
    }
}

#[test]
fn a_file_is_a_tag_when_its_name_says_so() {
    for (path, found) in [("usr/share/bom.coswid", 1), ("usr/share/bom.bin", 0)] {
        let register = |registry: &mut Registry| {
            registry.add(OneFile(path));
            crate::register(registry);
        };
        let report = romi_core::testing::scan(register, ONE);
        assert_eq!(report.sboms().len(), found, "{path}");
    }
}

#[test]
fn limits_are_not_called_damage() {
    assert_eq!(section(vec![0x81; 100]).codes(), ["depth-limit"]);
    let tags = |count| SMALL.repeat(count);
    assert!(section(tags(4096)).codes().is_empty());
    let report = section(tags(4097));
    assert_eq!(report.codes(), ["item-limit"]);
    assert_eq!(report.sboms().len(), 4096);
    assert_eq!(report.0["stats"]["complete"], false);
}

#[test]
fn tags_that_expand_in_memory_are_stopped() {
    // Each three byte map takes hundreds of bytes once it is decoded.
    let mut tag = b"\xa3\x00\x62id\x01\x61n\x18\x63\x9a".to_vec();
    tag.extend(80_000_u32.to_be_bytes());
    tag.extend(b"\xa1\x00\x00".repeat(80_000));
    let report = section(tag.repeat(12));
    assert!(
        report.codes().contains(&"node-limit"),
        "{:?}",
        report.codes()
    );
    assert!(report.sboms().len() < 12);
}
