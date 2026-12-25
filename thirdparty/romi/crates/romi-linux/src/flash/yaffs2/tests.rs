use crate::flash::register;
use romi_core::testing::{scan, torture};

/// An object header in the layout of the published description: type, parent,
/// an unused checksum, the name, and the mode at offset 268.
fn object(big: bool, kind: u32, parent: u32, name: &str, mode: u32) -> Vec<u8> {
    let word = |value: u32| {
        if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let mut out = Vec::new();
    out.extend(word(kind));
    out.extend(word(parent));
    out.extend([0xff, 0xff]);
    out.extend(name.as_bytes());
    out.resize(266, 0);
    out.resize(268, 0xff);
    out.extend(word(mode));
    out.resize(2048, 0xff);
    out
}

fn image(big: bool) -> Vec<u8> {
    let mut out = object(big, 3, 1, "etc", 0o040_755);
    out.extend([0xff; 64]);
    out.extend(object(big, 1, 257, "passwd", 0o100_644));
    out.extend([0xff; 64]);
    out
}

#[test]
fn is_recognized_and_reported_as_not_listed() {
    for (big, endian) in [(false, "little"), (true, "big")] {
        let report = scan(register, image(big));
        assert_eq!(report.root()["format"], "yaffs2");
        assert_eq!(report.codes(), ["filesystem-unsupported"]);
        let attributes = &report.root()["attributes"];
        assert_eq!(attributes["byteOrder"], endian);
        assert_eq!(attributes["chunkSize"], 2048);
        assert_eq!(attributes["spareSize"], 64);
        assert_eq!(attributes["firstObject"], "etc");
    }
}

#[test]
fn one_header_or_an_implausible_one_is_not_enough() {
    let single = object(false, 3, 1, "etc", 0o040_755);
    assert_eq!(scan(register, single).root()["format"], "unknown");
    let mut wrong = image(false);
    wrong[268] = 0;
    wrong[269] = 0;
    assert_eq!(scan(register, wrong).root()["format"], "unknown");
}

#[test]
fn damaged_input_never_panics() {
    torture(register, &image(false));
}
