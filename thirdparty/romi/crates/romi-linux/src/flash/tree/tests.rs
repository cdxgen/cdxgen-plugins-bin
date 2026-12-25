use super::*;
use romi_core::testing::scan;
use romi_core::{Confidence, Format, Kind, Match, Origin, Parser, Registry};

/// Lines of `parent child name kind`, to drive the path walk on its own.
struct Listed;

struct NoContent;

impl Source for NoContent {
    fn inode(&mut self, _: &mut Cx<'_>, _: u64) -> Result<Option<Inode>> {
        Ok(Some(Inode::default()))
    }

    fn content(&mut self, _: u64, _: &mut EntryWriter<'_>) -> Result<()> {
        Ok(())
    }
}

impl Parser for Listed {
    fn format(&self) -> Format {
        Format {
            id: "listed",
            kind: Kind::Filesystem,
            version: 1,
            description: "test",
        }
    }

    fn probe(&self, _: &[u8], _: Origin<'_>) -> Option<Match> {
        Some(Match::new(Confidence::High, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let text = String::from_utf8_lossy(cx.data()).into_owned();
        let mut names = Names::new();
        for line in text.lines() {
            let mut parts = line.split(' ');
            let mut next = || parts.next().unwrap_or_default();
            let (parent, child, name) = (next(), next(), next());
            let kind = if next() == "d" {
                EntryKind::Directory
            } else {
                EntryKind::File
            };
            names
                .entry(parent.parse().unwrap())
                .or_default()
                .insert(name.as_bytes().to_vec(), (child.parse().unwrap(), kind));
        }
        let listing = Listing::new(cx, &names, 1, &[])?;
        emit(cx, &listing, &mut NoContent)
    }
}

fn listed(registry: &mut Registry) {
    registry.add(Listed);
}

#[test]
fn parents_come_first_and_paths_are_sorted() {
    let report = scan(listed, "1 2 a d\n2 3 c f\n1 4 a-b f\n".as_bytes());
    assert_eq!(report.paths(), ["a", "a-b", "a/c"]);
    assert!(report.codes().is_empty());
}

#[test]
fn detached_and_looping_directories_are_kept() {
    let image = "1 2 a f\n7 8 lost d\n8 9 file f\n20 21 x d\n21 20 y d\n";
    let report = scan(listed, image.as_bytes());
    assert_eq!(
        report.paths(),
        [
            ".orphan-20/x",
            ".orphan-20/x/y",
            ".orphan-7/lost",
            ".orphan-7/lost/file",
            "a"
        ]
    );
    assert_eq!(report.codes(), ["malformed", "cycle"]);
    assert_eq!(report.path("a")["attributes"]["inode"], 2);
}

#[test]
fn a_directory_that_contains_itself_is_a_cycle() {
    let report = scan(listed, "1 2 a d\n2 2 loop d\n".as_bytes());
    assert_eq!(report.paths(), ["a", "a/loop"]);
    assert_eq!(report.codes(), ["cycle"]);
}

#[test]
fn device_numbers_of_both_encodings() {
    assert_eq!(device_number(&[1, 5]), Some((5, 1)));
    // Major 511 and minor 70000 in the new encoding.
    let value: u32 = (70000 & 0xff) | (511 << 8) | ((70000 & !0xff) << 12);
    assert_eq!(device_number(&value.to_le_bytes()), Some((511, 70000)));
}

/// A root directory whose names take more space than paths may.
struct Crowded;

impl Parser for Crowded {
    fn format(&self) -> Format {
        Format {
            id: "crowded",
            kind: Kind::Filesystem,
            version: 1,
            description: "test",
        }
    }

    fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
        (data == b"x").then(|| Match::new(Confidence::High, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let mut names = Names::new();
        let root = names.entry(1).or_default();
        for index in 0..17_000_u64 {
            let name = format!("{index:05}{}", "n".repeat(4000));
            root.insert(name.into_bytes(), (index + 2, EntryKind::Directory));
        }
        let listing = Listing::new(cx, &names, 1, &[])?;
        cx.attr("listed", listing.paths.len());
        Ok(())
    }
}

#[test]
fn too_many_paths_keep_the_first_ones() {
    let report = scan(|registry| registry.add(Crowded), "x".as_bytes());
    assert_eq!(report.codes(), ["item-limit"]);
    let listed = report.root()["attributes"]["listed"].as_u64().unwrap();
    assert!((16_000..17_000).contains(&listed), "{listed}");
}
