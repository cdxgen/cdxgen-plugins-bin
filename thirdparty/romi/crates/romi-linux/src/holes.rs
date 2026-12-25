//! Bounds the zeros that sparse files stand for, which cost no space in the
//! image.

use romi_core::{Code, EntryWriter, Error, Result};

/// Zeros that any filesystem may stand for, however small its image is.
const LEAST: u64 = 1 << 30;
/// Zeros for each byte of a larger image.
const RATIO: u64 = 1024;

/// What the files of one filesystem may still take from nothing.
#[derive(Debug)]
pub(crate) struct Holes {
    /// The most that one file, and all holes together, may amount to.
    most: u64,
    left: u64,
}

impl Holes {
    /// The bounds for a filesystem of `image` bytes.
    pub fn new(image: usize) -> Self {
        let most = (image as u64).saturating_mul(RATIO).max(LEAST);
        Self { most, left: most }
    }

    /// Refuses a file that claims to be far larger than the image could hold,
    /// so that one inode cannot use up the budget for all other files.
    pub fn check_size(&self, size: u64) -> Result<()> {
        if size > self.most {
            return Err(Error::new(
                Code::RatioLimit,
                "the file is far larger than the image that holds it",
            ));
        }
        Ok(())
    }

    /// Writes `count` zeros that the image does not store.
    pub fn zeros(&mut self, out: &mut EntryWriter<'_>, count: u64) -> Result<()> {
        let Some(left) = self.left.checked_sub(count) else {
            return Err(Error::new(
                Code::RatioLimit,
                "the holes of the files are far larger than the image",
            ));
        };
        self.left = left;
        out.zeros(count)
    }
}

#[cfg(test)]
mod tests {
    use super::Holes;
    use romi_core::testing::scan;
    use romi_core::{
        Confidence, Cx, Entry, EntryKind, Format, Kind, Match, Origin, Parser, Result,
    };

    /// Three files that are all hole, in a filesystem with room for two.
    struct Sparse;

    impl Parser for Sparse {
        fn format(&self) -> Format {
            Format {
                id: "sparse",
                kind: Kind::Filesystem,
                version: 1,
                description: "test",
            }
        }

        fn probe(&self, data: &[u8], _: Origin<'_>) -> Option<Match> {
            (data == b"x").then(|| Match::new(Confidence::High, None))
        }

        fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
            let mut holes = Holes { most: 20, left: 20 };
            for path in ["a", "b", "c"] {
                let entry = Entry {
                    size: 10,
                    ..Entry::new(path.as_bytes(), EntryKind::File)
                };
                cx.entry(entry, |out| holes.zeros(out, 10))?;
            }
            Ok(())
        }
    }

    #[test]
    fn the_holes_of_all_files_are_bounded_together() {
        let report = scan(|registry| registry.add(Sparse), "x".as_bytes());
        assert!(report.path("b")["sha256"].is_string());
        assert!(report.path("c")["sha256"].is_null());
        assert_eq!(report.codes(), ["ratio-limit"]);
        assert!(Holes::new(0).check_size(1 << 30).is_ok());
        assert!(Holes::new(0).check_size((1 << 30) + 1).is_err());
    }
}
