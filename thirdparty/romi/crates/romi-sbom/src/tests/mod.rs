//! The files in `data` were written by python-uswid 0.6.0 from two components,
//! except `two-alone.uswid`, whose payload is the same CoSWID compressed with
//! the `.lzma` method of Python. Sizes and digests of the tags were computed
//! with the `shasum` of the files.

mod coswid;
mod documents;
mod uswid;

use crate::register;
use romi_core::testing::{Scanned, scan};
use romi_core::{Child, Confidence, Cx, Format, Kind, Match, Mode, Origin, Parser, Registry};

pub(super) const ONE: &[u8] = include_bytes!("data/one.coswid");

/// The SHA-256 of `ONE`.
pub(super) const ONE_DIGEST: &str =
    "cf403af36fadb9b4a2ba255fca3b679ceaebc534c5b63b9ac84fa892218d1951";

/// Hands all of its input to another format, as a parent does.
struct Wrapper(&'static str);

impl Parser for Wrapper {
    fn format(&self) -> Format {
        Format {
            id: "wrapper",
            kind: Kind::Image,
            version: 1,
            description: "test",
        }
    }

    fn probe(&self, _: &[u8], origin: Origin<'_>) -> Option<Match> {
        (!origin.carved && origin.path.is_none()).then(|| Match::new(Confidence::High, None))
    }

    fn parse(&self, cx: &mut Cx<'_>) -> romi_core::Result<()> {
        let size = cx.data().len();
        let child = Child::new(Kind::Blob, "unknown");
        let format = self.0;
        cx.child(child, 0_u32, size as u64, |cx| cx.descend(Mode::As(format)))
    }
}

pub(super) fn wrapped(format: &'static str) -> impl Fn(&mut Registry) {
    move |registry| {
        registry.add(Wrapper(format));
        register(registry);
    }
}

/// Scans `data` as the parent of a `.sbom` section hands it on.
pub(super) fn section(data: impl Into<Vec<u8>>) -> Scanned {
    scan(wrapped("coswid"), data.into())
}
