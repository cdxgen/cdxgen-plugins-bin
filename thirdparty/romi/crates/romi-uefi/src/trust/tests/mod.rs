//! The expected values of certificates, signatures and digests are those that
//! OpenSSL and osslsigncode print for the files in `data`.

mod certificates;
mod nvar_stores;
mod signatures;
mod stores;

use romi_core::{
    Child, Confidence, Cx, Format, Kind, Match, Mode, Origin, Parser, Registry, Result,
};

pub(super) const TEST_PK: &[u8] = include_bytes!("data/test-pk.der");
pub(super) const RSA: &[u8] = include_bytes!("data/rsa.der");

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

    fn parse(&self, cx: &mut Cx<'_>) -> Result<()> {
        let size = cx.data().len();
        let child = Child::new(Kind::Blob, "unknown");
        let format = self.0;
        cx.child(child, 0_u32, size as u64, |cx| cx.descend(Mode::As(format)))
    }
}

/// A registry whose root hands the input to `format`.
pub(super) fn wrapped(format: &'static str) -> impl Fn(&mut Registry) {
    move |registry| {
        registry.add(Wrapper(format));
        crate::trust::register(registry);
    }
}

/// Damaged forms of `data`, as `testing::torture` makes them, for functions
/// that are not parsers.
pub(super) fn damaged(data: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    let cut = (0..data.len()).map(|end| data[..end].to_vec());
    let changed = (0..data.len()).flat_map(move |at| {
        [0, 0x80, 0xff, data[at].wrapping_add(1)].map(|byte| {
            let mut copy = data.to_vec();
            copy[at] = byte;
            copy
        })
    });
    cut.chain(changed)
}
