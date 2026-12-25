//! The interface between the walker and the formats.

use crate::diag::Result;
use crate::engine::Cx;
use crate::report::Kind;

/// What `romi formats` says about a parser.
#[derive(Debug, Clone, Copy)]
pub struct Format {
    /// Name used for `nodes[].format`, in lower case with hyphens.
    pub id: &'static str,
    /// Kind given to nodes of this format.
    pub kind: Kind,
    /// Raised whenever the parser reports something different for the same
    /// bytes, so that a consumer can tell which results may have changed.
    pub version: u32,
    pub description: &'static str,
}

/// Bytes that hint at a format.
#[derive(Debug, Clone, Copy)]
pub struct Magic {
    pub bytes: &'static [u8],
    /// Where the bytes sit, counted from the start of the format.
    pub offset: usize,
    /// Alignment of the start of the format when searching unknown data. Zero
    /// means the format is only recognized at the start of a payload.
    pub align: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// Little more than the magic matched.
    Low,
    /// Several header fields are plausible.
    Medium,
    /// A checksum, or a structure that is very unlikely by chance.
    High,
}

/// A successful probe.
#[derive(Debug, Clone, Copy)]
pub struct Match {
    pub confidence: Confidence,
    /// Total size when the header states it, which may exceed the data.
    pub size: Option<u64>,
}

impl Match {
    pub fn new(confidence: Confidence, size: Option<u64>) -> Self {
        Self { confidence, size }
    }
}

/// Where a payload comes from.
#[derive(Debug, Clone, Copy, Default)]
pub struct Origin<'a> {
    /// Path of the file, when the payload is a file in a filesystem.
    pub path: Option<&'a str>,
    /// True when the payload was found by searching unknown data.
    pub carved: bool,
    /// True when the payload is what lies between the parts that a search
    /// found. It is looked at once, so a probe may read all of it.
    pub between: bool,
}

/// One format.
pub trait Parser: Send + Sync {
    fn format(&self) -> Format;

    /// Bytes that must be present for `probe` to be called.
    fn magics(&self) -> &'static [Magic] {
        &[]
    }

    /// Checks whether `data` starts with this format. It must read no more
    /// than the headers, because it is called for every hit of a magic.
    fn probe(&self, data: &[u8], origin: Origin<'_>) -> Option<Match>;

    /// Describes `cx.data()`. An error becomes a diagnostic on the node, and
    /// the nodes that were already reported stay.
    fn parse(&self, cx: &mut Cx<'_>) -> Result<()>;
}

/// The formats a walk knows, in order of preference.
#[derive(Default)]
pub struct Registry {
    parsers: Vec<Box<dyn Parser>>,
}

impl Registry {
    pub fn add(&mut self, parser: impl Parser + 'static) {
        debug_assert!(
            self.get(parser.format().id).is_none(),
            "format registered twice"
        );
        self.parsers.push(Box::new(parser));
    }

    pub fn get(&self, id: &str) -> Option<&dyn Parser> {
        self.iter().find(|parser| parser.format().id == id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &dyn Parser> {
        self.parsers.iter().map(|parser| &**parser)
    }
}
