//! Named diagnostics. The codes are part of the `romi/1` contract.

use std::borrow::Cow;
use std::fmt;

macro_rules! codes {
    ($($(#[$doc:meta])* $name:ident = $text:literal, $category:literal;)*) => {
        /// Why something in the image could not be read, or deserves attention.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Code { $($(#[$doc])* $name,)* }

        impl Code {
            /// Every code, in report order.
            pub const ALL: &'static [Code] = &[$(Code::$name,)*];

            /// The name used in the report.
            pub fn as_str(self) -> &'static str {
                match self { $(Code::$name => $text,)* }
            }

            /// The group that tells a consumer what the code means for coverage.
            pub fn category(self) -> &'static str {
                match self { $(Code::$name => $category,)* }
            }
        }
    };
}

codes! {
    /// Nodes are nested more deeply than allowed.
    DepthLimit = "depth-limit", "limit-reached";
    /// One payload decompresses to more than allowed.
    SectionBudget = "section-budget", "limit-reached";
    /// The payloads of the whole input add up to more than allowed.
    InputBudget = "input-budget", "limit-reached";
    /// A payload expands by a larger factor than allowed.
    RatioLimit = "ratio-limit", "limit-reached";
    /// The report holds as many nodes as allowed. Ends the walk.
    NodeLimit = "node-limit", "limit-reached";
    /// A structure lists more items than romi reads. Only the rest of that
    /// structure is left out.
    ItemLimit = "item-limit", "limit-reached";
    /// The walk took as long as allowed. Ends the walk.
    TimeLimit = "time-limit", "limit-reached";
    /// Extraction wrote as many bytes as allowed.
    ExtractBudget = "extract-budget", "limit-reached";
    /// A length or offset points past the end of its parent.
    Truncated = "truncated", "parse-failed";
    /// A structure contradicts its format.
    Malformed = "malformed", "parse-failed";
    /// A stored checksum or hash does not match the data.
    ChecksumMismatch = "checksum-mismatch", "parse-failed";
    /// Compressed data could not be decompressed.
    DecompressionFailed = "decompression-failed", "parse-failed";
    /// An embedded SBOM could not be decoded.
    SbomMalformed = "sbom-malformed", "parse-failed";
    /// A certificate or signature could not be decoded.
    SignatureMalformed = "signature-malformed", "parse-failed";
    /// A structure refers back to itself.
    Cycle = "cycle", "parse-failed";
    /// The compression method is not supported.
    CompressionUnsupported = "compression-unsupported", "unsupported";
    /// The section type or its GUID is not supported.
    SectionUnsupported = "section-unsupported", "unsupported";
    /// The filesystem is recognized but its files are not listed.
    FilesystemUnsupported = "filesystem-unsupported", "unsupported";
    /// The format or this version of it is recognized but not parsed.
    FormatUnsupported = "format-unsupported", "unsupported";
    /// The payload is encrypted.
    Encrypted = "encrypted", "unsupported";
    /// Extraction refused a path that leaves the destination.
    UnsafePath = "unsafe-path", "skipped-for-safety";
    /// Extraction changed a link that pointed outside the filesystem.
    UnsafeLink = "unsafe-link", "skipped-for-safety";
    /// Extraction does not create devices, FIFOs or sockets.
    SpecialFile = "special-file", "skipped-for-safety";
    /// Extraction kept the first of two entries that share a path.
    DuplicateEntry = "duplicate-entry", "skipped-for-safety";
    /// Extraction could not write a file on this system.
    ExtractFailed = "extract-failed", "skipped-for-safety";
    /// Two sources name different things for the same module.
    IdentityConflict = "identity-conflict", "finding";
    /// The digest in a signature does not match the signed data.
    DigestMismatch = "digest-mismatch", "finding";
}

impl Code {
    /// True when the walk cannot continue with sibling nodes.
    pub fn ends_walk(self) -> bool {
        matches!(self, Code::NodeLimit | Code::TimeLimit)
    }
}

/// An error that becomes a diagnostic on the node where it happened.
#[derive(Debug, Clone)]
pub struct Error {
    pub code: Code,
    pub message: Cow<'static, str>,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn new(code: Code, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn malformed(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(Code::Malformed, message)
    }

    pub fn truncated(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(Code::Truncated, message)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for Error {}
