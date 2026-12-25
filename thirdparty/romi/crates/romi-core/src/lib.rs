//! The parts of romi that every format shares: the walker, the limits, the
//! decompressors, safe extraction and the `romi/1` report.
//!
//! A format is a type that implements [`Parser`]. It sees one slice of bytes at
//! a time through [`Cx`] and describes what it finds by opening child nodes.
//! The walker owns everything that must hold for all formats: it hashes nodes,
//! assigns their ids, charges budgets, and turns errors into diagnostics.

pub mod checksum;
pub mod codec;
pub mod diag;
pub mod engine;
pub mod extract;
pub mod limits;
pub mod parser;
pub mod reader;
pub mod report;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod text;

pub use bytes::Bytes;
pub use codec::{Algo, Decoded};
pub use diag::{Code, Error, Result};
pub use engine::{Child, Cx, Entry, EntryKind, EntryWriter, Mode, Options, scan};
pub use extract::{Extractor, Select};
pub use limits::Limits;
pub use parser::{Confidence, Format, Magic, Match, Origin, Parser, Registry};
pub use reader::{Reader, slice};
pub use report::{Evidence, Identity, Kind, Report, Sbom, Subject};
pub use text::{Guid, hex, lossy, rfc3339, utf16le, uuid};
