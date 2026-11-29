//! BOM writing: serialization with canonical key order and formatting.
//!
//! Output format: 2-space pretty-printed JSON with a trailing newline, keys in
//! the order they were read (guaranteed by the `preserve_order` feature; see
//! `bom::read`). This reproduces both cdxgen's normalized golden format and its
//! insertion-ordered live output, because in each case the input order is
//! carried through untouched.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::CdxrsError;

static COMPACT: AtomicBool = AtomicBool::new(false);

/// Select compact (minified) JSON for every serializer in this module and the
/// cmd serializers that route through `write_document`. Set once from main.
pub fn set_compact(on: bool) {
    COMPACT.store(on, Ordering::Relaxed);
}

fn compact() -> bool {
    COMPACT.load(Ordering::Relaxed)
}

/// Serialize any serializable document in the output format selected by
/// `set_compact`, followed by the trailing newline the cmd serializers expect.
///
/// The document streams into `writer` rather than being built as a `String` or
/// `Vec<u8>` first: a findings document for a large BOM is as long as the BOM
/// has findings, and holding it twice doubled the peak for no gain. This is
/// the inverse of `bom::read::parse_value` and produces byte-identical output
/// on any golden BOM that was itself canonicalized by cdxgen's normalizer
/// (sorted keys, 2-space indent).
pub fn write_document<T: serde::Serialize + ?Sized>(
    value: &T,
    writer: &mut dyn std::io::Write,
) -> Result<(), CdxrsError> {
    let result = if compact() {
        serde_json::to_writer(&mut *writer, value)
    } else {
        serde_json::to_writer_pretty(&mut *writer, value)
    };
    result.map_err(CdxrsError::Json)?;
    writer.write_all(b"\n")?;
    Ok(())
}
