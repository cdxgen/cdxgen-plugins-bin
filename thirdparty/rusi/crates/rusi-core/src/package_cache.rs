//! One dependency package's analysis values, and the encoding they travel in.
//!
//! The cache unit is one dependency package. Its value is what the stable
//! backend computes for the package before any cross-package pass runs: the
//! files module discovery found ([`DiscoveredFile`]), the macro pre-pass
//! output of each file ([`MacroFilePrepass`]), the notes discovery recorded
//! ([`ModuleTreeNote`]), and the analyzed result of each file
//! ([`AnalyzedFile`]). Nothing else the run computes belongs to a single
//! package: the macro scope table merges the pre-passes of every package,
//! import resolution rewrites the analyzed files through their crate's own
//! declarations, and everything after that (call graph, data flow, export)
//! reads across packages.
//!
//! The values are produced, and complete, at two points of the `--deps` path,
//! because the run consumes them at different times:
//!
//! * the module tree and the macro pre-pass output are complete when
//!   `plan_packages` returns, and are first read across packages by
//!   `build_macro_table`;
//! * a file's [`AnalyzedFile`] is complete when `analyze_files_in_path_order`
//!   returns, before `resolve_imports` rewrites paths in it.
//!
//! A package's values are separable there: every field belongs to exactly one
//! package, and nothing holds an index into a vector shared across packages.
//! Two things about their content, rather than their ownership, matter when
//! the values are stored and loaded again (the key and the loading path are
//! later deliverables; this module is only the encoding):
//!
//! * A dependency's analyzed files can be shaped by the macro definitions of
//!   the other packages in the run, because the scope table a file expands
//!   its invocations against holds every analyzed crate's definitions. A key
//!   over one package therefore has to cover its dependency closure.
//! * The analysis-wide macro expansion ceiling is applied after the pass, in
//!   path order over every file of the run, so which invocations of a file
//!   kept their expansions depends on the other packages analyzed alongside
//!   it. Real input stays far under the ceiling, and the ceiling exists to
//!   bound hostile input, but a stored package does embed the cut decision of
//!   the run that stored it.
//!
//! The file text of the module tree is deliberately not part of the value. A
//! run that loads a package from the cache does not reparse its files, so the
//! text has no consumer on the load path; in the run that produced the value
//! the text is an input to the analysis pass, not one of its results.
//!
//! Nothing outside this module may depend on how the values are encoded.
//!
//! The encoding is a compact self-describing binary tree of the same value
//! shape the schema types serialize to. It is not JSON text and does not rely
//! on JSON whitespace or escaping; omitted optional fields decode through the
//! schema's defaults as before.

use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::macro_expand::MacroFilePrepass;
use crate::module_tree::{DiscoveredFile, ModuleTreeNote};
use crate::{AnalyzedFile, HashMap};

/// Version of the payload format [`encode`] writes and [`decode`] reads.
///
/// It lives inside the encoded value, so a reader can tell what a payload is
/// before it looks at anything else. A value whose version is not this one is
/// an error, which a cache treats as a miss rather than as a failed run.
/// Version 2 carries the components behind every path-dependent record id,
/// which a loading run recomputes when it rebases the stored paths.
/// Version 5 marks the endpoint-discovery facts as collected for all files
/// when their package key says the run needs them.
/// Version 6 carries the crypto components of the import-resolved rules and
/// the constants their key sizes name, so evidence stored by an older rule set
/// is not reused.
/// Version 7 carries how the algorithm of a crypto record was chosen, which
/// evidence stored before does not say.
/// Version 8 carries the crate names each file uses and the iterator a
/// closure's parameter is an element of.
/// Version 9 carries which files a `#[cfg]` leaves out of the build on every
/// target.
/// Version 10 carries the kind of Cargo target that reaches each file, and
/// takes a gate whose target facts exclude each other for one that is off.
/// Version 11 shows at most 256 calls inside each other in the record of a call.
pub(crate) const PAYLOAD_FORMAT_VERSION: u32 = 12;

/// The analysis values of one dependency package.
///
/// The fields line up with what module discovery and the analysis pass
/// produce for the package: `files`, `notes` and `prepasses` come from one
/// `ModuleTree`, and `prepasses[i]` is the pre-pass of `files[i]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PackageAnalysis {
    /// The files discovery found for the package, in walk order.
    pub(crate) files: Vec<DiscoveredFile>,
    /// The macro pre-pass output of each file; `prepasses[i]` belongs to
    /// `files[i]`.
    pub(crate) prepasses: Vec<MacroFilePrepass>,
    /// The notes discovery recorded for the package, in walk order.
    pub(crate) notes: Vec<ModuleTreeNote>,
    /// The analyzed result of each file, in the order
    /// `analyze_files_in_path_order` leaves them in (sorted by the file's
    /// report path).
    pub(crate) analyzed_files: Vec<AnalyzedFile>,
}

/// The value as it is encoded: the format version next to the package.
/// Encoding borrows the value, so a large package is not copied to be
/// written; decoding needs an owned [`PackageAnalysis`] and reads its own.
#[derive(Serialize)]
struct PackageAnalysisRef<'a> {
    format_version: u32,
    package: &'a PackageAnalysis,
}

#[derive(Deserialize)]
struct PackageAnalysisPayload {
    format_version: u32,
    package: PackageAnalysis,
}

/// Encodes one package's values into a compact binary tree.
pub(crate) fn encode(package: &PackageAnalysis) -> Result<Vec<u8>> {
    let payload = PackageAnalysisRef {
        format_version: PAYLOAD_FORMAT_VERSION,
        package,
    };
    let value =
        serde_json::to_value(&payload).context("failed to encode a package's analysis values")?;
    let mut out = Vec::new();
    out.extend_from_slice(b"RUSIBIN1");
    encode_value(&value, &mut out).context("failed to encode a package's analysis values")?;
    Ok(out)
}

const TAG_NULL: u8 = 0;
const TAG_FALSE: u8 = 1;
const TAG_TRUE: u8 = 2;
const TAG_I64: u8 = 3;
const TAG_U64: u8 = 4;
const TAG_F64: u8 = 5;
const TAG_STR: u8 = 6;
const TAG_ARRAY: u8 = 7;
const TAG_MAP: u8 = 8;
const MAX_VALUE_DEPTH: usize = 256;

fn encode_value(value: &serde_json::Value, out: &mut Vec<u8>) -> Result<()> {
    match value {
        serde_json::Value::Null => out.push(TAG_NULL),
        serde_json::Value::Bool(false) => out.push(TAG_FALSE),
        serde_json::Value::Bool(true) => out.push(TAG_TRUE),
        serde_json::Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                out.push(TAG_I64);
                out.extend_from_slice(&value.to_le_bytes());
            } else if let Some(value) = number.as_u64() {
                out.push(TAG_U64);
                out.extend_from_slice(&value.to_le_bytes());
            } else {
                let value = number.as_f64().unwrap_or(0.0);
                out.push(TAG_F64);
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        serde_json::Value::String(text) => {
            out.push(TAG_STR);
            encode_bytes(text.as_bytes(), out)?;
        }
        serde_json::Value::Array(items) => {
            out.push(TAG_ARRAY);
            encode_len(items.len() as u64, out)?;
            for item in items {
                encode_value(item, out)?;
            }
        }
        serde_json::Value::Object(map) => {
            out.push(TAG_MAP);
            encode_len(map.len() as u64, out)?;
            for (key, item) in map {
                encode_bytes(key.as_bytes(), out)?;
                encode_value(item, out)?;
            }
        }
    }
    Ok(())
}

fn encode_len(length: u64, out: &mut Vec<u8>) -> Result<()> {
    out.extend_from_slice(&length.to_le_bytes());
    Ok(())
}

fn encode_bytes(bytes: &[u8], out: &mut Vec<u8>) -> Result<()> {
    encode_len(bytes.len() as u64, out)?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn decode_value(bytes: &[u8], position: &mut usize) -> Result<serde_json::Value> {
    decode_value_at(bytes, position, 0)
}

fn decode_value_at(bytes: &[u8], position: &mut usize, depth: usize) -> Result<serde_json::Value> {
    if depth > MAX_VALUE_DEPTH {
        return Err(anyhow!("binary payload nesting is too deep"));
    }
    let take = |position: &mut usize, count: usize| -> Result<&[u8]> {
        let end = position
            .checked_add(count)
            .ok_or_else(|| anyhow!("binary payload length overflow"))?;
        if end > bytes.len() {
            return Err(anyhow!("truncated binary payload"));
        }
        let slice = &bytes[*position..end];
        *position = end;
        Ok(slice)
    };
    let read_len = |position: &mut usize| -> Result<u64> {
        let raw = take(position, 8)?;
        Ok(u64::from_le_bytes(raw.try_into().expect("eight bytes")))
    };
    let tag = take(position, 1)?[0];
    match tag {
        TAG_NULL => Ok(serde_json::Value::Null),
        TAG_FALSE => Ok(serde_json::Value::Bool(false)),
        TAG_TRUE => Ok(serde_json::Value::Bool(true)),
        TAG_I64 => {
            let raw = take(position, 8)?;
            let value = i64::from_le_bytes(raw.try_into().expect("eight bytes"));
            Ok(serde_json::Value::from(value))
        }
        TAG_U64 => {
            let raw = take(position, 8)?;
            let value = u64::from_le_bytes(raw.try_into().expect("eight bytes"));
            Ok(serde_json::Value::from(value))
        }
        TAG_F64 => {
            let raw = take(position, 8)?;
            let value = f64::from_le_bytes(raw.try_into().expect("eight bytes"));
            if !value.is_finite() {
                return Err(anyhow!("binary payload contains a non-finite float"));
            }
            Ok(serde_json::Value::from(value))
        }
        TAG_STR => {
            let length = usize::try_from(read_len(position)?)
                .map_err(|_| anyhow!("binary string length is too large"))?;
            let raw = take(position, length)?;
            let text = std::str::from_utf8(raw).context("binary string is not UTF-8")?;
            Ok(serde_json::Value::String(text.to_string()))
        }
        TAG_ARRAY => {
            let length = usize::try_from(read_len(position)?)
                .map_err(|_| anyhow!("binary array length is too large"))?;
            let mut items = Vec::with_capacity(length.min(1024));
            for _ in 0..length {
                items.push(decode_value_at(bytes, position, depth + 1)?);
            }
            Ok(serde_json::Value::Array(items))
        }
        TAG_MAP => {
            let length = usize::try_from(read_len(position)?)
                .map_err(|_| anyhow!("binary map length is too large"))?;
            let mut map = serde_json::Map::new();
            for _ in 0..length {
                let key_length = usize::try_from(read_len(position)?)
                    .map_err(|_| anyhow!("binary key length is too large"))?;
                let raw = take(position, key_length)?;
                let key = std::str::from_utf8(raw).context("binary key is not UTF-8")?;
                let value = decode_value_at(bytes, position, depth + 1)?;
                map.insert(key.to_string(), value);
            }
            Ok(serde_json::Value::Object(map))
        }
        other => Err(anyhow!("unknown binary payload tag {other}")),
    }
}

/// Decodes bytes [`encode`] wrote.
///
/// A payload whose format version is not the current one, or that does not
/// read as a package's values, is an error. Every failure is reported to the
/// caller; what a failed decode costs a run is that package being analyzed
/// from source again, never a wrong report.
pub(crate) fn decode(bytes: &[u8]) -> Result<PackageAnalysis> {
    if !bytes.starts_with(b"RUSIBIN1") {
        return Err(anyhow!("package analysis payload has an unknown header"));
    }
    let mut position = b"RUSIBIN1".len();
    let value = decode_value(bytes, &mut position)
        .context("failed to decode a package's analysis values")?;
    if position != bytes.len() {
        return Err(anyhow!("package analysis payload has trailing bytes"));
    }
    let payload: PackageAnalysisPayload =
        serde_json::from_value(value).context("failed to decode a package's analysis values")?;
    if payload.format_version != PAYLOAD_FORMAT_VERSION {
        return Err(anyhow!(
            "package analysis payload has format version {}, expected {}",
            payload.format_version,
            PAYLOAD_FORMAT_VERSION
        ));
    }
    Ok(payload.package)
}

/// One dependency package's module tree, kept from planning so the store
/// phase can write the entry after the per-file analysis pass. The macro
/// scope table builds from its own copy of the pre-passes.
pub(crate) struct StoredPackageTree {
    pub(crate) package_name: String,
    pub(crate) version: String,
    pub(crate) package_id: cargo_metadata::PackageId,
    pub(crate) files: Vec<DiscoveredFile>,
    pub(crate) prepasses: Vec<MacroFilePrepass>,
    pub(crate) notes: Vec<ModuleTreeNote>,
}

/// One package of the run that stored a value, as the loader needs it to
/// spell the stored paths the way the loading run spells its own.
///
/// A stored value's file paths are absolute (or analysis-root-relative for a
/// package under the analysis root), spelled by the run that produced the
/// value: its registry layout, its checkout, its analysis root. The key
/// covers the bytes of every file, so a hit means the loading run has the
/// same files, but possibly under different directories (another
/// `CARGO_HOME`, a CI cache restored elsewhere, a moved checkout). The
/// loader maps every stored path prefix to the loading run's prefix, so the
/// report carries the loading run's paths.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PathRoot {
    pub(crate) name: String,
    pub(crate) version: String,
    /// The cargo source string, empty for a path package.
    pub(crate) source: String,
    /// The package root as the storing run spelled it.
    pub(crate) root: String,
    /// The same root as a report display path: relative to the storing
    /// run's analysis root when the package sits under it, absolute
    /// otherwise, always with `/` separators.
    pub(crate) display_root: String,
}

/// Serializes the path roots beside a payload into the roots section bytes.
pub(crate) fn encode_roots(roots: &[PathRoot]) -> Result<Vec<u8>> {
    serde_json::to_vec(roots).context("failed to encode the stored value's path roots")
}

/// Reads the roots section bytes back.
pub(crate) fn decode_roots(bytes: &[u8]) -> Result<Vec<PathRoot>> {
    serde_json::from_slice(bytes).context("failed to decode the stored value's path roots")
}

/// Decodes a stored payload, mapping every path prefix the storing run used
/// to the loading run's spelling.
///
/// `current` maps a package identity to the roots the loading run spells.
/// A stored root whose identity is missing from the loading run, or that is
/// ambiguous there, is an error: some path in the value may name a file the
/// loading run's map does not cover, and the safe answer is a miss. When
/// every root is already spelled the way the loading run spells it, the
/// bytes are used as they are.
pub(crate) fn decode_rebased(
    bytes: &[u8],
    stored_roots: &[PathRoot],
    current: &HashMap<(String, String, String), (PathBuf, String)>,
) -> Result<PackageAnalysis> {
    let mappings = prefix_mappings(stored_roots, current)?;
    if mappings.is_empty() {
        return decode(bytes);
    }
    // The rewrite goes over the JSON tree rather than over every path field
    // of every type by hand: the path strings are exactly the strings a
    // stored root prefixes, so one pass catches each of them, including
    // fields added later. A source literal that merely starts with a stored
    // root would be rewritten too; on a run whose roots did not move the
    // pass does not happen at all.
    if !bytes.starts_with(b"RUSIBIN1") {
        return Err(anyhow!("package analysis payload has an unknown header"));
    }
    let mut position = b"RUSIBIN1".len();
    let mut payload = decode_value(bytes, &mut position)
        .context("failed to decode a package's analysis values")?;
    if position != bytes.len() {
        return Err(anyhow!("package analysis payload has trailing bytes"));
    }
    // The display path of each analyzed file, as the storing run spelled it.
    // The rebase rewrites the field, and the record ids hashed that string as
    // a component, so the ids are recomputed from the rewritten path below.
    let old_display_paths: Vec<String> = payload["package"]["analyzed_files"]
        .as_array()
        .map(|files| {
            files
                .iter()
                .map(|file| {
                    file["file"]["path"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default();
    rewrite_prefixes(&mut payload, &mappings);
    let payload: PackageAnalysisPayload =
        serde_json::from_value(payload).context("failed to decode a package's analysis values")?;
    if payload.format_version != PAYLOAD_FORMAT_VERSION {
        return Err(anyhow!(
            "package analysis payload has format version {}, expected {}",
            payload.format_version,
            PAYLOAD_FORMAT_VERSION
        ));
    }
    let mut package = payload.package;
    for (index, file) in package.analyzed_files.iter_mut().enumerate() {
        let Some(old_display) = old_display_paths.get(index) else {
            break;
        };
        recompute_path_dependent_ids(file, old_display);
    }
    Ok(package)
}

/// Recomputes the record ids whose components name the file's display path.
///
/// A record id is a digest of its components, and one component is the
/// file's absolute path for dependency files, so a value whose paths were
/// rebased carries ids of the old location. The components travel beside
/// the ids in the payload; the same digest over the new path restores what
/// a run without the cache would have computed.
fn recompute_path_dependent_ids(file: &mut crate::AnalyzedFile, old_display: &str) {
    let new_display = file.file.path.clone();
    if old_display == new_display.as_str() {
        return;
    }
    let table: HashMap<&str, &Vec<String>> = file
        .id_components
        .iter()
        .map(|(id, components)| (id.as_str(), components))
        .collect();
    let rename = |id: &str| -> Option<String> {
        let components = table.get(id)?;
        let mapped: Vec<&str> = components
            .iter()
            .map(|component| {
                if component == old_display {
                    new_display.as_str()
                } else {
                    component.as_str()
                }
            })
            .collect();
        Some(rusi_schema::stable_id(id_prefix(id)?, &mapped))
    };
    for usage in &mut file.usages {
        if let Some(id) = rename(&usage.id) {
            usage.id = id;
        }
    }
    for signal in &mut file.security_signals {
        if let Some(id) = rename(&signal.id) {
            signal.id = id;
        }
    }
    for signal in &mut file.memory_api_signals {
        if let Some(id) = rename(&signal.id) {
            signal.id = id;
        }
    }
    if let Some(crypto) = file.file.crypto.as_mut() {
        for library in &mut crypto.libraries {
            if let Some(id) = rename(&library.id) {
                library.id = id;
            }
        }
        for component in &mut crypto.components {
            if let Some(id) = rename(&component.id) {
                component.id = id;
            }
        }
        for finding in &mut crypto.findings {
            if let Some(id) = rename(&finding.id) {
                finding.id = id;
            }
        }
        for material in &mut crypto.materials {
            if let Some(id) = rename(&material.id) {
                material.id = id;
            }
        }
    }
}

/// The prefix of a `stable_id` result: everything before the trailing
/// dash and its 16 hex characters.
fn id_prefix(id: &str) -> Option<&str> {
    let split = id.len().checked_sub(17)?;
    let (prefix, suffix) = id.split_at(split);
    let suffix = suffix.strip_prefix('-')?;
    suffix
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        .then_some(prefix)
}

/// Pairs every stored root with the loading run's spelling of the same
/// package, longest prefix first so a root inside another root wins.
fn prefix_mappings(
    stored_roots: &[PathRoot],
    current: &HashMap<(String, String, String), (PathBuf, String)>,
) -> Result<Vec<(String, String)>> {
    let mut mappings = Vec::new();
    for stored in stored_roots {
        let identity = (
            stored.name.clone(),
            stored.version.clone(),
            stored.source.clone(),
        );
        let Some((root, display_root)) = current.get(&identity) else {
            return Err(anyhow!(
                "the stored value names package {} {}, which this run does not have",
                stored.name,
                stored.version
            ));
        };
        let root = root.to_string_lossy().into_owned();
        if root == stored.root && *display_root == stored.display_root {
            continue;
        }
        if stored.root != root {
            mappings.push((stored.root.clone(), root.clone()));
        }
        if stored.display_root != *display_root {
            mappings.push((stored.display_root.clone(), display_root.clone()));
        }
    }
    // A prefix that is itself prefixed by another mapping must be applied
    // first, so the longer roots rewrite before the shorter ones.
    mappings.sort_by(|(left_old, _), (right_old, _)| {
        right_old
            .len()
            .cmp(&left_old.len())
            .then(left_old.cmp(right_old))
    });
    Ok(mappings)
}

/// Rewrites every string in the JSON tree that a stored prefix names: the
/// prefix itself, or the prefix followed by a path separator.
fn rewrite_prefixes(value: &mut serde_json::Value, mappings: &[(String, String)]) {
    match value {
        serde_json::Value::String(text) => {
            if let Some(rewritten) = rewrite_one(text, mappings) {
                *text = rewritten;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                rewrite_prefixes(item, mappings);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, item) in map.iter_mut() {
                rewrite_prefixes(item, mappings);
            }
        }
        _ => {}
    }
}

fn rewrite_one(text: &str, mappings: &[(String, String)]) -> Option<String> {
    for (old, new) in mappings {
        if text.len() >= old.len() && text.starts_with(old.as_str()) {
            let rest = &text[old.len()..];
            if rest.is_empty() || rest.starts_with('/') || rest.starts_with('\\') {
                return Some(format!("{new}{rest}"));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use indexmap::IndexMap;
    use rusi_schema::{
        Declaration, Diagnostic, ExpandedFrom, FileEvidence, ImportUsage, LibraryUsage, Position,
        SecuritySignal,
    };

    use super::*;
    use crate::crate_reach::FileNames;
    use crate::import_resolution::UseRecord;
    use crate::macro_expand::{MacroDefinition, MacroRule, ModDecl, PositionedUse};
    use crate::{
        ClosureElement, FunctionRecord, LoopRegion, Operation, QualifiedTraitCall, SimpleExpr,
        SimplifiedCall, StaticInitializer, TraitDefRecord, TraitImplRecord,
    };

    /// A package whose values exercise every field of the unit: files with
    /// module paths, macro definitions with rules and scoping items, and
    /// analyzed files whose functions carry the ordered maps, operations,
    /// calls and initializers the encoding has to preserve exactly.
    fn fixture_package() -> PackageAnalysis {
        let macro_rule = MacroRule {
            matcher: "($left:expr) => ($left + 1)".to_string(),
            transcriber: "($left:expr) => ($crate::bump($left))".to_string(),
        };
        let definition = MacroDefinition {
            name: "bump".to_string(),
            module_path: vec!["util".to_string()],
            file_path: "/registry/src/util-1.0.0/src/util.rs".to_string(),
            line: 7,
            column: 8,
            exported: true,
            edition_2021: true,
            block: Some(((7, 8), (12, 0))),
            rules: vec![macro_rule],
        };
        let prepass = MacroFilePrepass {
            definitions: vec![definition],
            uses: vec![PositionedUse {
                record: UseRecord {
                    module_path: vec!["util".to_string()],
                    path: "std::collections::HashMap".to_string(),
                    alias: Some("Map".to_string()),
                    is_glob: false,
                    is_public: true,
                },
                position: (3, 4),
            }],
            mods: vec![ModDecl {
                parent: Vec::new(),
                name: "util".to_string(),
                macro_use: true,
                start: (1, 0),
                end: (20, 0),
            }],
            macro_use_extern_crates: vec!["serde".to_string()],
            extern_aliases: vec![("core".to_string(), "std".to_string())],
            recursion_limit: Some(256),
        };
        let declaration = Declaration {
            id: "dec-1".to_string(),
            name: "run".to_string(),
            qualified_name: "app::run".to_string(),
            canonical_name: "app::run".to_string(),
            kind: "function".to_string(),
            package_path: "app".to_string(),
            purl: String::new(),
            file_path: "/registry/src/app-0.1.0/src/lib.rs".to_string(),
            signature: "pub fn run()".to_string(),
            receiver: None,
            position: Position {
                filename: "/registry/src/app-0.1.0/src/lib.rs".to_string(),
                line: 10,
                column: 1,
            },
            cfg_gate: Some("feature = \"cli\"".to_string()),
            expanded_from: Some(ExpandedFrom {
                macro_path: "app::bump".to_string(),
                file_path: "/registry/src/util-1.0.0/src/util.rs".to_string(),
                line: 7,
            }),
        };
        let function = FunctionRecord {
            declaration: declaration.clone(),
            package_path: "app".to_string(),
            file_path: "/registry/src/app-0.1.0/src/lib.rs".to_string(),
            params: vec!["value".to_string()],
            param_types: vec!["String".to_string()],
            generic_params: vec!["T".to_string()],
            generic_bounds: vec![("T".to_string(), vec!["ToJson<X>".to_string()])],
            param_source_categories: BTreeMap::from([(0usize, "http".to_string())]),
            return_type: "usize".to_string(),
            operations: vec![
                Operation::AssignField {
                    target: "self".to_string(),
                    field: "sink".to_string(),
                    value: SimpleExpr::MethodCall {
                        receiver: Box::new(SimpleExpr::Var("self".to_string())),
                        method: "as_string".to_string(),
                        args: vec![SimpleExpr::Var("value".to_string())],
                        position: Position {
                            filename: String::new(),
                            line: 11,
                            column: 5,
                        },
                    },
                },
                Operation::Return(SimpleExpr::Compose(vec![
                    SimpleExpr::Literal {
                        text: "done".to_string(),
                    },
                    SimpleExpr::Unknown,
                ])),
            ],
            direct_calls: vec![SimplifiedCall {
                callee_text: "store::put".to_string(),
                position: Position {
                    filename: String::new(),
                    line: 12,
                    column: 9,
                },
                receiver_text: Some("store".to_string()),
                receiver_expr: Some(SimpleExpr::Reference {
                    expr: Box::new(SimpleExpr::Var("store".to_string())),
                    mutable: true,
                }),
                method_name: Some("put".to_string()),
                is_higher_order: false,
                closure_id: None,
                is_macro_call: false,
                is_value: false,
                qualified_trait_call: Some(QualifiedTraitCall {
                    self_type: Some("Product".to_string()),
                    trait_with_args: "ToJson<ApiCtx>".to_string(),
                    method: "to_json".to_string(),
                }),
                expanded_from: None,
                receiver_crate_type: None,
                local_targets: Default::default(),
            }],
            receiver_type: Some("Handler".to_string()),
            channel_pairs: vec![("tx".to_string(), "rx".to_string())],
            loop_regions: vec![LoopRegion { start: 1, end: 4 }],
            declared_types: BTreeMap::from([("handlers".to_string(), "Vec<Handler>".to_string())]),
            declared_type_texts: BTreeMap::from([(
                "handlers".to_string(),
                "dyn Store".to_string(),
            )]),
            declared_element_types: BTreeMap::from([(
                "handlers".to_string(),
                "Handler".to_string(),
            )]),
            loop_iterables: vec![("handler".to_string(), "self.handlers".to_string())],
            closure_element: Some(ClosureElement {
                param: "row".to_string(),
                source: SimpleExpr::Var("rows".to_string()),
                outer_types: BTreeMap::from([("rows".to_string(), "Vec<Row>".to_string())]),
            }),
            implemented_trait: None,
            has_body: true,
            runs: None,
            is_provided: false,
            values: Vec::new(),
            expanded_values: Vec::new(),
            expanded_from: None,
        };
        let analyzed = AnalyzedFile {
            crypto_consts: vec![(
                "m::BITS".to_string(),
                crate::crypto_collect::ConstInit::Value(4096),
            )],
            crypto_pending: Vec::new(),
            file: FileEvidence {
                path: "/registry/src/app-0.1.0/src/lib.rs".to_string(),
                package_name: "app".to_string(),
                package_path: "app".to_string(),
                purl: String::new(),
                imports: vec![ImportUsage::default()],
                declarations: vec![declaration],
                usages: vec![LibraryUsage {
                    id: "usage-1".to_string(),
                    kind: "call".to_string(),
                    name: "store::put".to_string(),
                    package_path: "app".to_string(),
                    purl: String::new(),
                    enclosing_declaration: Some("dec-1".to_string()),
                    position: Position {
                        filename: String::new(),
                        line: 12,
                        column: 9,
                    },
                    properties: IndexMap::from([("callee".to_string(), "put".to_string())]),
                    expanded_from: None,
                    cfg_disabled: false,
                    target_purl: String::new(),
                }],
                security_signals: vec![SecuritySignal {
                    id: "sig-1".to_string(),
                    category: "command-injection".to_string(),
                    severity: "high".to_string(),
                    confidence: "high".to_string(),
                    description: "flows into a command argument".to_string(),
                    package_path: "app".to_string(),
                    purl: String::new(),
                    file_path: "/registry/src/app-0.1.0/src/lib.rs".to_string(),
                    position: Position {
                        filename: String::new(),
                        line: 12,
                        column: 9,
                    },
                    cfg_gate: None,
                    properties: IndexMap::new(),
                    expanded_from: None,
                }],
                crypto: None,
                target_kind: None,
            },
            declarations: Vec::new(),
            usages: Vec::new(),
            imports: Vec::new(),
            security_signals: Vec::new(),
            functions: vec![function],
            trait_impl_records: vec![TraitImplRecord {
                trait_name: "ToJson".to_string(),
                impl_type: "Product".to_string(),
                method_ids: vec!["dec-2".to_string()],
                method_names: vec!["to_json".to_string()],
                is_blanket: false,
                trait_args: vec!["ApiCtx".to_string()],
                impl_generic_params: Vec::new(),
                impl_type_qualified: "app::Product".to_string(),
            }],
            trait_def_records: vec![TraitDefRecord {
                name: "ToJson".to_string(),
                non_object_safety_reasons: vec![
                    "method `map` has generic type or const parameters".to_string(),
                ],
            }],
            module_path: vec!["app".to_string()],
            crate_path: "app".to_string(),
            use_records: vec![UseRecord {
                module_path: Vec::new(),
                path: "std::collections::HashMap".to_string(),
                alias: None,
                is_glob: true,
                is_public: false,
            }],
            field_types: BTreeMap::from([
                ("Handler::sink".to_string(), "String".to_string()),
                ("Product::name".to_string(), "String".to_string()),
                ("Store::handlers".to_string(), "Vec<Handler>".to_string()),
            ]),
            field_element_types: BTreeMap::from([(
                "Store::handlers".to_string(),
                "Handler".to_string(),
            )]),
            unanalyzed_macros: BTreeSet::from(["external_macro".to_string()]),
            macro_diagnostics: vec![Diagnostic {
                kind: "macro".to_string(),
                message: "no rule matched".to_string(),
                package_path: Some("app".to_string()),
                file_path: Some("/registry/src/app-0.1.0/src/lib.rs".to_string()),
                position: Some(Position {
                    filename: String::new(),
                    line: 20,
                    column: 1,
                }),
            }],
            hygiene_renamed: true,
            model: Default::default(),
            expansions: Default::default(),
            crate_uses: Default::default(),
            crate_names: FileNames {
                items: BTreeSet::from(["util::".to_string(), "util".to_string()]),
                bodies: BTreeMap::from([(
                    "10:8".to_string(),
                    BTreeSet::from(["util::".to_string()]),
                )]),
                extern_crates: vec![("u".to_string(), "util".to_string())],
                provided_methods: BTreeSet::from([("ToJson".to_string(), "map".to_string())]),
            },
            macro_expansion_work: 4321,
            static_initializers: vec![StaticInitializer {
                name: "TOKEN".to_string(),
                value: SimpleExpr::Call {
                    callee: "LazyLock::new".to_string(),
                    args: Vec::new(),
                    position: Position {
                        filename: String::new(),
                        line: 2,
                        column: 10,
                    },
                },
                position: Position {
                    filename: String::new(),
                    line: 2,
                    column: 1,
                },
                package_path: "app".to_string(),
            }],
            static_names: vec!["TOKEN".to_string()],
            global_writes: vec![("dec-1".to_string(), "TOKEN".to_string())],
            id_components: Vec::new(),
            unsafe_impl_facts: Vec::new(),
            api_facts: Default::default(),
            memory_api_signals: Vec::new(),
        };
        PackageAnalysis {
            files: vec![DiscoveredFile {
                path: "/registry/src/app-0.1.0/src/lib.rs".into(),
                module_path: Vec::new(),
                target_name: "app".to_string(),
                target_kind: "lib".to_string(),
                orphan: false,
                reached_kind: None,
                cfg_disabled: false,
            }],
            prepasses: vec![prepass],
            notes: vec![ModuleTreeNote {
                message: "could not resolve `mod missing;`".to_string(),
                file_path: Some("/registry/src/app-0.1.0/src/lib.rs".into()),
            }],
            analyzed_files: vec![analyzed],
        }
    }

    #[test]
    fn encoding_is_deterministic() {
        let package = fixture_package();
        let first = encode(&package).expect("encode");
        let second = encode(&package).expect("encode");
        assert_eq!(first, second);
    }

    #[test]
    fn decode_round_trips_to_the_same_value_and_bytes() {
        let package = fixture_package();
        let bytes = encode(&package).expect("encode");
        let decoded = decode(&bytes).expect("decode");
        assert_eq!(decoded, package);
        let reencoded = encode(&decoded).expect("re-encode");
        assert_eq!(reencoded, bytes);
    }

    #[test]
    fn a_payload_of_another_format_version_is_an_error() {
        let package = fixture_package();
        let bytes = encode(&package).expect("encode");
        let mut position = b"RUSIBIN1".len();
        let mut value = decode_value(&bytes, &mut position).expect("binary value");
        value["format_version"] = serde_json::Value::from(PAYLOAD_FORMAT_VERSION + 1);
        let mut corrupted = b"RUSIBIN1".to_vec();
        encode_value(&value, &mut corrupted).expect("encode binary");
        assert!(decode(&corrupted).is_err());
    }

    #[test]
    fn truncated_payload_is_an_error() {
        let package = fixture_package();
        let bytes = encode(&package).expect("encode");
        assert!(decode(&bytes[..bytes.len() / 2]).is_err());
    }

    #[test]
    fn deeply_nested_and_non_finite_payloads_are_errors() {
        let mut nested = b"RUSIBIN1".to_vec();
        for _ in 0..(MAX_VALUE_DEPTH + 8) {
            nested.push(TAG_ARRAY);
            nested.extend_from_slice(&1u64.to_le_bytes());
        }
        nested.push(TAG_NULL);
        assert!(decode(&nested).is_err());

        let mut nan = vec![TAG_F64];
        nan.extend_from_slice(&f64::NAN.to_le_bytes());
        let mut position = 0;
        assert!(decode_value(&nan, &mut position).is_err());
    }
}
