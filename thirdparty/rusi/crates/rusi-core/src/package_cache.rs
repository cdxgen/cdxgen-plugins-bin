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

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::AnalyzedFile;
use crate::macro_expand::MacroFilePrepass;
use crate::module_tree::{DiscoveredFile, ModuleTreeNote};

/// Version of the payload format [`encode`] writes and [`decode`] reads.
///
/// It lives inside the encoded value, so a reader can tell what a payload is
/// before it looks at anything else. A value whose version is not this one is
/// an error, which a cache treats as a miss rather than as a failed run.
pub(crate) const PAYLOAD_FORMAT_VERSION: u32 = 1;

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

/// Encodes one package's values.
///
/// The bytes depend only on the values: the map fields of the unit are
/// ordered types, and everything else encodes in field order, so the same
/// package encodes to the same bytes on every run and with any thread count.
/// The fields that hold paths are encoded with the paths as the producing run
/// spelled them; whether a cache key covers them or a loader rewrites them is
/// a decision for the deliverables that add those.
pub(crate) fn encode(package: &PackageAnalysis) -> Result<Vec<u8>> {
    let payload = PackageAnalysisRef {
        format_version: PAYLOAD_FORMAT_VERSION,
        package,
    };
    serde_json::to_vec(&payload).context("failed to encode a package's analysis values")
}

/// Decodes bytes [`encode`] wrote.
///
/// A payload whose format version is not the current one, or that does not
/// read as a package's values, is an error. Every failure is reported to the
/// caller; what a failed decode costs a run is that package being analyzed
/// from source again, never a wrong report.
pub(crate) fn decode(bytes: &[u8]) -> Result<PackageAnalysis> {
    let payload: PackageAnalysisPayload =
        serde_json::from_slice(bytes).context("failed to decode a package's analysis values")?;
    if payload.format_version != PAYLOAD_FORMAT_VERSION {
        return Err(anyhow!(
            "package analysis payload has format version {}, expected {}",
            payload.format_version,
            PAYLOAD_FORMAT_VERSION
        ));
    }
    Ok(payload.package)
}

/// The encoding measurement harness: the candidate payload encodings, and
/// the per-package measurements the comparison table is built from.
///
/// This exists for the measurement only, behind the `package-cache-eval`
/// feature, and nothing in the shipped binary compiles it. The harness runs
/// the `--deps` path over a corpus project with `RUSI_EVAL_ENCODINGS_OUT`
/// set to a JSONL file; every dependency package's values are then encoded
/// and decoded with each candidate and one record per package is appended
/// to the file. `scripts/eval/encoding_comparison.py` drives it over a
/// corpus tier and aggregates the records.
///
/// The candidates are `serde_json` plain and `serde_json` compressed with
/// zstd. A compact binary encoding was measured too and rejected with cause:
/// the schema types the unit holds (FileEvidence, Declaration, LibraryUsage,
/// SecuritySignal) carry `#[serde(default, skip_serializing_if)]` attributes
/// for the report JSON, and a serializer that does not describe itself reads
/// a skipped field as the bytes of the next one, so `postcard` decoding
/// fails with `DeserializeBadOption` on the first package that has an empty
/// per-file evidence vector. Covering them would take a mirror type per
/// schema type, held in step with the schema forever, for an encoding whose
/// compression is already available one wrapper away in zstd.
#[cfg(feature = "package-cache-eval")]
pub(crate) mod eval {
    use std::path::Path;
    use std::time::Instant;

    use serde::Serialize;

    use super::{PackageAnalysis, PackageAnalysisPayload, PackageAnalysisRef};

    /// One candidate's encode and decode times and the bytes it produced.
    #[derive(Debug, Serialize)]
    pub(crate) struct EncodingMeasurement {
        crate_name: String,
        files: usize,
        analyzed_files: usize,
        json_bytes: usize,
        zstd_bytes: usize,
        json_encode_ns: u128,
        zstd_encode_ns: u128,
        json_decode_ns: u128,
        zstd_decode_ns: u128,
    }

    /// Encodes and decodes one package's values with every candidate.
    ///
    /// Each stage is timed alone: the JSON encode, the compression, the
    /// decompression and the JSON parse. The zstd totals the comparison
    /// table reports are the stages either side of them added back, because
    /// a compressed payload costs the JSON encode plus the compression, and
    /// returns the values for the decompression plus the JSON parse.
    pub(crate) fn measure(
        crate_name: &str,
        package: &PackageAnalysis,
    ) -> anyhow::Result<EncodingMeasurement> {
        let files = package.files.len();
        let analyzed_files = package.analyzed_files.len();

        let start = Instant::now();
        let json = serde_json::to_vec(&PackageAnalysisRef {
            format_version: super::PAYLOAD_FORMAT_VERSION,
            package,
        })?;
        let json_encode_ns = start.elapsed().as_nanos();

        let start = Instant::now();
        let compressed = zstd::encode_all(&json[..], 3)?;
        let compress_ns = start.elapsed().as_nanos();

        let start = Instant::now();
        let uncompressed = zstd::decode_all(&compressed[..])?;
        let decompress_ns = start.elapsed().as_nanos();

        let start = Instant::now();
        let payload: PackageAnalysisPayload = serde_json::from_slice(&json)?;
        let json_decode_ns = start.elapsed().as_nanos();
        if payload.format_version != super::PAYLOAD_FORMAT_VERSION {
            anyhow::bail!("json payload of version {}", payload.format_version);
        }

        if uncompressed != json {
            anyhow::bail!("zstd round trip of `{crate_name}` changed the payload");
        }
        Ok(EncodingMeasurement {
            crate_name: crate_name.to_string(),
            files,
            analyzed_files,
            json_bytes: json.len(),
            zstd_bytes: compressed.len(),
            json_encode_ns,
            zstd_encode_ns: json_encode_ns + compress_ns,
            json_decode_ns,
            zstd_decode_ns: decompress_ns + json_decode_ns,
        })
    }

    /// Appends one measurement to the JSONL file the harness collects.
    pub(crate) fn append_record(path: &Path, record: &EncodingMeasurement) -> anyhow::Result<()> {
        use std::io::Write;

        let line = serde_json::to_string(record)?;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        writeln!(file, "{line}")?;
        Ok(())
    }
}

/// The harness entry point behind the `package-cache-eval` feature. Run over
/// one corpus project at a time:
///
/// ```text
/// RUSI_EVAL_ENCODINGS_PROJECT=<project dir> /// RUSI_EVAL_ENCODINGS_OUT=<records.jsonl> /// cargo test -p rusi-core --features package-cache-eval ///     -- --ignored measure_package_encodings
/// ```
///
/// The test runs the full `--deps` analysis of the project; the hook in the
/// `--deps` path appends one measurement record per dependency package to
/// the output file. `scripts/eval/encoding_comparison.py` loops over a
/// corpus tier and aggregates the records against the production phase
/// times a `--stats-json` run of the same project carries.
#[cfg(all(test, feature = "package-cache-eval"))]
mod eval_tests {
    use crate::AnalyzeOptionsInput;

    #[test]
    #[ignore]
    fn measure_package_encodings() {
        let project = std::env::var("RUSI_EVAL_ENCODINGS_PROJECT")
            .expect("set RUSI_EVAL_ENCODINGS_PROJECT to a project directory");
        let out = std::env::var("RUSI_EVAL_ENCODINGS_OUT")
            .expect("set RUSI_EVAL_ENCODINGS_OUT to a JSONL file");
        // The analysis reads the output path once per run; the variable is
        // set before the run starts, on this thread.
        unsafe { std::env::set_var("RUSI_EVAL_ENCODINGS_OUT", &out) };
        let options = AnalyzeOptionsInput {
            dir: project.into(),
            include_dependencies: true,
            ..AnalyzeOptionsInput::default()
        };
        crate::analyze(options).expect("analysis of the project");
    }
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
    use crate::import_resolution::UseRecord;
    use crate::macro_expand::{MacroDefinition, MacroRule, ModDecl, PositionedUse};
    use crate::{
        FunctionRecord, LoopRegion, Operation, QualifiedTraitCall, SimpleExpr, SimplifiedCall,
        StaticInitializer, TraitDefRecord, TraitImplRecord,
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
                qualified_trait_call: Some(QualifiedTraitCall {
                    self_type: Some("Product".to_string()),
                    trait_with_args: "ToJson<ApiCtx>".to_string(),
                    method: "to_json".to_string(),
                }),
                expanded_from: None,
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
            has_body: true,
            expanded_from: None,
        };
        let analyzed = AnalyzedFile {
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
        };
        PackageAnalysis {
            files: vec![DiscoveredFile {
                path: "/registry/src/app-0.1.0/src/lib.rs".into(),
                module_path: Vec::new(),
                target_name: "app".to_string(),
                target_kind: "lib".to_string(),
                orphan: false,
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
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        value["format_version"] = serde_json::Value::from(PAYLOAD_FORMAT_VERSION + 1);
        let corrupted = serde_json::to_vec(&value).expect("serialize");
        assert!(decode(&corrupted).is_err());
    }

    #[test]
    fn truncated_payload_is_an_error() {
        let package = fixture_package();
        let bytes = encode(&package).expect("encode");
        assert!(decode(&bytes[..bytes.len() / 2]).is_err());
    }
}
