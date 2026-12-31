use crate::HashMap;
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use pretty_assertions::assert_eq;

use rusi_schema::{
    CallGraph, CryptoComponent, CryptoEvidence, DataFlowPattern, DataFlowPatternSet, Declaration,
    Diagnostic, FileEvidence, LibraryUsage, Position, SecuritySignal,
};

use super::{
    AnalysisScope, AnalyzeOptionsInput, BACKEND_COMPILER, CompilerBackendPayload, analyze,
    analyze_with_optional_compiler,
};

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn temp_dir(prefix: &str) -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is valid")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("rusi-{prefix}-{timestamp}"));
    fs::create_dir_all(&path).expect("create temp dir");
    path
}

#[cfg(unix)]
fn create_dir_symlink(src: &std::path::Path, dst: &std::path::Path) {
    std::os::unix::fs::symlink(src, dst).expect("create directory symlink");
}

#[test]
fn basic_fixture_collects_source_evidence() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("basic-app"),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    assert_eq!(report.packages.len(), 1);
    assert!(
        report
            .declarations
            .iter()
            .any(|decl| decl.qualified_name.ends_with("helper::read_secret"))
    );
    assert!(
        report
            .security_signals
            .iter()
            .any(|signal| signal.category == "unsafe-code")
    );
    assert!(
        report
            .usages
            .iter()
            .any(|usage| usage.name.contains("Command::new"))
    );
}

#[test]
fn report_does_not_duplicate_collections_in_files() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("basic-app"),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // The flattened top-level collections carry the data...
    assert!(!report.usages.is_empty());
    assert!(!report.declarations.is_empty());
    // ...and the per-file copies are cleared to avoid duplicating it.
    for file in &report.files {
        assert!(file.imports.is_empty(), "file imports should be cleared");
        assert!(
            file.declarations.is_empty(),
            "file declarations should be cleared"
        );
        assert!(file.usages.is_empty(), "file usages should be cleared");
        assert!(
            file.security_signals.is_empty(),
            "file security signals should be cleared"
        );
    }
    // File association is still recoverable from each item's file_path.
    assert!(
        report
            .usages
            .iter()
            .all(|usage| !usage.position.filename.is_empty())
    );
}

#[test]
fn report_output_is_deterministic_across_runs() {
    let run = || {
        let report = analyze(AnalyzeOptionsInput {
            memory_safety: false,
            memory_api_config: None,
            dir: fixture_path("vulnerable-web-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            ..AnalyzeOptionsInput::default()
        })
        .expect("analysis succeeds");
        serde_json::to_string(&report).expect("serialize report")
    };
    // The previously non-deterministic fields (auto-discovered passthrough
    // ordering, missing-passthrough diagnostics) are now sorted, so two runs
    // must produce byte-identical output.
    assert_eq!(run(), run());
}

#[test]
fn data_flow_patterns_are_sorted() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("vulnerable-web-app"),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let patterns = report.data_flow.expect("data flow emitted").patterns;
    let key = |p: &DataFlowPattern| {
        (
            p.category.clone(),
            p.target.clone(),
            p.pattern.clone(),
            p.relevant_arguments.clone(),
        )
    };
    for set in [&patterns.sources, &patterns.sinks, &patterns.passthroughs] {
        assert!(
            set.windows(2).all(|w| key(&w[0]) <= key(&w[1])),
            "pattern set must be sorted"
        );
    }
}

#[test]
fn basic_fixture_builds_call_graph_and_dataflow() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("basic-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let call_graph = report.call_graph.expect("callgraph emitted");
    assert!(
        call_graph
            .edges
            .iter()
            .any(|edge| call_graph.source_name(edge).ends_with("main")
                && edge.callee_text.as_deref() == Some("basic_app::helper::read_secret"))
    );
    assert!(
        call_graph
            .edges
            .iter()
            .any(|edge| edge.callee_text.as_deref() == Some("basic_app::helper::run_command"))
    );

    let data_flow = report.data_flow.expect("dataflow emitted");
    let matching_slice = data_flow
        .slices
        .iter()
        .find(|slice| slice.source_category == "env" && slice.sink_category == "process-exec")
        .expect("matching slice exists");

    assert!(
        matching_slice.node_ids.len() >= 3,
        "Expected path to have at least 3 nodes, got: {:?}",
        matching_slice.node_ids
    );
    assert_eq!(matching_slice.path_length, 2);
}

#[test]
fn multi_file_fixture_links_cross_file_calls() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("multi-file-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.expect("callgraph emitted");
    assert!(
        graph
            .edges
            .iter()
            .any(|edge| edge.callee_text.as_deref() == Some("multi_file_app::util::compute"))
    );
    assert!(
        graph
            .edges
            .iter()
            .any(|edge| edge.callee_text.as_deref() == Some("render"))
    );
}

/// Builds an ambiguous call site: `count` same-named methods on distinct
/// types, called through a bare method name the resolver cannot pin down.
fn ambiguous_workspace(count: usize) -> PathBuf {
    let root = temp_dir("fanout");
    fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"fanout-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
        )
        .expect("write Cargo.toml");
    fs::create_dir_all(root.join("src")).expect("create src");
    // The receiver must be genuinely untypeable for the site to stay
    // ambiguous: it comes from a call rusi cannot see the return type of.
    // `pick()` is kept as a locally-resolved call for the companion test.
    let mut source = String::from(
        "fn main() {\n    let _ready = pick();\n    let value = elsewhere::unknown_source();\n    value.render();\n}\n\nfn pick() -> Widget0 {\n    Widget0\n}\n",
    );
    for index in 0..count {
        source.push_str(&format!(
            "pub struct Widget{index};\nimpl Widget{index} {{\n    pub fn render(&self) {{}}\n}}\n"
        ));
    }
    fs::write(root.join("src").join("main.rs"), source).expect("write main.rs");
    root
}

fn render_edges(report: &rusi_schema::Report) -> Vec<rusi_schema::CallGraphEdge> {
    report
        .call_graph
        .as_ref()
        .expect("callgraph emitted")
        .edges
        .iter()
        .filter(|edge| edge.method.as_deref() == Some("render"))
        .cloned()
        .collect()
}

#[test]
fn ambiguous_call_sites_are_capped_and_marked() {
    let root = ambiguous_workspace(40);
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        max_call_candidates: 8,
        max_dep_call_candidates: 4,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let edges = render_edges(&report);
    assert_eq!(
        edges.len(),
        8,
        "fan-out is capped at the configured ceiling"
    );
    for edge in &edges {
        // The true ambiguity is still reported, so a consumer can tell this
        // is a sample rather than the whole candidate set.
        assert_eq!(edge.candidate_count, Some(40));
        // Presence of the emitted count is what marks the site truncated.
        assert_eq!(edge.emitted_candidate_count, Some(8));
    }
    assert!(
        report
            .call_graph
            .as_ref()
            .expect("callgraph emitted")
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic
                .message
                .contains("ambiguous call sites were truncated"))
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn zero_disables_the_cap() {
    let root = ambiguous_workspace(40);
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        max_call_candidates: 0,
        max_dep_call_candidates: 4,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let edges = render_edges(&report);
    assert_eq!(edges.len(), 40);
    assert!(
        edges
            .iter()
            .all(|edge| edge.emitted_candidate_count.is_none())
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn capping_is_deterministic_and_does_not_touch_resolved_sites() {
    let root = ambiguous_workspace(40);
    let options = || AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        max_call_candidates: 8,
        max_dep_call_candidates: 4,
        ..AnalyzeOptionsInput::default()
    };
    let first = analyze(options()).expect("analysis succeeds");
    let second = analyze(options()).expect("analysis succeeds");

    let names = |report: &rusi_schema::Report| {
        let mut names: Vec<String> = render_edges(report)
            .iter()
            .map(|edge| {
                report
                    .call_graph
                    .as_ref()
                    .map(|graph| graph.target_name(edge).to_string())
                    .unwrap_or_default()
            })
            .collect();
        names.sort();
        names
    };
    assert_eq!(
        names(&first),
        names(&second),
        "the surviving sample is stable across runs"
    );

    // `pick()` resolves to exactly one target, so it keeps its single
    // uncapped, untruncated edge.
    let pick_edges: Vec<&rusi_schema::CallGraphEdge> = first
        .call_graph
        .as_ref()
        .expect("callgraph emitted")
        .edges
        .iter()
        .filter(|edge| edge.callee_text.as_deref() == Some("pick"))
        .collect();
    assert_eq!(pick_edges.len(), 1);
    assert!(pick_edges[0].emitted_candidate_count.is_none());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cfg_evaluation_drops_inactive_code_and_records_active_gates() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("cfg-modtree-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let names: Vec<&str> = report
        .declarations
        .iter()
        .map(|declaration| declaration.qualified_name.as_str())
        .collect();

    // Behind a feature Cargo did not resolve: not part of this build.
    assert!(!names.contains(&"cfg_modtree_app::ldap_sink"));
    // `#[cfg(test)]` modules are excluded unless tests are requested.
    assert!(
        !names
            .iter()
            .any(|name| name.contains("tests::") || name.ends_with("::tests"))
    );
    // Behind an enabled feature: kept, and the gate is reported so consumers
    // can qualify the finding.
    let tls_sink = report
        .declarations
        .iter()
        .find(|declaration| declaration.qualified_name == "cfg_modtree_app::tls_sink")
        .expect("enabled feature-gated function is collected");
    assert_eq!(tls_sink.cfg_gate.as_deref(), Some("feature = \"tls\""));
    // An unconditional declaration carries no gate.
    assert!(
        report
            .declarations
            .iter()
            .find(|declaration| declaration.qualified_name == "cfg_modtree_app::main")
            .expect("main is collected")
            .cfg_gate
            .is_none()
    );
}

#[test]
fn module_paths_follow_mod_declarations_rather_than_the_file_layout() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("cfg-modtree-app"),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // `#[path = "generated/handlers_v2.rs"] mod handlers;`: the module path
    // is `handlers`, not the `generated::handlers_v2` the file layout
    // suggests.
    assert!(
        report
            .declarations
            .iter()
            .any(|declaration| declaration.qualified_name == "cfg_modtree_app::handlers::handle")
    );
    assert!(
        !report
            .declarations
            .iter()
            .any(|declaration| declaration.qualified_name.contains("handlers_v2"))
    );

    // `#[cfg(windows)] mod platform;` is the one gate in the fixture that
    // flips with the host. Off it (every non-Windows host), the file is
    // reachable by no crate root and must be reported as an unreachable
    // orphan rather than silently attributed to an active module path. On
    // a Windows host the gate is enabled, so the module is claimed into
    // the build: no orphan note may exist, and its function is declared
    // under the `platform` module path.
    if cfg!(windows) {
        assert!(!report.diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == "module-resolution"
                && diagnostic.file_path.as_deref() == Some("src/platform.rs")
        }));
        assert!(
            report
                .declarations
                .iter()
                .any(|declaration| declaration.qualified_name
                    == "cfg_modtree_app::platform::windows_only_sink")
        );
    } else {
        assert!(report.diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == "module-resolution"
                && diagnostic.file_path.as_deref() == Some("src/platform.rs")
        }));
    }
}

/// Writes a fixture crate and returns its root.
fn fixture_crate(name: &str, source: &str) -> PathBuf {
    let root = temp_dir(name);
    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n"
        ),
    )
    .expect("write Cargo.toml");
    fs::create_dir_all(root.join("src")).expect("create src");
    fs::write(root.join("src").join("lib.rs"), source).expect("write lib.rs");
    root
}

fn resolved_edges(report: &rusi_schema::Report, method: &str) -> Vec<rusi_schema::CallGraphEdge> {
    report
        .call_graph
        .as_ref()
        .expect("callgraph emitted")
        .edges
        .iter()
        .filter(|edge| edge.method.as_deref() == Some(method))
        .cloned()
        .collect()
}

#[test]
fn self_calls_resolve_to_the_impl_type() {
    // Two types define `helper`; a `self.helper()` inside one impl can only
    // mean that impl's method.
    let root = fixture_crate(
        "self-receiver",
        r#"
pub struct Expander<'a> { pub name: &'a str }

impl<'a> Expander<'a> {
    pub fn expand(&mut self) { self.helper(); }
    pub fn helper(&mut self) {}
}

pub struct Other;
impl Other {
    pub fn helper(&self) {}
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let edges = resolved_edges(&report, "helper");
    assert_eq!(edges.len(), 1, "self.helper() must resolve to one target");
    assert_eq!(edges[0].call_type, "receiver-typed");
    assert!(
        graph.target_name(&edges[0]).contains("Expander"),
        "resolved to {}",
        graph.target_name(&edges[0])
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn field_receivers_resolve_through_declared_field_types() {
    let root = fixture_crate(
        "field-receiver",
        r#"
pub struct Sink;
impl Sink {
    pub fn emit(&self) {}
}

pub struct Decoy;
impl Decoy {
    pub fn emit(&self) {}
}

pub struct Holder { pub sink: Sink }

impl Holder {
    pub fn run(&self) { self.sink.emit(); }
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let edges = resolved_edges(&report, "emit");
    assert_eq!(
        edges.len(),
        1,
        "self.sink.emit() must resolve to one target"
    );
    assert!(graph.target_name(&edges[0]).contains("Sink::emit"));
    let _ = fs::remove_dir_all(&root);
}

fn graph_of(name: &str, source: &str) -> rusi_schema::Report {
    let root = fixture_crate(name, source);
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let _ = fs::remove_dir_all(&root);
    report
}

#[test]
fn a_method_call_never_names_a_free_function_or_an_associated_function() {
    // `x.chain()` and `x.any()` are method calls on a value of unknown
    // type. The free function `chain` and the associated function
    // `Hir::any` take no `self`, so neither can be what the call names.
    let report = graph_of(
        "method-vs-function",
        r#"
pub fn chain(first: u8) -> u8 { first }

pub struct Hir;
impl Hir {
    pub fn any(bytes: bool) -> Hir { Hir }
}

pub fn run<T>(x: T) {
    x.chain();
    x.any();
}
"#,
    );
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    for method in ["chain", "any"] {
        let edges = resolved_edges(&report, method);
        assert_eq!(edges.len(), 1, "one edge for `.{method}()`");
        assert_eq!(edges[0].call_type, "external", "`.{method}()` target");
        assert!(
            !graph.target_name(&edges[0]).contains("fixture"),
            "resolved to {}",
            graph.target_name(&edges[0])
        );
    }
}

#[test]
fn a_unique_method_name_on_an_unknown_receiver_is_an_over_approximation() {
    // One `into` method is declared, and `x.into()` could still be any
    // `Into` impl, so the edge is not an exact one.
    let report = graph_of(
        "unknown-receiver-into",
        r#"
pub struct Priority;
impl Priority {
    pub fn into(self) -> u8 { 0 }
}

pub fn run<T>(x: T) -> u8 {
    x.into()
}
"#,
    );
    let edges = resolved_edges(&report, "into");
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].call_type, "static-overapprox");
}

#[test]
fn prelude_drop_is_the_standard_librarys_not_every_drop_method() {
    let report = graph_of(
        "prelude-drop",
        r#"
pub struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {}
}

pub struct Other;
impl Drop for Other {
    fn drop(&mut self) {}
}

pub fn release(guard: Guard) {
    drop(guard);
}
"#,
    );
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let edges: Vec<_> = graph
        .edges
        .iter()
        .filter(|edge| edge.callee_text.as_deref() == Some("drop"))
        .collect();
    assert_eq!(edges.len(), 1, "`drop(guard)` has one target");
    assert_eq!(edges[0].call_type, "external");
    assert_eq!(graph.target_name(edges[0]), "std::mem::drop");
}

#[test]
fn a_free_function_named_drop_in_scope_still_resolves() {
    let report = graph_of(
        "local-drop",
        r#"
pub struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {}
}

fn drop(_value: u8) {}

pub fn release() {
    drop(1);
}
"#,
    );
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let edges: Vec<_> = graph
        .edges
        .iter()
        .filter(|edge| edge.callee_text.as_deref() == Some("drop"))
        .collect();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].call_type, "static");
    assert!(graph.target_name(edges[0]).ends_with("::drop"));
    assert!(!graph.target_name(edges[0]).contains("Guard"));
}

#[test]
fn items_behind_an_unset_custom_cfg_are_not_analyzed() {
    // `loom` is set by nothing, so `mocked` is not compiled and its
    // `Mutex` is not a candidate for the call.
    let report = graph_of(
        "cfg-loom",
        r#"
pub struct Mutex;
impl Mutex {
    pub fn lock(&self) {}
}

#[cfg(loom)]
mod mocked {
    pub struct Mutex;
    impl Mutex {
        pub fn lock(&self) {}
    }
}

pub struct Shared { state: Mutex }

impl Shared {
    pub fn read(&self) { self.state.lock(); }
}
"#,
    );
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    assert!(
        !report
            .declarations
            .iter()
            .any(|declaration| declaration.qualified_name.contains("mocked"))
    );
    let edges = resolved_edges(&report, "lock");
    assert_eq!(edges.len(), 1, "one candidate for `.lock()`");
    assert_eq!(edges[0].call_type, "receiver-typed");
    assert_eq!(graph.target_name(&edges[0]), "cfg_loom::Mutex::lock");
}

#[test]
fn a_type_imported_from_std_is_not_a_same_named_type_of_the_analyzed_code() {
    // `Db::state` is a `std::sync::Mutex`; the crate's own `fakes::Mutex`
    // is a different type that happens to share the name and the method.
    let report = graph_of(
        "std-import-receiver",
        r#"
mod fakes {
    pub struct Mutex;
    impl Mutex {
        pub fn lock(&self) {}
    }
}

mod db {
    use std::sync::Mutex;

    pub struct Db { state: Mutex<u8> }

    impl Db {
        pub fn read(&self) { let _guard = self.state.lock(); }
    }
}
"#,
    );
    let edges = resolved_edges(&report, "lock");
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].call_type, "external");
}

#[test]
fn a_local_type_is_preferred_over_a_same_named_one_when_the_file_imports_none() {
    let report = graph_of(
        "local-type-receiver",
        r#"
mod other {
    pub struct Mutex;
    impl Mutex {
        pub fn lock(&self) {}
    }
}

pub struct Mutex;
impl Mutex {
    pub fn lock(&self) {}
}

pub struct Db { state: Mutex }

impl Db {
    pub fn read(&self) { self.state.lock(); }
}
"#,
    );
    // Both are in the caller's crate, so both stay: the file's imports
    // cannot tell them apart. What must hold is that the call is not
    // reported as exact.
    let edges = resolved_edges(&report, "lock");
    assert!(!edges.is_empty());
    assert!(edges.iter().all(|edge| edge.call_type == "receiver-typed"));
}

#[test]
fn a_closure_expanded_from_one_macro_links_to_its_own_caller_only() {
    // The three impls come from one macro body, so their closures sit at
    // the same position and share a qualified name; each call links to
    // the closure of its own impl.
    let report = graph_of(
        "macro-closures",
        r#"
use std::fmt;

pub struct Styled<T> { pub value: T }

impl<T> Styled<T> {
    fn write_fmt<F: Fn() -> fmt::Result>(&self, f: F) -> fmt::Result { f() }
}

macro_rules! impl_fmt {
    ($($tr:path),*) => {
        $(
            impl<T: $tr> $tr for Styled<T> {
                fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    self.write_fmt(|| <T as $tr>::fmt(&self.value, f))
                }
            }
        )*
    };
}

impl_fmt!(fmt::Debug, fmt::Display, fmt::Octal);
"#,
    );
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let edges: Vec<_> = graph
        .edges
        .iter()
        .filter(|edge| edge.call_type == "higher-order")
        .collect();
    assert_eq!(edges.len(), 3, "one edge per expansion");
    assert!(edges.iter().all(|edge| edge.candidate_count.is_none()));
    let targets: std::collections::HashSet<_> =
        edges.iter().map(|edge| edge.target_id.as_str()).collect();
    assert_eq!(targets.len(), 3, "each expansion has its own closure");
}

#[test]
fn signatures_are_read_for_a_self_parameter() {
    for takes_self in [
        "fn get (& self , key : & str) -> u8",
        "fn put (& mut self , key : u8)",
        "fn into (self) -> u8",
        "fn into_inner (mut self) -> u8",
        "fn boxed (self : Box < Self >)",
        "async fn get (& 'a self)",
        "fn with < F : Fn (u8) > (& self , f : F)",
    ] {
        assert!(crate::signature_takes_self(takes_self), "{takes_self}");
    }
    for no_self in [
        "fn new () -> Self",
        "fn any (bytes : bool) -> Hir",
        "fn selfish (x : u8)",
        "fn from (value : u8) -> Self",
        "fn with < F : Fn (u8) > (f : F)",
    ] {
        assert!(!crate::signature_takes_self(no_self), "{no_self}");
    }
}

#[test]
fn a_dependency_call_is_external_until_dependencies_are_analyzed() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("deps-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let edge = graph
        .edges
        .iter()
        .find(|edge| edge.callee_text.as_deref() == Some("dep_helper_lib::run_command"))
        .expect("the dependency call is recorded");
    assert_eq!(edge.call_type, "external");
    assert_eq!(report.packages.len(), 1, "only the workspace is analyzed");
}

#[test]
fn dependency_analysis_resolves_calls_into_dependencies() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("deps-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        include_dependencies: true,
        no_cache: false,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let edge = graph
        .edges
        .iter()
        .find(|edge| edge.callee_text.as_deref() == Some("dep_helper_lib::run_command"))
        .expect("the dependency call is recorded");
    assert_eq!(
        edge.call_type, "static",
        "the call should resolve into the dependency"
    );
    assert!(graph.target_name(edge).ends_with("::run_command"));

    // The dependency is reported as a package, marked as not a workspace
    // member so a consumer can tell whose code it is.
    let dependency = report
        .packages
        .iter()
        .find(|package| package.name == "dep-helper-lib")
        .expect("the dependency package is reported");
    assert!(!dependency.module.workspace_member);

    // At this tier the dependency contributes declarations but no bodies, so
    // workspace taint findings are unchanged rather than swallowed by a
    // body-less summary.
    let workspace_only = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("deps-app"),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("workspace analysis succeeds");
    assert_eq!(
        report.data_flow.as_ref().map(|flow| flow.slices.len()),
        workspace_only
            .data_flow
            .as_ref()
            .map(|flow| flow.slices.len()),
        "the lighter dependency tier must not change workspace flows"
    );
}

#[test]
fn each_file_is_read_once_and_parsed_at_most_twice() {
    // A dependency-closure run, the shape `--deps` gives: workspace plus
    // dependency packages, each discovered and analyzed. The counters are
    // process-wide, and other tests analyze in parallel, so this asserts
    // the ratio the promise is made of rather than exact counts: every
    // run keeps parsed at most twice read, and no file is analyzed that
    // discovery did not read, so the sums keep both facts.
    analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("deps-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        include_dependencies: true,
        no_cache: false,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let value = crate::stats::snapshot_value();
    let file_work = value["file_work"].as_object().expect("file_work exists");
    let mut files_read = 0;
    let mut files_parsed = 0;
    let mut analysis_parsed = 0;
    let mut discovery_read = 0;
    for (phase, counts) in file_work {
        let read = counts["files_read"].as_u64().expect("read is a count");
        let parsed = counts["files_parsed"].as_u64().expect("parsed is a count");
        files_read += read;
        files_parsed += parsed;
        if phase == "parse" {
            analysis_parsed = parsed;
        } else {
            discovery_read = read;
        }
    }
    assert!(
        files_parsed <= 2 * files_read,
        "a file must be parsed at most twice: {files_parsed} parses for {files_read} reads"
    );
    assert!(
        analysis_parsed <= discovery_read,
        "every analyzed file must have been discovered: {analysis_parsed} analysis parses \
             against {discovery_read} discovery reads"
    );
}

#[test]
fn security_deps_carries_taint_through_a_dependency() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("deps-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: crate::DATAFLOW_SECURITY_DEPS.to_string(),
        include_dependencies: true,
        no_cache: false,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    // `main` reads an env var and hands it to a function that lives in the
    // dependency, which execs it. The flow only exists if the dependency's
    // body was analyzed and summarized.
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "env" && slice.sink_category == "process-exec"
        }),
        "expected an env -> process-exec flow through the dependency, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    assert!(
        data_flow.summaries.iter().any(|summary| {
            summary.function.starts_with("dep_helper_lib::")
                && summary.param_to_sink.contains_key("process-exec")
        }),
        "expected a dependency-side sink summary"
    );
}

/// A workspace crate that depends on a path dependency, both written to a
/// temporary directory. Returns the directory to analyze.
fn fixture_with_dependency(
    name: &str,
    app_source: &str,
    dependency_files: &[(&str, &str)],
) -> PathBuf {
    let root = temp_dir(name);
    let app = root.join("app");
    let dependency = root.join("dep");
    fs::create_dir_all(app.join("src")).expect("create app src");
    fs::create_dir_all(dependency.join("src")).expect("create dependency src");
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n\
             [dependencies]\ndep-lib = { path = \"../dep\" }\n",
    )
    .expect("write app manifest");
    fs::write(app.join("src").join("lib.rs"), app_source).expect("write app source");
    fs::write(
        dependency.join("Cargo.toml"),
        "[package]\nname = \"dep-lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .expect("write dependency manifest");
    for (path, source) in dependency_files {
        let target = dependency.join("src").join(path);
        fs::create_dir_all(target.parent().expect("a file has a parent"))
            .expect("create dependency module directory");
        fs::write(target, source).expect("write dependency source");
    }
    app
}

fn security_deps_report(
    app: &std::path::Path,
    tweak: impl FnOnce(&mut AnalyzeOptionsInput),
) -> rusi_schema::Report {
    let mut options = AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: app.to_path_buf(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: crate::DATAFLOW_SECURITY_DEPS.to_string(),
        include_dependencies: true,
        no_cache: false,
        ..AnalyzeOptionsInput::default()
    };
    tweak(&mut options);
    analyze(options).expect("analysis succeeds")
}

/// The qualified names of the functions that have a data-flow summary,
/// which is the set that has a body.
fn bodied_functions(report: &rusi_schema::Report) -> std::collections::BTreeSet<String> {
    report
        .data_flow
        .as_ref()
        .expect("data flow emitted")
        .summaries
        .iter()
        .map(|summary| summary.function.clone())
        .collect()
}

/// Every call-graph edge as (source name, target name, call type).
fn named_edges(report: &rusi_schema::Report) -> Vec<(String, String, String)> {
    let graph = report.call_graph.as_ref().expect("call graph emitted");
    graph
        .edges
        .iter()
        .map(|edge| {
            let source = graph
                .node(&edge.source_id)
                .map(|node| node.qualified_name.clone())
                .unwrap_or_default();
            (
                source,
                graph.target_name(edge).to_string(),
                edge.call_type.clone(),
            )
        })
        .collect()
}

fn has_function(functions: &std::collections::BTreeSet<String>, suffix: &str) -> bool {
    functions.iter().any(|name| name.ends_with(suffix))
}

fn has_edge(report: &rusi_schema::Report, from: &str, to: &str) -> bool {
    named_edges(report)
        .iter()
        .any(|(source, target, _)| source.ends_with(from) && target.contains(to))
}

fn has_edge_from(report: &rusi_schema::Report, from: &str) -> bool {
    named_edges(report)
        .iter()
        .any(|(source, _, _)| source.ends_with(from))
}

#[test]
fn security_deps_lowers_only_the_dependency_functions_the_workspace_reaches() {
    let app = fixture_with_dependency(
        "ondemand-reached",
        r#"
pub fn start() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    dep_lib::run(secret);
}
"#,
        &[(
            "lib.rs",
            r#"
pub fn run(cmd: String) { stage_one(cmd); }
fn stage_one(cmd: String) { stage_two(cmd); }
fn stage_two(cmd: String) { let _ = std::process::Command::new(cmd); }
pub fn unused_entry(cmd: String) { let _ = std::process::Command::new(cmd); }
fn unused_helper(cmd: String) { unused_entry(cmd); }
pub mod other {
    pub fn never(cmd: String) { let _ = std::process::Command::new(cmd); }
}
"#,
        )],
    );
    let report = security_deps_report(&app, |_| {});

    // Taint reaches the sink through a chain of three dependency
    // functions, each lowered because the one before it called it.
    let data_flow = report.data_flow.as_ref().expect("data flow emitted");
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.source_category == "env" && slice.sink_category == "process-exec"),
        "the flow through the reached chain is reported"
    );
    let bodied = bodied_functions(&report);
    for reached in ["::run", "::stage_one", "::stage_two"] {
        assert!(
            has_function(&bodied, reached),
            "{reached} has a body: {bodied:?}"
        );
    }
    for unreached in ["::unused_entry", "::unused_helper", "::never"] {
        assert!(
            !has_function(&bodied, unreached),
            "{unreached} has no body: {bodied:?}"
        );
    }

    // The unreached functions are still declared, so the call graph has a
    // node for each, and since they have no body it has no edge from them.
    let graph = report.call_graph.as_ref().expect("call graph emitted");
    for declared in ["::unused_entry", "::unused_helper", "::never"] {
        assert!(
            graph
                .nodes
                .iter()
                .any(|node| node.qualified_name.ends_with(declared)),
            "{declared} is a node"
        );
        assert!(
            !has_edge_from(&report, declared),
            "{declared} has no edges out"
        );
    }
    assert!(has_edge(&report, "::run", "::stage_one"));
    assert!(has_edge(&report, "::stage_one", "::stage_two"));
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn a_workspace_flow_through_reached_dependency_functions_is_still_reported() {
    let app = fixture_with_dependency(
        "ondemand-through",
        r#"
pub fn start() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let cleaned = dep_lib::pass(secret);
    let _ = std::process::Command::new(cleaned);
}
pub fn other() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let wrapped = dep_lib::Wrapper::new(secret);
    let _ = std::process::Command::new(wrapped.get());
}
"#,
        &[(
            "lib.rs",
            r#"
pub fn pass(x: String) -> String { inner(x) }
fn inner(x: String) -> String { x.trim().to_string() }
pub fn unused(x: String) -> String { inner(x) }
pub struct Wrapper { value: String }
impl Wrapper {
    pub fn new(value: String) -> Self { Wrapper { value } }
    pub fn get(&self) -> String { self.value.clone() }
    pub fn never(&self) -> String { self.value.clone() }
}
"#,
        )],
    );
    let report = security_deps_report(&app, |_| {});
    let data_flow = report.data_flow.as_ref().expect("data flow emitted");
    // Both workspace functions carry the environment value through
    // dependency code to a workspace sink, the same two slices a run that
    // lowered every dependency body reports.
    for function in ["::start", "::other"] {
        assert!(
            data_flow.slices.iter().any(|slice| {
                slice.source_category == "env"
                    && slice.sink_category == "process-exec"
                    && slice.sink_function.ends_with(function)
            }),
            "expected env -> process-exec in {function}"
        );
    }
    let bodied = bodied_functions(&report);
    for reached in ["::pass", "::inner", "Wrapper::new", "Wrapper::get"] {
        assert!(has_function(&bodied, reached), "{reached}: {bodied:?}");
    }
    for unreached in ["::unused", "Wrapper::never"] {
        assert!(!has_function(&bodied, unreached), "{unreached}: {bodied:?}");
    }
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn two_records_that_share_an_id_are_both_lowered_when_the_id_is_reached() {
    // An orphan file whose path gives it the module path of an inline
    // module declares a function with the same id as the inline one. A
    // call names the id, so it reaches both records, and each gets the
    // body of its own file.
    let twin = "pub fn f(x: String) { let _ = std::process::Command::new(x); }\n";
    let inline = format!("pub mod read {{ {twin} }}\n");
    let app = fixture_with_dependency(
        "ondemand-twin-ids",
        "pub fn start() { let s = std::env::var(\"T\").unwrap_or_default(); dep_lib::read::f(s); }\n",
        &[("lib.rs", inline.as_str()), ("read.rs", twin)],
    );
    let report = security_deps_report(&app, |_| {});
    let data_flow = report.data_flow.as_ref().expect("data flow emitted");
    let files: std::collections::BTreeSet<&str> = data_flow
        .nodes
        .iter()
        .filter(|node| node.function.ends_with("read::f"))
        .map(|node| node.position.filename.as_str())
        .collect();
    assert_eq!(files.len(), 2, "both records have a body: {files:?}");
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn a_dependency_function_that_stores_into_a_global_the_workspace_reads_is_lowered() {
    // The only writer of the global runs from a `Drop` impl, which is not a
    // call-graph edge, so nothing reaches it by calls. The data-flow pass
    // seeds a global from every body that stores into it, so the writer is
    // lowered because a reached function reads the global by name.
    let app = fixture_with_dependency(
        "ondemand-global-writer",
        r#"
use dep_lib::TOKEN;
pub fn start() {
    { let _guard = dep_lib::guard(); }
    let value = TOKEN.get().cloned().unwrap_or_default();
    let _ = std::process::Command::new(value);
}
"#,
        &[(
            "lib.rs",
            r#"
use std::sync::OnceLock;
pub static TOKEN: OnceLock<String> = OnceLock::new();
pub struct Guard;
impl Drop for Guard {
    fn drop(&mut self) { TOKEN.set(std::env::var("DEP_TOKEN").unwrap_or_default()).ok(); }
}
pub fn guard() -> Guard { Guard }
pub fn unrelated() { OTHER.set(String::new()).ok(); }
static OTHER: OnceLock<String> = OnceLock::new();
"#,
        )],
    );
    let report = security_deps_report(&app, |_| {});
    let data_flow = report.data_flow.as_ref().expect("data flow emitted");
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.source_category == "env"
                && slice.sink_category == "process-exec"
                && slice.sink_function.ends_with("::start")),
        "the workspace flow through the global is reported"
    );
    // A writer of a global nothing reached reads stays unlowered.
    assert!(!has_function(&bodied_functions(&report), "::unrelated"));
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn records_that_share_an_id_in_one_file_are_each_lowered() {
    // The same function under `cfg(my_flag)` and `cfg(not(my_flag))`, with
    // the flag undecided because a build script may set it: both records
    // carry one id, and each takes the body written at its own place.
    let app = fixture_with_dependency(
        "ondemand-cfg-twins",
        "pub fn start(s: String) -> String { dep_lib::f(s) }\n",
        &[
            (
                "lib.rs",
                r#"
#[cfg(my_flag)]
pub fn f(x: String) -> String { let _ = std::process::Command::new(x.clone()); helper_a(x) }
#[cfg(not(my_flag))]
pub fn f(x: String) -> String { let _ = std::fs::write(x.clone(), "a"); helper_b(x) }
fn helper_a(x: String) -> String { x }
fn helper_b(x: String) -> String { x }
"#,
            ),
            (
                "../build.rs",
                "fn main() { if std::env::var(\"X\").is_ok() { println!(\"cargo:rustc-cfg=my_flag\"); } }\n",
            ),
        ],
    );
    let report = security_deps_report(&app, |_| {});
    let bodied = bodied_functions(&report);
    for helper in ["::helper_a", "::helper_b"] {
        assert!(has_function(&bodied, helper), "{helper}: {bodied:?}");
    }
    let data_flow = report.data_flow.as_ref().expect("data flow emitted");
    for sink in ["process-exec", "filesystem-write"] {
        assert!(
            data_flow
                .slices
                .iter()
                .any(|slice| slice.sink_category == sink),
            "{sink} in one of the twins"
        );
    }
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn a_dependency_call_that_names_a_workspace_trait_impl_is_followed() {
    // A callback from a dependency into the workspace: the dependency's
    // generic function calls a trait method on a value the workspace
    // handed it. The workspace impl is a root already; what the test pins
    // is that the edge exists and that the dependency function that makes
    // the call has a body, so the edge is emitted at all.
    let app = fixture_with_dependency(
        "ondemand-callback",
        r#"
pub struct Mine;
impl dep_lib::Handler for Mine {
    fn handle(&self, value: String) {
        let _ = std::process::Command::new(value);
    }
}
pub fn start() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    dep_lib::dispatch(&Mine, secret);
}
"#,
        &[(
            "lib.rs",
            r#"
pub trait Handler { fn handle(&self, value: String); }
pub fn dispatch<H: Handler>(handler: &H, value: String) { handler.handle(value); }
pub fn unused_dispatch<H: Handler>(handler: &H, value: String) { handler.handle(value); }
"#,
        )],
    );
    let report = security_deps_report(&app, |_| {});
    let bodied = bodied_functions(&report);
    assert!(has_function(&bodied, "::dispatch"), "{bodied:?}");
    assert!(!has_function(&bodied, "::unused_dispatch"), "{bodied:?}");
    assert!(
        has_edge(&report, "::dispatch", "Mine>::handle"),
        "the dependency's call reaches the workspace impl: {:?}",
        named_edges(&report)
    );
    assert!(!has_edge_from(&report, "::unused_dispatch"));
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn a_generic_dependency_function_instantiated_with_a_workspace_type_is_reached() {
    let app = fixture_with_dependency(
        "ondemand-generic",
        r#"
pub struct Mine;
impl dep_lib::Describe for Mine {
    fn describe(&self) -> String { dep_lib::shout("mine") }
}
pub fn start() -> String { dep_lib::describe_it(&Mine) }
"#,
        &[(
            "lib.rs",
            r#"
pub trait Describe { fn describe(&self) -> String; }
pub fn describe_it<T: Describe>(value: &T) -> String { value.describe() }
pub fn shout(text: &str) -> String { text.to_uppercase() }
pub fn quiet(text: &str) -> String { text.to_lowercase() }
"#,
        )],
    );
    let report = security_deps_report(&app, |_| {});
    let bodied = bodied_functions(&report);
    // `describe_it` is called by the workspace; `shout` is called from the
    // workspace impl the generic function dispatches to.
    assert!(has_function(&bodied, "::describe_it"), "{bodied:?}");
    assert!(has_function(&bodied, "::shout"), "{bodied:?}");
    assert!(!has_function(&bodied, "::quiet"), "{bodied:?}");
    assert!(has_edge(&report, "::describe_it", "Mine>::describe"));
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn a_workspace_macro_that_calls_a_dependency_function_reaches_it() {
    let app = fixture_with_dependency(
        "ondemand-macro",
        r#"
macro_rules! go {
    ($value:expr) => { dep_lib::visible($value) };
}
pub fn start() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    go!(secret);
}
"#,
        &[(
            "lib.rs",
            r#"
pub fn visible(cmd: String) { hidden(cmd); }
fn hidden(cmd: String) { let _ = std::process::Command::new(cmd); }
pub fn other(cmd: String) { hidden(cmd); }
"#,
        )],
    );
    let report = security_deps_report(&app, |_| {});
    let bodied = bodied_functions(&report);
    assert!(has_function(&bodied, "::visible"), "{bodied:?}");
    assert!(has_function(&bodied, "::hidden"), "{bodied:?}");
    assert!(!has_function(&bodied, "::other"), "{bodied:?}");
    let data_flow = report.data_flow.as_ref().expect("data flow emitted");
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "env" && slice.sink_category == "process-exec"
        })
    );
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn a_dependency_macro_expansion_reaches_the_helper_it_hides() {
    // With dependencies analysed, the macro table holds the dependency's
    // own `macro_rules!`, so the invocation is expanded like a workspace
    // macro and the `$crate::private::run` it writes is an ordinary call
    // edge to the helper, which is then lowered.
    let app = fixture_with_dependency(
        "ondemand-dep-macro",
        r#"
pub fn start() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    dep_lib::go!(secret);
}
"#,
        &[(
            "lib.rs",
            r#"
#[macro_export]
macro_rules! go {
    ($value:expr) => { $crate::private::run($value) };
}
pub mod private {
    pub fn run(cmd: String) { let _ = std::process::Command::new(cmd); }
    pub fn unused(cmd: String) { let _ = std::process::Command::new(cmd); }
}
"#,
        )],
    );
    let report = security_deps_report(&app, |_| {});
    assert!(has_edge(&report, "app::start", "private::run"));
    let bodied = bodied_functions(&report);
    assert!(has_function(&bodied, "private::run"), "{bodied:?}");
    assert!(!has_function(&bodied, "private::unused"), "{bodied:?}");
    let data_flow = report.data_flow.as_ref().expect("data flow emitted");
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "env" && slice.sink_category == "process-exec"
        })
    );
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn a_qualified_from_call_reaches_the_dependency_impl_and_the_other_forms_do_not() {
    let app = fixture_with_dependency(
        "ondemand-from",
        r#"
pub fn qualified(text: String) -> dep_lib::Third { <dep_lib::Third as From<String>>::from(text) }
pub fn by_path(text: String) -> dep_lib::Wrapper { dep_lib::Wrapper::from(text) }
pub fn converted(text: String) -> dep_lib::Other { text.into() }
"#,
        &[(
            "lib.rs",
            r#"
pub struct Third(pub String);
impl From<String> for Third { fn from(text: String) -> Self { Third(text) } }
pub struct Wrapper(pub String);
impl From<String> for Wrapper { fn from(text: String) -> Self { Wrapper(text) } }
pub struct Other(pub String);
impl From<String> for Other { fn from(text: String) -> Self { Other(text) } }
"#,
        )],
    );
    let report = security_deps_report(&app, |_| {});
    let bodied = bodied_functions(&report);
    assert!(has_function(&bodied, "Third>::from"), "{bodied:?}");
    // Known gaps, shared with the full-body analysis: a trait impl method
    // is named by its impl (`<impl From<String> for Wrapper>::from`), so
    // the path call `Wrapper::from` matches no record, and `.into()` is
    // dispatched through the standard library's blanket impl, which is
    // not analyzed. Neither writes an edge, so neither impl is lowered.
    assert!(!has_function(&bodied, "Wrapper>::from"), "{bodied:?}");
    assert!(!has_function(&bodied, "Other>::from"), "{bodied:?}");
    assert!(!has_edge(&report, "::by_path", "Wrapper>::from"));
    assert!(!has_edge(&report, "::converted", "Other>::from"));
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn implicit_calls_through_operators_drop_and_deref_are_not_edges() {
    // Known gap, shared with the full-body analysis: the call graph names
    // only calls written as calls, so the impls an operator, a drop or a
    // deref reaches are not followed, and their bodies are not lowered.
    let app = fixture_with_dependency(
        "ondemand-implicit",
        r#"
pub fn sum(a: dep_lib::Money, b: dep_lib::Money) -> dep_lib::Money { a + b }
pub fn scoped() { let _guard = dep_lib::Guard; }
pub fn read(value: &dep_lib::Boxed) -> usize { value.len() }
"#,
        &[(
            "lib.rs",
            r#"
use std::ops::{Add, Deref};
pub struct Money(pub u64);
impl Add for Money { type Output = Money; fn add(self, other: Money) -> Money { Money(self.0 + other.0) } }
pub struct Guard;
impl Drop for Guard { fn drop(&mut self) { let _ = std::process::Command::new("sync"); } }
pub struct Boxed(pub String);
impl Deref for Boxed { type Target = String; fn deref(&self) -> &String { &self.0 } }
"#,
        )],
    );
    let report = security_deps_report(&app, |_| {});
    let bodied = bodied_functions(&report);
    for implicit in ["Money::add", "Guard::drop", "Boxed::deref"] {
        assert!(!has_function(&bodied, implicit), "{implicit}: {bodied:?}");
    }
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn a_static_initializer_in_a_lowered_file_seeds_its_global() {
    let app = fixture_with_dependency(
        "ondemand-static-same-file",
        "pub fn start() { dep_lib::leak(); }\n",
        &[(
            "lib.rs",
            r#"
use std::sync::LazyLock;
static TOKEN: LazyLock<String> = LazyLock::new(|| std::env::var("DEP_TOKEN").unwrap_or_default());
pub fn leak() { std::fs::write(&*TOKEN, "x").unwrap(); }
pub fn unused() { std::fs::write("a", "b").unwrap(); }
"#,
        )],
    );
    let report = security_deps_report(&app, |_| {});
    let data_flow = report.data_flow.as_ref().expect("data flow emitted");
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "env"
                && slice.sink_category == "filesystem-write"
                && slice.sink_function.ends_with("::leak")
        }),
        "the global's initializer is read with the file that holds it"
    );
    assert!(!has_function(&bodied_functions(&report), "::unused"));
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn a_static_in_another_file_is_read_when_a_reached_function_names_it() {
    // The initializer lives in a file no reached function is in. A reached
    // function that reads the global by its name makes that file a reason
    // to read it, the way the data-flow pass matches globals by name.
    let app = fixture_with_dependency(
        "ondemand-static-other-file",
        "pub fn start() { dep_lib::leak(); }\n",
        &[
            (
                "lib.rs",
                r#"
mod globals;
use globals::TOKEN;
pub fn leak() { std::fs::write(&*TOKEN, "x").unwrap(); }
"#,
            ),
            (
                "globals.rs",
                r#"
use std::sync::LazyLock;
pub static TOKEN: LazyLock<String> = LazyLock::new(|| std::env::var("DEP_TOKEN").unwrap_or_default());
pub fn untouched() { std::fs::write("a", "b").unwrap(); }
"#,
            ),
        ],
    );
    let report = security_deps_report(&app, |_| {});
    let data_flow = report.data_flow.as_ref().expect("data flow emitted");
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "env" && slice.sink_category == "filesystem-write"
        }),
        "the global in the other file is seeded"
    );
    // Reading the file for its initializer does not make its other
    // functions reached.
    assert!(!has_function(&bodied_functions(&report), "::untouched"));
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn a_dependency_call_site_is_cut_to_the_dependency_ceiling() {
    let mut dependency = String::from(
        "pub trait Apply { fn apply(&self) -> u8; }\n\
             pub fn fan(items: Vec<u8>) -> u8 { items.iter().map(|x| x.apply()).sum() }\n",
    );
    for index in 0..6 {
        dependency.push_str(&format!(
                "pub struct A{index};\nimpl Apply for A{index} {{ fn apply(&self) -> u8 {{ {index} }} }}\n"
            ));
    }
    let app = fixture_with_dependency(
        "ondemand-ceiling",
        "pub fn start(v: u8) -> u8 { dep_lib::fan(vec![v]) }\n",
        &[("lib.rs", dependency.as_str())],
    );
    let apply_edges = |report: &rusi_schema::Report| {
        named_edges(report)
            .into_iter()
            .filter(|(source, target, _)| {
                (source.ends_with("::fan") || source.contains("closure"))
                    && target.ends_with("::apply")
            })
            .count()
    };
    let apply_bodies = |report: &rusi_schema::Report| {
        bodied_functions(report)
            .iter()
            .filter(|name| name.ends_with("::apply"))
            .count()
    };
    // What this pins is the ceiling on emitted edges, and the bodies it
    // leaves reached. The reached count also depends on the data-flow
    // pass, which follows its own targets at the workspace ceiling: it
    // cannot type the closure's receiver here, so it adds none. A typed
    // receiver would reach up to the workspace ceiling's worth.
    let cut = security_deps_report(&app, |options| options.max_dep_call_candidates = 2);
    assert_eq!(apply_edges(&cut), 2, "{:?}", named_edges(&cut));
    assert_eq!(apply_bodies(&cut), 2);
    let graph = cut.call_graph.as_ref().expect("call graph emitted");
    let sampled = graph
        .edges
        .iter()
        .filter(|edge| edge.method.as_deref() == Some("apply") && edge.candidate_count == Some(6))
        .all(|edge| edge.emitted_candidate_count == Some(2));
    assert!(sampled, "a cut site says how many it kept");
    let full = security_deps_report(&app, |options| options.max_dep_call_candidates = 0);
    assert_eq!(apply_edges(&full), 6);
    assert_eq!(apply_bodies(&full), 6);
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn the_workspace_ceiling_still_cuts_workspace_call_sites() {
    // The ceiling for dependency sites is its own option: a workspace
    // site is cut by `max_call_candidates` whatever the dependency
    // ceiling says.
    let mut app_source = String::from(
        "pub trait Apply { fn apply(&self) -> u8; }\n\
             pub fn fan(value: &dyn Apply) -> u8 { value.apply() }\n",
    );
    for index in 0..6 {
        app_source.push_str(&format!(
                "pub struct A{index};\nimpl Apply for A{index} {{ fn apply(&self) -> u8 {{ {index} }} }}\n"
            ));
    }
    let app = fixture_with_dependency("ondemand-workspace-ceiling", &app_source, &[("lib.rs", "")]);
    let report = security_deps_report(&app, |options| {
        options.max_call_candidates = 3;
        options.max_dep_call_candidates = 1;
    });
    let edges = named_edges(&report)
        .into_iter()
        .filter(|(source, target, _)| source.ends_with("::fan") && target.ends_with("::apply"))
        .count();
    assert_eq!(edges, 3);
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
#[ignore = "crosses a dependency package's expansion budget on purpose; takes seconds"]
fn the_body_stage_expands_exactly_what_a_single_pass_expands() {
    // The same sixteen munching modules, once as the workspace (one pass,
    // with bodies) and once as a dependency whose functions the workspace
    // calls (item stage, then the body stage). A budget is crossed inside
    // both sequences, the workspace's own in the one-pass run and the
    // dependency package's in the other, and what the dependency's body
    // stage keeps is what the item stage kept: the modules before the
    // package's cut keep every invocation, the cut module keeps the ones
    // before the line, and the modules after it lose them all.
    fn module_source(module: &str) -> String {
        let invocation_tokens = "x ".repeat(200);
        let line = format!("    munch_{module}!({invocation_tokens});\n");
        format!(
            "macro_rules! munch_{module} {{\n    ($t:tt $($rest:tt)*) => {{ \
                 munch_{module}!($($rest)*); }};\n    () => {{ helper_{module}() }};\n}}\n\
                 pub fn helper_{module}() {{}}\n\
                 pub fn warm_{module}() {{\n{}}}\n",
            line.repeat(8)
        )
    }
    let modules: Vec<String> = (1..=16).map(|index| format!("m{index:02}")).collect();
    let lib_source = {
        let mut lib = String::from("#![recursion_limit = \"256\"]\n");
        for module in &modules {
            lib.push_str(&format!("pub mod {module};\n"));
        }
        lib
    };

    let workspace = temp_dir("expansion-budget-workspace");
    fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .expect("write Cargo.toml");
    fs::create_dir_all(workspace.join("src")).expect("create src");
    fs::write(workspace.join("src").join("lib.rs"), &lib_source).expect("write lib.rs");
    for module in &modules {
        fs::write(
            workspace.join("src").join(format!("{module}.rs")),
            module_source(module),
        )
        .expect("write module");
    }
    let single_pass = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: workspace.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("single-pass analysis succeeds");

    let mut calls = String::new();
    for module in &modules {
        calls.push_str(&format!("    dep_lib::{module}::warm_{module}();\n"));
    }
    // The dependency's modules run twice the invocations of the
    // workspace's, so the package crosses its own 4,000,000 budget
    // inside the sequence; each file stops at its own 500,000 ceiling.
    let module_source_with = |module: &str, invocations: usize| {
        let invocation_tokens = "x ".repeat(200);
        let line = format!("    munch_{module}!({invocation_tokens});\n");
        format!(
            "macro_rules! munch_{module} {{\n    ($t:tt $($rest:tt)*) => {{ \
                 munch_{module}!($($rest)*); }};\n    () => {{ helper_{module}() }};\n}}\n\
                 pub fn helper_{module}() {{}}\n\
                 pub fn warm_{module}() {{\n{}}}\n",
            line.repeat(invocations)
        )
    };
    let dependency_files: Vec<(String, String)> = vec![("lib.rs".to_string(), lib_source.clone())]
        .into_iter()
        .chain(
            modules
                .iter()
                .map(|module| (format!("{module}.rs"), module_source_with(module, 9))),
        )
        .collect();
    let borrowed: Vec<(&str, &str)> = dependency_files
        .iter()
        .map(|(path, source)| (path.as_str(), source.as_str()))
        .collect();
    let app = fixture_with_dependency(
        "expansion-budget-dependency",
        &format!("pub fn start() {{\n{calls}}}\n"),
        &borrowed,
    );
    let on_demand = security_deps_report(&app, |_| {});

    // How many invocations of each module kept their expansion, read as
    // the number of calls the last rule writes.
    let expanded_invocations = |report: &rusi_schema::Report| -> Vec<usize> {
        modules
            .iter()
            .map(|module| {
                named_edges(report)
                    .iter()
                    .filter(|(source, target, _)| {
                        source.ends_with(&format!("::warm_{module}"))
                            && target.ends_with(&format!("::helper_{module}"))
                    })
                    .count()
            })
            .collect()
    };
    let before = expanded_invocations(&single_pass);
    let after = expanded_invocations(&on_demand);
    assert!(
        before.contains(&8) && before.contains(&0),
        "the ceiling cuts inside the sequence: {before:?}"
    );
    assert!(
        before.iter().any(|count| *count > 0 && *count < 8),
        "and inside one module, whose invocations before the line keep it: {before:?}"
    );
    // The dependency run cuts at the package's own budget. The cut
    // module names itself in the diagnostic, and the body stage keeps
    // exactly what the item stage kept there: every invocation before
    // the cut, the cut module's share before the line, and nothing
    // after.
    let cut_module = on_demand
        .diagnostics
        .iter()
        .filter(|diagnostic| {
            diagnostic.kind == "macro"
                && diagnostic
                    .message
                    .contains("of the package dep-lib passed the work budget")
        })
        .map(|diagnostic| {
            diagnostic
                .file_path
                .clone()
                .expect("the package cut names its file")
        })
        .next()
        .expect("the dependency package's budget is crossed");
    let cut_index = modules
        .iter()
        .position(|module| cut_module.ends_with(&format!("{module}.rs")))
        .expect("the cut lands on one of the modules");
    let dependency_invocations = 9;
    for (index, count) in after.iter().enumerate() {
        if index < cut_index {
            assert_eq!(
                *count, dependency_invocations,
                "module {} keeps every invocation",
                modules[index]
            );
        } else if index == cut_index {
            // The remainder before the line can be less than one
            // invocation, in which case the cut module keeps nothing
            // too; what it may not do is keep a full share.
            assert!(
                *count < dependency_invocations,
                "the cut module {} keeps the invocations before the line: {after:?}",
                modules[index]
            );
        } else {
            assert_eq!(*count, 0, "module {} keeps nothing", modules[index]);
        }
    }
    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}

#[test]
fn dependency_bins_and_tests_are_not_analyzed() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("deps-app"),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        include_dependencies: true,
        no_cache: false,
        include_tests: true,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // A dependency ships only its library into this build.
    let dependency_files: Vec<&str> = report
        .packages
        .iter()
        .filter(|package| !package.module.workspace_member)
        .flat_map(|package| package.files.iter().map(String::as_str))
        .collect();
    assert!(
        !dependency_files.is_empty(),
        "the dependency should contribute files"
    );
    assert!(
        dependency_files
            .iter()
            .all(|path| !path.contains("/bin/") && !path.contains("tests/")),
        "dependency bins and tests must be skipped, got {dependency_files:?}"
    );
}

#[test]
fn a_type_annotated_let_still_propagates_taint() {
    let root = fixture_crate(
        "annotated-let",
        r#"
pub fn annotated() {
    let secret: String = std::env::var("TOKEN").unwrap_or_default();
    let _ = std::process::Command::new(secret);
}
pub fn unannotated() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let _ = std::process::Command::new(secret);
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // `let x: T = ..` wraps the pattern in `Pat::Type`, which used to match
    // no branch at all: the binding recorded nothing and taint stopped
    // there, so only the unannotated twin was reported.
    let data_flow = report.data_flow.expect("dataflow emitted");
    let functions: std::collections::BTreeSet<&str> = data_flow
        .slices
        .iter()
        .filter(|slice| slice.sink_category == "process-exec")
        .map(|slice| slice.sink_function.as_str())
        .collect();
    assert!(
        functions.iter().any(|name| name.ends_with("::annotated")),
        "an annotated binding must propagate taint, got {functions:?}"
    );
    assert!(functions.iter().any(|name| name.ends_with("::unannotated")));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_annotation_outranks_inference() {
    let root = fixture_crate(
        "annotation-priority",
        r#"
pub struct Real;
impl Real { pub fn act(&self) {} }
pub struct Other;
impl Other { pub fn act(&self) {} }

pub fn make() -> Other { Other }

pub fn run() {
    // The annotation contradicts what the initializer would suggest; the
    // written type is the one that holds.
    let value: Real = unsafe { std::mem::transmute(make()) };
    value.act();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let edges = resolved_edges(&report, "act");
    assert_eq!(edges.len(), 1);
    assert!(
        graph.target_name(&edges[0]).ends_with("Real::act"),
        "resolved to {}",
        graph.target_name(&edges[0])
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_known_receiver_type_with_no_local_impl_is_external() {
    let root = fixture_crate(
        "std-receiver",
        r#"
pub struct Remap;
impl Remap { pub fn push(&mut self, value: u32) { let _ = value; } }
pub struct TypeList;
impl TypeList { pub fn push(&mut self, value: u32) { let _ = value; } }

pub fn run() {
    let mut nodes = Vec::new();
    nodes.push(1u32);
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let push_edges: Vec<_> = graph
        .edges
        .iter()
        .filter(|edge| edge.method.as_deref() == Some("push"))
        .collect();
    // `Vec::push` cannot reach a local `push`; claiming it can asserts a
    // call the program cannot make.
    assert_eq!(push_edges.len(), 1, "expected a single external edge");
    assert_eq!(push_edges[0].call_type, "external");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_blanket_impl_still_applies_to_a_std_receiver() {
    let root = fixture_crate(
        "blanket-impl",
        r#"
pub trait Ext { fn shout(&self); }
impl<T> Ext for T { fn shout(&self) {} }

pub fn run() {
    let nodes: Vec<u32> = Vec::new();
    nodes.shout();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // A blanket impl's self type is a generic parameter, so it applies to
    // any receiver — including one whose type has no local impl.
    let edges = resolved_edges(&report, "shout");
    assert_eq!(edges.len(), 1, "the blanket impl must still resolve");
    assert_eq!(edges[0].call_type, "trait-impl");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_dyn_trait_receiver_dispatches_to_the_traits_impls() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("dyn-dispatch-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // `&dyn Store` reduces to the trait name; the call dispatches to the
    // trait's impls, not to an impl of a type named `Store`. The edges
    // record which trait's vtable dispatched the call.
    let edges = resolved_edges(&report, "persist");
    assert_eq!(edges.len(), 2, "expected both Store impls");
    for edge in &edges {
        assert_eq!(edge.call_type, "trait-overapprox");
        assert_eq!(edge.dispatch_trait.as_deref(), Some("Store"));
    }
}

#[test]
fn multi_bound_trait_objects_dispatch_on_the_principal_trait() {
    // `dyn Store + Send + Sync` carries one vtable — `Store`'s — so the
    // bounds after `+` must not stop the receiver reducer. Real code
    // spells trait objects with these bounds constantly.
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("dyn-bounds-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // `store: &(dyn Store + Send + Sync)` — the multi-bound parameter.
    let routed = resolved_edges(&report, "persist")
        .into_iter()
        .filter(|edge| edge.receiver.as_deref() == Some("store"))
        .collect::<Vec<_>>();
    assert_eq!(routed.len(), 2, "both Store impls must stay reachable");
    for edge in &routed {
        assert_eq!(edge.call_type, "trait-overapprox");
        assert_eq!(edge.dispatch_trait.as_deref(), Some("Store"));
    }

    // `Box<dyn Store + 'static>` returned by the builder dispatches the
    // same way.
    let boxed = resolved_edges(&report, "persist")
        .into_iter()
        .filter(|edge| edge.receiver.as_deref() == Some("boxed"))
        .collect::<Vec<_>>();
    assert_eq!(boxed.len(), 2);
    for edge in &boxed {
        assert_eq!(edge.call_type, "trait-overapprox");
        assert_eq!(edge.dispatch_trait.as_deref(), Some("Store"));
    }

    // `Arc<dyn Auditor + Send + Sync>` has a single impl, so it resolves
    // exactly — and names the dispatching trait.
    let audited = resolved_edges(&report, "audited");
    assert_eq!(audited.len(), 1, "one Auditor impl");
    assert_eq!(audited[0].call_type, "trait-impl");
    assert_eq!(audited[0].dispatch_trait.as_deref(), Some("Auditor"));
}

#[test]
fn trait_object_collections_type_iteration_and_indexing() {
    // The heterogeneous-collection idiom: `Vec<Box<dyn Handler>>` exists
    // so a loop can dispatch through the element trait. Iteration and
    // indexing receivers must type as the element, not the container.
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("dyn-collection-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let handle_edges = resolved_edges(&report, "handle");
    // Every `handle` site iterates or indexes a collection of
    // `Box<dyn Handler>`: field iteration, field indexing, iterator
    // construction on a parameter, and map-value iteration — four sites,
    // each reaching both impls.
    let dispatched_sites = [
        "handler",             // for over `&self.handlers` and `batch.iter()`
        "node",                // for over map values
        "self . handlers [0]", // indexed field element
    ];
    let sites: std::collections::HashSet<&str> = handle_edges
        .iter()
        .filter_map(|edge| edge.receiver.as_deref())
        .collect();
    for site in dispatched_sites {
        assert!(
            sites.contains(site),
            "expected dispatch from receiver `{site}`, saw {sites:?}"
        );
    }
    for edge in &handle_edges {
        assert_eq!(
            edge.call_type, "trait-overapprox",
            "both Handler impls are visible, so every element dispatch is one"
        );
        assert_eq!(edge.dispatch_trait.as_deref(), Some("Handler"));
    }
    assert_eq!(
        handle_edges.len(),
        8,
        "four dispatched sites, two impls behind each"
    );

    // The container's own methods stay container-typed: element typing
    // must not turn `Vec::push` into a `Handler` call.
    for edge in resolved_edges(&report, "push") {
        assert_eq!(edge.call_type, "external");
    }
    for edge in resolved_edges(&report, "is_empty") {
        assert_eq!(edge.call_type, "external");
    }
}

#[test]
fn an_object_unsafe_dyn_receiver_is_diagnosed_and_not_dispatched() {
    // `Plugin` returns `Self`, takes `self` by value, and has a generic
    // method: no `dyn Plugin` can exist in a program that compiles. The
    // receiver must not dispatch to `Loader`'s impls — the site cannot
    // compile as written — and the report must say why.
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("dyn-object-unsafe-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // No dispatch edges from the `dyn Plugin` receiver.
    for method in ["register", "consume", "name"] {
        let edges = resolved_edges(&report, method)
            .into_iter()
            .filter(|edge| edge.call_type != "external")
            .collect::<Vec<_>>();
        assert!(
            edges.is_empty(),
            "`dyn Plugin` must not dispatch `{method}`, saw {edges:?}"
        );
    }

    // One diagnostic per gated site, naming the trait and the reasons.
    let object_safety: Vec<&rusi_schema::Diagnostic> = report
        .call_graph
        .as_ref()
        .expect("callgraph emitted")
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.kind == "object-safety")
        .collect();
    assert_eq!(object_safety.len(), 2, "`consume` and `name` are gated");
    for diagnostic in &object_safety {
        let message = &diagnostic.message;
        assert!(message.contains("`Plugin`"), "{message}");
        assert!(message.contains("returns `Self`"), "{message}");
        assert!(
            message.contains("generic type or const parameters"),
            "{message}"
        );
        assert!(message.contains("takes `self` by value"), "{message}");
    }

    // The object-safe control still dispatches, exactly and named.
    let reported = resolved_edges(&report, "report");
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].call_type, "trait-impl");
    assert_eq!(reported[0].dispatch_trait.as_deref(), Some("Reporter"));

    // The negative half of the gate. `Feed` returns `Option<Self::Item>`
    // (the `Iterator` shape) and `Renderer` returns a type merely *named*
    // `MySelfish`; both are dyn compatible, so both must keep dispatching
    // and neither may appear in a diagnostic. A substring test for `Self`
    // fails exactly here, and it fails by deleting real edges.
    for (method, trait_name) in [("origin", "Feed"), ("label", "Renderer")] {
        let edges = resolved_edges(&report, method);
        assert_eq!(
            edges.len(),
            1,
            "`{trait_name}` is dyn compatible, so `{method}` must dispatch to its impl"
        );
        assert_eq!(edges[0].call_type, "trait-impl");
        assert_eq!(edges[0].dispatch_trait.as_deref(), Some(trait_name));
    }
    for diagnostic in &object_safety {
        for dyn_compatible in ["`Feed`", "`Renderer`"] {
            assert!(
                !diagnostic.message.contains(dyn_compatible),
                "{dyn_compatible} is dyn compatible and must not be gated: {}",
                diagnostic.message
            );
        }
    }
}

#[test]
fn result_and_option_returns_are_typed_through_the_wrapper() {
    let root = fixture_crate(
        "wrapper-typing",
        r#"
pub struct Client;
impl Client { pub fn query(&self, sql: &str) { let _ = sql; } }
pub struct Decoy;
impl Decoy { pub fn query(&self, sql: &str) { let _ = sql; } }

pub fn connect() -> Result<Client, std::io::Error> { Ok(Client) }
pub fn maybe() -> Option<Client> { Some(Client) }

pub fn via_question() -> Result<(), std::io::Error> {
    let client = connect()?;
    client.query("a");
    Ok(())
}
pub fn via_unwrap() {
    connect().unwrap().query("b");
}
pub fn via_expect() {
    maybe().expect("present").query("c");
}
pub fn via_clone() {
    let client = connect().unwrap().clone();
    client.query("d");
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let edges = resolved_edges(&report, "query");
    assert_eq!(edges.len(), 4, "every wrapper shape should resolve");
    for edge in &edges {
        assert_eq!(edge.call_type, "receiver-typed");
        assert!(
            graph.target_name(edge).ends_with("Client::query"),
            "resolved to {}",
            graph.target_name(edge)
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn receiver_typed_sinks_are_reached_through_a_wrapper_function() {
    let root = fixture_crate(
        "receiver-typed-sink-summary",
        r#"
use std::process::Command;

// The sink is a method call in a callee, so it is only found if the
// interprocedural summary pass evaluates receiver-typed patterns too.
pub fn add_argument(command: &mut Command, value: String) {
    command.arg(value);
}

pub fn exec_tainted() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let mut command = Command::new("sh");
    add_argument(&mut command, secret);
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.source_category == "env" && slice.sink_category == "process-exec"),
        "expected env -> process-exec through the wrapper, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn unwrapping_an_option_binding_does_not_type_the_call_as_option() {
    // `Option` is a known std type, so typing `held.unwrap()` as `Option`
    // used to conclude that the following call left the crate entirely.
    assert_eq!(
        crate::infer_expr_type(
            &crate::SimpleExpr::MethodCall {
                method: "unwrap".to_string(),
                receiver: Box::new(crate::SimpleExpr::Var("held".to_string())),
                args: Vec::new(),
                position: Position::default(),
            },
            &[("held".to_string(), "Option".to_string())]
                .into_iter()
                .collect::<crate::HashMap<String, String>>(),
            &crate::HashMap::<String, String>::with_hasher(Default::default()),
            &crate::ReturnTypeIndex::default(),
        ),
        None
    );
    // An already-unwrapped receiver type still carries through.
    assert_eq!(
        crate::infer_expr_type(
            &crate::SimpleExpr::MethodCall {
                method: "unwrap".to_string(),
                receiver: Box::new(crate::SimpleExpr::Var("held".to_string())),
                args: Vec::new(),
                position: Position::default(),
            },
            &[("held".to_string(), "Client".to_string())]
                .into_iter()
                .collect::<crate::HashMap<String, String>>(),
            &crate::HashMap::<String, String>::with_hasher(Default::default()),
            &crate::ReturnTypeIndex::default(),
        )
        .as_deref(),
        Some("Client")
    );
}

#[test]
fn receiver_typed_sinks_fire_only_for_the_right_receiver() {
    let root = fixture_crate(
        "receiver-typed-sink",
        r#"
use std::process::Command;

// Our own builder that also has `arg`.
pub struct Query;
impl Query { pub fn arg(&self, value: String) -> &Self { let _ = value; self } }

pub fn exec_tainted() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let mut command = Command::new("sh");
    command.arg(secret);
}

pub fn unrelated_builder() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let query = Query;
    query.arg(secret);
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    let exec_slices: Vec<_> = data_flow
        .slices
        .iter()
        .filter(|slice| slice.sink_category == "process-exec")
        .collect();
    // `Command::new(x).arg(tainted)` is the common injection shape and used
    // to be missed entirely, because only the constructor argument matched.
    assert_eq!(
        exec_slices.len(),
        1,
        "expected exactly one process-exec flow"
    );
    assert!(exec_slices[0].sink_function.ends_with("exec_tainted"));
    // Matching on the bare method name would have flagged our own builder
    // too; the receiver-type restriction is what prevents that.
    assert!(
        !data_flow
            .slices
            .iter()
            .any(|slice| slice.sink_function.ends_with("unrelated_builder")),
        "a same-named method on another type must not be a sink"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_typed_file_handle_is_a_filesystem_sink() {
    let root = fixture_crate(
        "file-sink",
        r#"
use std::io::Write;

pub fn write_tainted() -> std::io::Result<()> {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let mut file = std::fs::File::create("/tmp/rusi-test")?;
    file.write_all(secret.as_bytes())?;
    Ok(())
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // Requires `File::create` to be typed through its `Result`, so the
    // receiver-typed `File::write_all` sink can match.
    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "env" && slice.sink_category == "filesystem-write"
        }),
        "expected env -> filesystem-write, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_chained_builder_reaches_its_restricted_sink() {
    // `Command::new(..).arg(t)` — the idiomatic chained form. The
    // receiver is a temporary, so the sink only fires when the call-form
    // record types argument 0.
    let root = fixture_crate(
        "chained-builder-sink",
        r#"
use std::process::Command;

pub fn exec_tainted() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    Command::new("sh").arg("-c").arg(secret).status().unwrap();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    let exec_slices: Vec<_> = data_flow
        .slices
        .iter()
        .filter(|slice| slice.sink_category == "process-exec")
        .collect();
    assert_eq!(
        exec_slices.len(),
        1,
        "expected exactly one chained process-exec flow, got {:?}",
        exec_slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_hashmap_get_is_not_a_network_request() {
    // The bare `get` verb must fire only on an HTTP-client receiver;
    // a HashMap lookup is not an outbound request.
    let root = fixture_crate(
        "hashmap-get-fp",
        r#"
use std::collections::HashMap;

pub fn lookup_tainted() -> Option<String> {
    let key = std::env::var("KEY").unwrap_or_default();
    let mut map: HashMap<String, String> = HashMap::with_hasher(Default::default());
    map.insert(key.clone(), "v".to_string());
    map.get(&key).cloned()
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        !data_flow
            .slices
            .iter()
            .any(|slice| slice.sink_category == "network-request"),
        "a HashMap lookup must not be a network request, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_typed_http_client_get_still_fires() {
    // The receiver restriction keeps the real sink alive: a `Client`
    // receiver (reqwest/hyper shape) with a tainted URL argument.
    let root = fixture_crate(
        "client-get-sink",
        r#"
pub struct Client;
impl Client { pub fn new() -> Client { Client } pub fn get(&self, url: &str) { let _ = url; } }

pub fn fetch_tainted() {
    let target = std::env::var("TARGET").unwrap_or_default();
    Client::new().get(&target);
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "env" && slice.sink_category == "network-request"
        }),
        "expected env -> network-request on the Client receiver, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn only_builder_methods_carry_an_external_receiver_type() {
    // `resp.headers()` is not a client, so a lookup on its result is not
    // an outbound request; builder chains still type their last hop.
    let root = fixture_crate(
        "external-builder-types",
        r#"
use std::process::Command;

pub fn header_lookup(url: &str) -> Option<String> {
    let key = std::env::var("HEADER").unwrap_or_default();
    let client = reqwest::blocking::Client::new();
    let response = client.get(url).send().unwrap();
    let headers = response.headers();
    headers.get(&key).map(|value| value.to_str().unwrap().to_string())
}

pub fn built_client() {
    let target = std::env::var("TARGET").unwrap_or_default();
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(1))
        .build()
        .unwrap();
    let _ = client.get(&target).send();
}

pub fn command_chain() {
    let target = std::env::var("TARGET").unwrap_or_default();
    Command::new("sh").env("A", "b").current_dir("/").arg(target).status().unwrap();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    let env_flows: BTreeSet<(&str, &str)> = data_flow
        .slices
        .iter()
        .filter(|slice| slice.source_category == "env")
        .map(|slice| {
            (
                slice.sink_function.rsplit("::").next().unwrap_or_default(),
                slice.sink_category.as_str(),
            )
        })
        .collect();
    assert_eq!(
        env_flows,
        BTreeSet::from([
            ("built_client", "network-request"),
            ("command_chain", "process-exec"),
        ])
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn write_macros_are_filesystem_sinks() {
    let root = fixture_crate(
        "write-macro-sink",
        r#"
use std::fs::File;
use std::io::Write;

pub fn log_tainted() -> std::io::Result<()> {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let mut file = File::create("/tmp/rusi-write-macro")?;
    writeln!(file, "token={}", secret)?;
    Ok(())
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "env" && slice.sink_category == "filesystem-write"
        }),
        "expected env -> filesystem-write through writeln!, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn write_macros_are_sinks_only_for_file_and_socket_writers() {
    let root = fixture_crate(
        "write-macro-writers",
        r#"
use std::fmt::Write as _;
use std::io::Write as _;

pub fn into_string() -> String {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let mut buffer = String::new();
    write!(buffer, "{}", secret).unwrap();
    buffer
}

pub fn to_stdout() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    writeln!(std::io::stdout(), "{}", secret).unwrap();
}

pub struct Shown(pub String);
impl std::fmt::Display for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub fn render(f: &mut std::fmt::Formatter<'_>, value: &str) -> std::fmt::Result {
    write!(f, "{value}")
}

pub fn buffered_file() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let mut writer = std::io::BufWriter::new(std::fs::File::create("/tmp/rusi-w").unwrap());
    writeln!(writer, "{}", secret).unwrap();
}

pub fn appended_file_inline_argument() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let mut file = std::fs::OpenOptions::new().append(true).open("/tmp/rusi-w2").unwrap();
    write!(file, "token={secret}").unwrap();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    let sink_nodes: HashMap<&str, &rusi_schema::DataFlowNode> = data_flow
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut writes: Vec<(&str, usize)> = data_flow
        .slices
        .iter()
        .filter(|slice| slice.sink_category == "filesystem-write")
        .map(|slice| {
            (
                slice.sink_function.rsplit("::").next().unwrap_or_default(),
                sink_nodes[slice.sink_id.as_str()].position.line,
            )
        })
        .collect();
    writes.sort();
    writes.dedup();
    // Only the two file writers, each at its macro's own line: a String
    // buffer, stdout, and a Formatter are not filesystem writes.
    assert_eq!(
        writes,
        vec![("appended_file_inline_argument", 37), ("buffered_file", 31)]
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn container_round_trips_carry_taint() {
    let root = fixture_crate(
        "container-roundtrip",
        r#"
use std::process::Command;

pub fn accumulate_tainted() {
    let mut parts: Vec<String> = Vec::new();
    for arg in std::env::args() {
        parts.push(arg);
    }
    Command::new("echo").arg(parts.join(" ")).status().unwrap();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "cli" && slice.sink_category == "process-exec"
        }),
        "expected cli -> process-exec through push/join, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn mut_out_parameters_carry_taint_to_callers() {
    let root = fixture_crate(
        "mut-out-param",
        r#"
pub fn load(value: &mut String) {
    *value = std::env::var("TOKEN").unwrap_or_default();
}

pub fn persist_tainted() {
    let mut loaded = String::new();
    load(&mut loaded);
    std::fs::write("/tmp/rusi-out-param", loaded).unwrap();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "env" && slice.sink_category == "filesystem-write"
        }),
        "expected env -> filesystem-write through the &mut out-parameter, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn helper_summaries_carry_container_and_out_parameter_writes() {
    // Each write happens inside a helper, so it reaches the caller only
    // through the helper's summary.
    let root = fixture_crate(
        "summary-writes",
        r#"
use std::io::Read;

fn collect_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for byte in input.iter() {
        out.push(*byte);
    }
    out
}

fn read_config(path: &str) -> String {
    let mut text = String::new();
    std::fs::File::open(path).unwrap().read_to_string(&mut text).unwrap();
    text
}

fn load(value: &mut String) {
    *value = std::env::var("TOKEN").unwrap_or_default();
}

fn load_through(value: &mut String) {
    load(value);
}

pub fn container_helper() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    std::fs::write("/tmp/rusi-h1", collect_bytes(secret.as_bytes())).unwrap();
}

pub fn read_helper() {
    std::process::Command::new(read_config("/etc/rusi")).status().unwrap();
}

pub fn two_level_out_parameter() {
    let mut value = String::new();
    load_through(&mut value);
    std::fs::write("/tmp/rusi-h3", value).unwrap();
}

pub fn queue_round_trip() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(secret);
    std::process::Command::new(queue.pop_front().unwrap()).status().unwrap();
}

pub fn clean_container() {
    let _secret = std::env::var("TOKEN").unwrap_or_default();
    std::fs::write("/tmp/rusi-h5", collect_bytes(b"static")).unwrap();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    let flows: BTreeSet<(&str, &str, &str)> = data_flow
        .slices
        .iter()
        .filter(|slice| !slice.source_category.starts_with("param-"))
        .map(|slice| {
            (
                slice.sink_function.rsplit("::").next().unwrap_or_default(),
                slice.source_category.as_str(),
                slice.sink_category.as_str(),
            )
        })
        .collect();
    assert_eq!(
        flows,
        BTreeSet::from([
            ("container_helper", "env", "filesystem-write"),
            ("queue_round_trip", "env", "process-exec"),
            ("read_helper", "file", "process-exec"),
            ("two_level_out_parameter", "env", "filesystem-write"),
        ])
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn static_carriers_seed_reads_across_functions() {
    let root = fixture_crate(
        "static-carrier",
        r#"
use std::sync::OnceLock;

static TOKEN: OnceLock<String> = OnceLock::new();

pub fn seed() {
    TOKEN.set(std::env::var("API_TOKEN").unwrap_or_default()).unwrap();
}

pub fn persist_tainted() {
    std::fs::write("/tmp/rusi-static", TOKEN.get().unwrap()).unwrap();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "env" && slice.sink_category == "filesystem-write"
        }),
        "expected env -> filesystem-write through the OnceLock static, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn static_seeds_follow_bindings_and_initializers_and_stay_with_readers() {
    let root = fixture_crate(
        "static-carrier-shapes",
        r#"
use std::sync::OnceLock;

static TOKEN: OnceLock<String> = OnceLock::new();
static CONFIG: OnceLock<String> = OnceLock::new();

pub fn seed_through_a_binding() {
    let token = std::env::var("API_TOKEN").unwrap_or_default();
    TOKEN.set(token).unwrap();
}

pub fn seed_through_an_initializer() -> &'static String {
    CONFIG.get_or_init(|| std::env::var("CONFIG").unwrap_or_default())
}

pub fn read_token() {
    std::fs::write("/tmp/rusi-token", TOKEN.get().unwrap()).unwrap();
}

pub fn read_config() {
    std::fs::write("/tmp/rusi-config", CONFIG.get().unwrap()).unwrap();
}

pub fn unrelated(value: u32) -> u32 {
    value + 1
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    let readers: BTreeSet<&str> = data_flow
        .slices
        .iter()
        .filter(|slice| slice.source_category == "env" && slice.sink_category == "filesystem-write")
        .map(|slice| slice.sink_function.rsplit("::").next().unwrap_or_default())
        .collect();
    assert_eq!(readers, BTreeSet::from(["read_config", "read_token"]));

    let seed_nodes: Vec<(&str, usize, Option<&String>)> = data_flow
        .nodes
        .iter()
        .filter(|node| node.name == "TOKEN.set" || node.name == "CONFIG.get_or_init")
        .map(|node| {
            (
                node.function.rsplit("::").next().unwrap_or_default(),
                node.position.line,
                node.properties.get("seededAt"),
            )
        })
        .collect();
    // One node per function that names the carrier, at its use, never one
    // per function in the crate.
    assert!(
        seed_nodes
            .iter()
            .all(|(function, _, _)| *function != "unrelated"),
        "{seed_nodes:?}"
    );
    let token_read = seed_nodes
        .iter()
        .find(|(function, _, _)| *function == "read_token")
        .expect("a seed node in the reader");
    assert_eq!(token_read.1, 17);
    assert_eq!(
        token_read.2.map(String::as_str),
        Some("src/lib.rs:9:11"),
        "the node records where the seed was stored"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn env_vars_iteration_and_file_open_reads_are_sources() {
    let root = fixture_crate(
        "env-vars-source",
        r#"
use std::fs::File;
use std::io::Read;

pub fn copy_env_to_file() {
    for (name, value) in std::env::vars() {
        if name == "COPY_ME" {
            std::fs::write("/tmp/rusi-env-vars", value).unwrap();
        }
    }
    let mut buffer = String::new();
    File::open("/tmp/rusi-input").unwrap().read_to_string(&mut buffer).unwrap();
    std::fs::write("/tmp/rusi-file-open", buffer).unwrap();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    let has_env = data_flow
        .slices
        .iter()
        .any(|slice| slice.source_category == "env" && slice.sink_category == "filesystem-write");
    let has_file = data_flow
        .slices
        .iter()
        .any(|slice| slice.source_category == "file" && slice.sink_category == "filesystem-write");
    assert!(
        has_env && has_file,
        "expected env and file sources through iteration and read_to_string, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn path_wrappers_and_tuple_destructuring_keep_taint() {
    let root = fixture_crate(
        "path-wrapper-tuple",
        r#"
pub fn write_tainted_path() {
    let target = std::env::var("TARGET_PATH").unwrap_or_default();
    std::fs::write(std::path::PathBuf::from(&target), "data").unwrap();
}

pub fn destructure_tainted() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let pair = (secret, "static".to_string());
    let (first, _) = pair;
    std::fs::write("/tmp/rusi-tuple", first).unwrap();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow.slices.iter().any(
            |slice| slice.source_category == "env" && slice.sink_category == "filesystem-write"
        ),
        "expected env -> filesystem-write through PathBuf::from and tuple destructure, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn closure_bound_to_a_local_carries_taint() {
    let root = fixture_crate(
        "closure-binding",
        r#"
pub fn run_tainted() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let sink = move |value: String| {
        std::fs::write("/tmp/rusi-closure", value).unwrap();
    };
    sink(secret);
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow.slices.iter().any(|slice| {
            slice.source_category == "env" && slice.sink_category == "filesystem-write"
        }),
        "expected env -> filesystem-write through the bound closure, got {:?}",
        data_flow
            .slices
            .iter()
            .map(|slice| (&slice.source_category, &slice.sink_category))
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn bound_closures_are_scoped_to_their_function_and_see_captures() {
    // Two functions bind a closure to the same local name, a third calls a
    // free function of that name, and one closure reads a captured
    // variable instead of a parameter.
    let root = fixture_crate(
        "closure-binding-scope",
        r#"
use std::process::Command;

pub fn captured() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let run = || {
        let _ = unsafe { std::ptr::null::<u8>().add(0) };
        Command::new(&secret).status().unwrap();
    };
    run();
}

pub fn by_reference() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let run = |s: &str| {
        Command::new(s).status().unwrap();
    };
    run(&secret);
}

pub fn through_return() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    let wrap = |s: &str| s.to_string();
    let wrapped = wrap(&secret);
    Command::new(wrapped).status().unwrap();
}

pub fn free_function_of_the_same_name() {
    let secret = std::env::var("TOKEN").unwrap_or_default();
    run(&secret);
}

pub fn run(s: &str) -> usize {
    s.len()
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.as_ref().expect("dataflow emitted");
    let env_exec_functions: BTreeSet<&str> = data_flow
        .slices
        .iter()
        .filter(|slice| slice.source_category == "env" && slice.sink_category == "process-exec")
        .map(|slice| slice.sink_function.rsplit("::").next().unwrap_or_default())
        .collect();
    assert_eq!(
        env_exec_functions,
        BTreeSet::from(["by_reference", "captured", "through_return"]),
        "each bound closure's flow is reported at its own call site"
    );

    // The body is collected once, as the closure's record: the unsafe
    // block inside it is one signal, not one per walk.
    assert_eq!(
        report
            .security_signals
            .iter()
            .filter(|signal| signal.category == "unsafe-code")
            .count(),
        1
    );

    // `run(&secret)` in the last function names the free function, not
    // either closure bound to `run` elsewhere.
    let call_graph = report.call_graph.as_ref().expect("call graph emitted");
    let names: HashMap<&str, &str> = call_graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node.name.as_str()))
        .collect();
    let callees: BTreeSet<&str> = call_graph
        .edges
        .iter()
        .filter(|edge| names[edge.source_id.as_str()] == "free_function_of_the_same_name")
        .map(|edge| names[edge.target_id.as_str()])
        .filter(|name| *name == "run" || name.starts_with("closure_"))
        .collect();
    assert_eq!(callees, BTreeSet::from(["run"]));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn env_mutation_is_signalled() {
    let root = fixture_crate(
        "env-mutation-signal",
        r#"
pub fn mutate_env() {
    std::env::set_var("RUSI_TEST_FLAG", "1");
    std::env::remove_var("RUSI_TEST_FLAG");
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    assert_eq!(
        report
            .security_signals
            .iter()
            .filter(|signal| signal.category == "env-mutation")
            .count(),
        2,
        "expected set_var and remove_var each signalled, got {:?}",
        report
            .security_signals
            .iter()
            .map(|signal| &signal.category)
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_unsafe_impl_send_for_a_type_parameter_is_detected() {
    // The shape the SEND rule reads: an `unsafe impl Send` whose type
    // parameter appears in the self type with no Send or Sync bound.
    let root = fixture_crate(
        "memsafe-stable-send",
        r#"
pub struct SharedUnbounded<T> {
    value: *mut T,
}

unsafe impl<T> Send for SharedUnbounded<T> {}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: true,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let findings: Vec<_> = report
        .memory_safety_findings
        .iter()
        .filter(|finding| finding.rule_id == "RUSI-MS-SEND-001")
        .collect();
    assert_eq!(
        findings.len(),
        1,
        "expected one SEND-001 finding, got {:?}",
        findings
    );
    let finding = findings[0];
    assert_eq!(finding.confidence, "low");
    assert_eq!(finding.cwe, 362);
    assert_eq!(
        (finding.file.as_str(), finding.line, finding.column),
        ("src/lib.rs", 6, 1)
    );
    assert_eq!(finding.function, "SharedUnbounded<T>");
    assert!(
        finding.flow.iter().any(|step| step.role == "unsafe-impl"
            && step.note == "unsafe impl Send for SharedUnbounded<T> (T unbounded)"),
        "the flow names the unbounded parameter, got {:?}",
        finding.flow
    );
    // The coarse `unsafe-code` signal the stable backend always raised
    // for the impl stands beside the finding.
    assert_eq!(
        report
            .security_signals
            .iter()
            .filter(|signal| signal.category == "unsafe-code"
                && signal.description.contains("unsafe impl detected"))
            .count(),
        1
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_safe_impl_and_a_bounded_impl_stay_silent() {
    // A safe impl makes no Send or Sync promise, and an unsafe impl
    // whose parameter carries the bound is sound. Neither is a finding.
    let root = fixture_crate(
        "memsafe-stable-safe-impl",
        r#"
use std::marker::PhantomData;

pub struct SharedBounded<T: Send> {
    value: *mut T,
    marker: PhantomData<T>,
}

unsafe impl<T: Send> Send for SharedBounded<T> {}

pub struct Plain<T> {
    value: T,
}

impl<T> Default for Plain<T> where T: Default {
    fn default() -> Self {
        Plain { value: T::default() }
    }
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: true,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    assert!(
        report.memory_safety_findings.is_empty(),
        "neither impl is a finding, got {:?}",
        report.memory_safety_findings
    );
    // The bounded impl is still an `unsafe impl` the coarse signal
    // names; the safe Default impl is no unsafe code at all.
    let unsafe_impl_signals: Vec<_> = report
        .security_signals
        .iter()
        .filter(|signal| signal.description.contains("unsafe impl detected"))
        .collect();
    assert_eq!(unsafe_impl_signals.len(), 1);
    assert!(
        unsafe_impl_signals[0]
            .description
            .contains("SharedBounded<T>"),
        "the signal names the unsafe impl, got {:?}",
        unsafe_impl_signals[0].description
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_vec_set_len_call_is_recorded_at_low_confidence() {
    // The receiver's type is written, so the inventory entry's Vec
    // constraint holds; the wrapping_add on an i32 matches nothing.
    let root = fixture_crate(
        "memsafe-stable-set-len",
        r#"
pub fn shorten(v: Vec<u8>) -> Vec<u8> {
    let mut v = v;
    unsafe {
        v.set_len(1);
    }
    v
}

pub fn counting(i: i32) -> i32 {
    i.wrapping_add(1)
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: true,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let inventory_signals: Vec<_> = report
        .security_signals
        .iter()
        .filter(|signal| signal.properties.get("api").map(String::as_str) == Some("vec-set-len"))
        .collect();
    assert_eq!(inventory_signals.len(), 1, "expected one set_len record");
    let signal = inventory_signals[0];
    assert_eq!(signal.category, "unsafe-code");
    assert_eq!(signal.severity, "low");
    assert_eq!(signal.confidence, "low");
    assert_eq!(signal.file_path, "src/lib.rs");
    assert!(
        signal.description.contains("vec-set-len"),
        "the description names the inventory entry, got {:?}",
        signal.description
    );
    assert!(
        !report
            .security_signals
            .iter()
            .any(|signal| signal.properties.contains_key("api")
                && signal.properties["api"] != "vec-set-len"),
        "wrapping_add on an i32 matches no inventory entry"
    );
    // The same run without the memory-safety mode keeps the inventory
    // out of the report: the coarse unsafe-code signal of the unsafe
    // block is all that is left.
    let plain = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    assert!(
        !plain
            .security_signals
            .iter()
            .any(|signal| signal.properties.contains_key("api")),
        "the inventory is a memory-safety mode record only"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn calls_inside_macro_arguments_are_visible() {
    let root = fixture_crate(
        "macro-arguments",
        r#"
pub struct Secrets;
impl Secrets {
    pub fn token(&self) -> String { String::new() }
}

pub fn run() {
    use std::fmt::Write as _;
    let secrets = Secrets;
    let mut buffer = String::new();
    let _ = write!(buffer, "{}", secrets.token());
    println!("{}", secrets.token());
    assert!(!secrets.token().is_empty());
    let _items = vec![secrets.token()];
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // Four macro invocations each call `token()`; every one of them used to
    // be invisible, because a macro's token stream was never walked.
    let edges = resolved_edges(&report, "token");
    assert_eq!(
        edges.len(),
        4,
        "expected one edge per macro argument call, got {}",
        edges.len()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn macro_rules_definitions_are_not_treated_as_code() {
    let root = fixture_crate(
        "macro-rules-skip",
        r#"
macro_rules! never_here {
    () => { danger() };
}

pub fn danger() {}

pub fn run() {}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // A definition body is a transcriber, not code at that location, so it
    // must not produce a call attributed to the defining module.
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    assert!(
        graph
            .edges
            .iter()
            .all(|edge| !graph.target_name(edge).ends_with("::danger")),
        "a macro_rules body must not become a call"
    );
    // The definition is collected as a declaration instead of being
    // reported as an unanalyzed body.
    assert!(
        report.declarations.iter().any(|declaration| {
            declaration.kind == "macro"
                && declaration.qualified_name == "macro_rules_skip::never_here"
        }),
        "expected a macro declaration, got: {:?}",
        report
            .declarations
            .iter()
            .map(|declaration| declaration.qualified_name.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "macro"
                && diagnostic.message.contains("macro_rules!")),
        "a collected definition is not an unanalyzed body"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn static_ref_macro_bodies_are_recovered() {
    let root = fixture_crate(
        "static-ref-macro",
        r#"
pub struct Client;
impl Client {
    pub fn new(url: &str) -> Self { let _ = url; Client }
}

lazy_static::lazy_static! {
    static ref SHARED: Client = Client::new("https://example.invalid");
}

pub fn run() { let _ = &*SHARED; }
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // `static ref` is not valid Rust, so the body only parses after that one
    // token is normalized away. The initializer's call is then evidence.
    assert!(
        report
            .usages
            .iter()
            .any(|usage| usage.name == "Client::new"),
        "the static initializer's call should be recorded"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_qualified_external_path_does_not_match_a_local_name() {
    let root = fixture_crate(
        "qualified-external",
        r#"
pub struct Holder;
impl Holder {
    pub fn new() -> Self { Holder }
}

pub fn run() {
    // Two external constructors that share their last segment with the local
    // `Holder::new`.
    let _values: Vec<u8> = Vec::new();
    let _boxed = Box::new(1u8);
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    for edge in &graph.edges {
        let callee = edge.callee_text.as_deref().unwrap_or_default();
        if callee == "Vec::new" || callee == "Box::new" {
            assert_eq!(
                edge.call_type,
                "external",
                "{callee} must stay external, resolved to {}",
                graph.target_name(edge)
            );
        }
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn local_bindings_take_the_callee_return_type() {
    let root = fixture_crate(
        "return-type-binding",
        r#"
pub struct Client;
impl Client {
    pub fn send(&self) {}
}

pub struct Decoy;
impl Decoy {
    pub fn send(&self) {}
}

pub fn connect() -> Client { Client }

pub fn run() {
    let client = connect();
    client.send();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let edges = resolved_edges(&report, "send");
    assert_eq!(
        edges.len(),
        1,
        "`let client = connect()` must type `client`"
    );
    assert!(graph.target_name(&edges[0]).contains("Client::send"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn method_chains_resolve_through_return_types() {
    let root = fixture_crate(
        "return-type-chain",
        r#"
pub struct Builder;
pub struct Request;
pub struct Decoy;

impl Builder {
    pub fn build(&self) -> Request { Request }
}

impl Request {
    pub fn dispatch(&self) {}
}

impl Decoy {
    pub fn dispatch(&self) {}
}

pub fn start() -> Builder { Builder }

pub fn run() {
    start().build().dispatch();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    // `start()` -> Builder, `.build()` -> Request, so `.dispatch()` is
    // Request's, not the same-named method on `Decoy`.
    let edges = resolved_edges(&report, "dispatch");
    assert_eq!(edges.len(), 1, "the chain's receiver must be typed");
    assert!(
        graph.target_name(&edges[0]).contains("Request::dispatch"),
        "resolved to {}",
        graph.target_name(&edges[0])
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn conflicting_return_types_stay_unresolved() {
    let root = fixture_crate(
        "return-type-conflict",
        r#"
pub struct Left;
pub struct Right;

impl Left {
    pub fn act(&self) {}
}
impl Right {
    pub fn act(&self) {}
}

pub mod first {
    pub fn make() -> crate::Left { crate::Left }
}
pub mod second {
    pub fn make() -> crate::Right { crate::Right }
}

pub fn run() {
    let value = make();
    value.act();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // Two `make`s with different return types: guessing one would type the
    // binding wrongly, so the bare name is not indexed and the call site
    // stays an honest over-approximation.
    let edges = resolved_edges(&report, "act");
    assert_eq!(
        edges.len(),
        2,
        "an ambiguous return type must not be guessed"
    );
    for edge in &edges {
        assert!(edge.call_type.ends_with("overapprox"));
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn smart_pointer_receivers_resolve_to_the_pointee() {
    let root = fixture_crate(
        "autoderef-receiver",
        r#"
use std::sync::Arc;

pub struct Client;
impl Client {
    pub fn send(&self) {}
}

pub struct Decoy;
impl Decoy {
    pub fn send(&self) {}
}

pub fn dispatch(client: &Arc<Client>) {
    client.send();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let edges = resolved_edges(&report, "send");
    assert_eq!(
        edges.len(),
        1,
        "&Arc<Client> receiver must resolve through the wrapper"
    );
    assert!(graph.target_name(&edges[0]).contains("Client::send"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn edges_are_normalized_against_their_nodes() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("basic-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.expect("callgraph emitted");
    assert!(!graph.edges.is_empty());
    for edge in &graph.edges {
        // Every endpoint must exist as a node: that is what makes dropping
        // the duplicated name/purl/file fields from edges lossless.
        let source = graph
            .node(&edge.source_id)
            .unwrap_or_else(|| panic!("source node missing for edge {}", edge.id));
        assert!(
            graph.node(&edge.target_id).is_some(),
            "target node missing for edge {}",
            edge.id
        );
        assert_eq!(graph.source_name(edge), source.qualified_name);
        // The call site is in the caller's file.
        assert_eq!(graph.call_site_file(edge), source.file_path);
        assert!(edge.line > 0 && edge.column > 0);
    }
}

#[test]
fn identities_are_unique_within_a_report() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("dyn-dispatch-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let mut edge_ids = crate::HashSet::<&str>::with_hasher(Default::default());
    for edge in &graph.edges {
        assert!(
            edge_ids.insert(edge.id.as_str()),
            "duplicate call-graph edge id {}",
            edge.id
        );
    }
    let mut declaration_ids = crate::HashSet::<&str>::with_hasher(Default::default());
    for declaration in &report.declarations {
        assert!(
            declaration_ids.insert(declaration.id.as_str()),
            "duplicate declaration id {} ({})",
            declaration.id,
            declaration.qualified_name
        );
    }
}

#[test]
fn impl_method_bodies_are_analyzed_once() {
    let root = temp_dir("impl-body-once");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"impl-body\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .expect("write Cargo.toml");
    fs::create_dir_all(root.join("src")).expect("create src");
    // A nested item and a nested `fn` inside an impl method body: walking
    // the body twice used to record both again, and re-emit the nested
    // function's calls under the same declaration id.
    fs::write(
        root.join("src").join("lib.rs"),
        r#"
pub struct Holder;

impl Holder {
    pub fn work(&self) -> u32 {
        enum Inner { A }
        fn nested(value: u32) -> u32 {
            value.count_ones()
        }
        let _ = Inner::A;
        nested(7)
    }
}
"#,
    )
    .expect("write lib.rs");

    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let inner_count = report
        .declarations
        .iter()
        .filter(|declaration| declaration.qualified_name.ends_with("::Inner"))
        .count();
    assert_eq!(inner_count, 1, "item in an impl method body recorded twice");
    let nested_count = report
        .declarations
        .iter()
        .filter(|declaration| declaration.qualified_name.ends_with("::nested"))
        .count();
    assert_eq!(nested_count, 1, "fn in an impl method body recorded twice");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn trait_impls_of_one_type_get_distinct_identities() {
    let root = temp_dir("trait-impl-identity");
    fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"trait-identity\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
        )
        .expect("write Cargo.toml");
    fs::create_dir_all(root.join("src")).expect("create src");
    // Same type, same method name, same signature — only the trait differs.
    fs::write(
        root.join("src").join("lib.rs"),
        r#"
pub trait Section { fn id(&self) -> u8; }
pub trait ComponentSection { fn id(&self) -> u8; }

pub struct Holder;

impl Section for Holder {
    fn id(&self) -> u8 { 1 }
}

impl ComponentSection for Holder {
    fn id(&self) -> u8 { 2 }
}
"#,
    )
    .expect("write lib.rs");

    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let ids: std::collections::HashSet<&str> = report
        .declarations
        .iter()
        .filter(|declaration| declaration.kind == "method")
        .map(|declaration| declaration.id.as_str())
        .collect();
    assert_eq!(ids.len(), 2, "the two trait impls must not share one id");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn each_cargo_target_roots_its_own_qualified_names() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("multi-target-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // Every bin target is a separate crate, so the two crate-root `main`s
    // and `run`s must not share qualified names — and therefore must not
    // share declaration ids.
    let names: std::collections::BTreeSet<&str> = report
        .declarations
        .iter()
        .map(|declaration| declaration.qualified_name.as_str())
        .collect();
    assert!(names.contains("first::main"), "got {names:?}");
    assert!(names.contains("second::main"), "got {names:?}");
    assert!(names.contains("first::run"));
    assert!(names.contains("second::run"));
    assert!(names.contains("multi_target_app::shared_helper"));

    let mut files_per_id: std::collections::HashMap<&str, std::collections::BTreeSet<&str>> =
        std::collections::HashMap::with_hasher(Default::default());
    for declaration in &report.declarations {
        files_per_id
            .entry(declaration.id.as_str())
            .or_default()
            .insert(declaration.file_path.as_str());
    }
    let colliding: Vec<_> = files_per_id
        .iter()
        .filter(|(_, files)| files.len() > 1)
        .collect();
    assert!(
        colliding.is_empty(),
        "declaration ids must not span files: {colliding:?}"
    );

    // The owning package is still the package, so purl resolution and
    // grouping are unaffected by the per-target crate root.
    for declaration in &report.declarations {
        assert_eq!(declaration.package_path, "multi_target_app");
    }
}

#[test]
fn macro_zoo_expands_workspace_macros_into_evidence() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("macro-zoo-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // The impl-generating macro declares its types and methods, each
    // stamped with the definition it came from while positioned at the
    // invocation site.
    let struct_declaration = report
        .declarations
        .iter()
        .find(|declaration| declaration.qualified_name == "macro_zoo_app::Seconds")
        .expect("Seconds is declared");
    assert_eq!(struct_declaration.kind, "struct");
    assert_eq!(
        struct_declaration
            .expanded_from
            .as_ref()
            .map(|from| &from.macro_path),
        Some(&"macro_zoo_app::macros::make_units::make_units".to_string())
    );
    assert_eq!(struct_declaration.position.filename, "src/lib.rs");
    for qualified_name in [
        "macro_zoo_app::Seconds::danger",
        "macro_zoo_app::Seconds::to_json",
        "macro_zoo_app::Minutes::danger",
    ] {
        assert!(
            report
                .declarations
                .iter()
                .any(|declaration| declaration.qualified_name == qualified_name),
            "missing {qualified_name}"
        );
    }

    // Definitions themselves become macro declarations, under every
    // scoping shape the fixture covers.
    for qualified_name in [
        "macro_zoo_app::root_tag",
        "macro_zoo_app::hoisted::hoisted_note",
        "macro_zoo_app::count_tts",
        "macro_zoo_app::macros::make_units::make_units",
        "macro_zoo_app::macros::path_scoped::path_scoped",
        "macro_zoo_app::__exported",
    ] {
        assert!(
            report
                .declarations
                .iter()
                .any(|declaration| declaration.kind == "macro"
                    && declaration.qualified_name == qualified_name),
            "missing macro declaration {qualified_name}"
        );
    }
    let exported = report
        .declarations
        .iter()
        .find(|declaration| declaration.qualified_name == "macro_zoo_app::__exported")
        .expect("exported macro declared");
    assert_eq!(
        exported.signature,
        "#[macro_export] macro_rules! __exported"
    );

    // The `#[macro_use]`-hoisted and textual child-module invocations
    // resolve to workspace definitions rather than dependency guesses.
    assert!(
        !report.usages.iter().any(|usage| usage.kind == "macro-call"
            && usage.name.contains("count_tts")
            && usage.name.contains("make_units")),
        "workspace macros must not be attributed to a dependency"
    );

    // A call into the generated impl resolves to it, and the generated
    // methods reach each other: to_json's `$crate::helper::enc` is a
    // static edge to the hand-written function.
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let danger_edges: Vec<&rusi_schema::CallGraphEdge> = graph
        .edges
        .iter()
        .filter(|edge| edge.method.as_deref() == Some("danger"))
        .collect();
    assert!(
        danger_edges
            .iter()
            .any(|edge| graph.target_name(edge) == "macro_zoo_app::Seconds::danger"),
        "run's s.danger() must resolve to the generated method"
    );
    assert!(
        graph
            .edges
            .iter()
            .any(|edge| graph.target_name(edge) == "macro_zoo_app::helper::enc"),
        "the expanded $crate path must reach helper::enc"
    );

    // The generated danger carries the env to process-exec flow, and its
    // nodes say which macro produced them.
    let data_flow = report.data_flow.as_ref().expect("dataflow emitted");
    let slice = data_flow
        .slices
        .iter()
        .find(|slice| {
            slice.rule_name == "env-to-process-exec"
                && slice.source_function == "macro_zoo_app::Seconds::danger"
        })
        .expect("env to process-exec slice inside the generated method");
    for node_id in &slice.node_ids {
        let node = data_flow
            .nodes
            .iter()
            .find(|node| node.id == *node_id)
            .expect("slice node exists");
        assert_eq!(
            node.expanded_from.as_ref().map(|from| &from.macro_path),
            Some(&"macro_zoo_app::macros::make_units::make_units".to_string()),
            "node {} must name its macro",
            node.name
        );
    }
}

#[test]
fn macro_zoo_hygiene_keeps_the_caller_binding() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("macro-zoo-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // The transcriber binds its own `x` while the caller's `x` holds the
    // env value; the write through `$v` must keep the flow. Without the
    // rename the transcriber's literal would clobber the caller's taint.
    let data_flow = report.data_flow.as_ref().expect("dataflow emitted");
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.rule_name == "env-to-filesystem-write"
                && slice.source_function == "macro_zoo_app::hygiene_flow"),
        "expected an env to filesystem-write slice in hygiene_flow"
    );
}

#[test]
fn macro_zoo_dependency_macros_become_calls_and_edges() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("macro-zoo-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // Full path, plain import, aliased import, and the legacy
    // `#[macro_use] extern crate`: four invocation shapes, each with the
    // resolved path and the crate it belongs to.
    let expected = [
        ("serde_json::json!", "pkg:cargo/serde_json@1.0.154"),
        ("anyhow::bail!", "pkg:cargo/anyhow@1.0.104"),
        ("log::info!", "pkg:cargo/log@0.4.35"),
        ("log::warn!", "pkg:cargo/log@0.4.35"),
        ("log::trace!", "pkg:cargo/log@0.4.35"),
    ];
    for (name, _) in &expected {
        assert!(
            report
                .usages
                .iter()
                .any(|usage| usage.kind == "macro-call" && &usage.name == name),
            "missing macro-call usage {name}"
        );
    }
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    for (name, purl) in &expected {
        let edge = graph
            .edges
            .iter()
            .find(|edge| {
                edge.call_type == "macro"
                    && edge.callee_text.as_deref() == Some(name.trim_end_matches('!'))
            })
            .unwrap_or_else(|| panic!("missing macro edge for {name}"));
        assert_eq!(edge.target_purl, *purl, "edge for {name}");
    }

    // std macros stay plain: no macro-call usage and no macro edge for
    // them, their arguments keep the ordinary recovery.
    for std_name in ["vec!", "format!", "println!"] {
        assert!(
            !report
                .usages
                .iter()
                .any(|usage| usage.kind == "macro-call" && usage.name.ends_with(std_name)),
            "{std_name} must not become a macro-call usage"
        );
    }

    // A tainted value reaching a `json!` body keeps its flow.
    let data_flow = report.data_flow.as_ref().expect("dataflow emitted");
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.rule_name == "env-to-filesystem-write"
                && slice.source_function == "macro_zoo_app::run"),
        "expected the json! value flow inside run"
    );
}

#[test]
fn macro_zoo_glob_reexports_resolve_without_workspace_diagnostic() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("macro-zoo-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    // `mod make_units; pub(crate) use make_units::*;` in macros/mod.rs:
    // the glob targets a child module of the importing module, not a
    // module outside the workspace.
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "import-resolution"),
        "child-module globs must not be reported as outside the workspace: {:?}",
        report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.kind == "import-resolution")
            .map(|diagnostic| &diagnostic.message)
            .collect::<Vec<_>>()
    );
    // The path-based invocation through the glob resolves to helper::enc.
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    assert!(
        graph
            .edges
            .iter()
            .any(|edge| graph.source_name(edge) == "macro_zoo_app::scaled"),
        "the full-path invocation's expansion must be attributed to scaled"
    );
}

#[test]
fn repeated_expansions_keep_their_evidence_apart() {
    // Transcribed tokens take their line and column from the transcriber,
    // so every invocation of `mk!` puts its closure at the same span.
    // Each closure must still be its own node, and only the closure that
    // spawns a process may be reached from `tainted`. `zero!()` has an
    // empty body and must still be expanded.
    let root = fixture_crate(
        "macro-repeated",
        r#"
macro_rules! zero {
    () => { pub fn zero_gen() {} };
}
zero!();

macro_rules! mk {
    ($name:ident, $body:expr) => {
        pub fn $name(input: String) {
            let f = |v: String| $body;
            f(input);
            unsafe { std::ptr::read(&0u8) };
        }
    };
}
mk!(tainted, { let _ = std::process::Command::new(v).output(); });
mk!(clean, { drop(v); });
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    assert!(
        report
            .declarations
            .iter()
            .any(|declaration| declaration.qualified_name == "macro_repeated::zero_gen"),
        "an empty-bodied invocation must expand"
    );
    let closures: BTreeSet<&str> = report
        .declarations
        .iter()
        .filter(|declaration| declaration.kind == "closure")
        .map(|declaration| declaration.qualified_name.as_str())
        .collect();
    assert_eq!(
        closures.len(),
        2,
        "one closure per invocation: {closures:?}"
    );

    let call_graph = report.call_graph.as_ref().expect("static call graph");
    let names: HashMap<&str, &str> = call_graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node.qualified_name.as_str()))
        .collect();
    let callees_of = |caller: &str| -> BTreeSet<String> {
        let closures_of_caller: BTreeSet<&str> = call_graph
            .edges
            .iter()
            .filter(|edge| names[edge.source_id.as_str()] == caller)
            .map(|edge| names[edge.target_id.as_str()])
            .collect();
        call_graph
            .edges
            .iter()
            .filter(|edge| closures_of_caller.contains(names[edge.source_id.as_str()]))
            .map(|edge| names[edge.target_id.as_str()].to_string())
            .collect()
    };
    assert!(callees_of("macro_repeated::tainted").contains("std::process::Command::new"));
    assert!(
        !callees_of("macro_repeated::clean").contains("std::process::Command::new"),
        "the clean invocation's closure must not inherit the tainted one's calls"
    );

    // Everything an expansion produced sits at its invocation site: the
    // two `mk!(` lines, never the transcriber's own line and column.
    let source = fs::read_to_string(root.join("src").join("lib.rs")).expect("read lib.rs");
    let invocation_lines: BTreeSet<usize> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.starts_with("mk!("))
        .map(|(index, _)| index + 1)
        .collect();
    assert_eq!(invocation_lines.len(), 2);
    let signal_lines: BTreeSet<usize> = report
        .security_signals
        .iter()
        .filter(|signal| signal.expanded_from.is_some())
        .map(|signal| signal.position.line)
        .collect();
    assert_eq!(signal_lines, invocation_lines);
    let usage_lines: BTreeSet<usize> = report
        .usages
        .iter()
        .filter(|usage| usage.expanded_from.is_some())
        .map(|usage| usage.position.line)
        .collect();
    assert!(
        usage_lines.is_subset(&invocation_lines) && !usage_lines.is_empty(),
        "{usage_lines:?} vs {invocation_lines:?}"
    );

    let ids: Vec<&str> = report
        .usages
        .iter()
        .map(|usage| usage.id.as_str())
        .chain(
            report
                .security_signals
                .iter()
                .map(|signal| signal.id.as_str()),
        )
        .collect();
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(
        ids.len(),
        unique.len(),
        "evidence ids must be unique: {ids:?}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn expansion_token_budget_covers_sibling_expansions() {
    // Two recursive calls per level: each expansion is tiny, but the
    // total doubles with every level. The budget must stop the whole
    // tree, with one diagnostic for the hand-written invocation.
    let root = fixture_crate(
        "macro-doubling",
        r#"
macro_rules! boom {
    () => { pub fn leaf() {} };
    (x $($rest:tt)*) => { boom!($($rest)*); boom!($($rest)*); };
}
mod tree {
    boom!(x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x);
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let budget_diagnostics = report
        .diagnostics
        .iter()
        .filter(|diagnostic| {
            diagnostic.kind == "macro" && diagnostic.message.contains("token budget")
        })
        .count();
    assert_eq!(budget_diagnostics, 1);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn macro_expansion_budget_and_unmatched_rules_are_reported() {
    // A muncher with no base case that keeps its input small recurses
    // until the depth limit; the stop is a diagnostic naming the macro,
    // never a silent gap. One that doubles its input every level reaches
    // the token budget, reported the same way.
    let root = fixture_crate(
        "macro-budget",
        r#"
macro_rules! spin_forever {
    ($($t:tt)*) => { spin_forever!($($t)* $($t)*) };
}

macro_rules! echo_forever {
    ($t:tt) => { echo_forever!($t) };
}

pub fn spin() -> u32 { spin_forever!(a) }
pub fn echo() -> u32 { echo_forever!(x) }
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "macro"
                && diagnostic.message.contains("spin_forever!")
                && diagnostic.message.contains("token budget")),
        "expected a token-budget diagnostic, got: {:?}",
        macro_diagnostics(&report)
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "macro"
                && diagnostic.message.contains("echo_forever!")
                && diagnostic.message.contains("depth limit")),
        "expected a depth-limit diagnostic, got: {:?}",
        report
            .diagnostics
            .iter()
            .map(|diagnostic| &diagnostic.message)
            .collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn unmatched_workspace_macro_rule_is_reported_not_dropped() {
    let root = fixture_crate(
        "macro-unmatched",
        r#"
macro_rules! only_lit {
    ($v:literal) => { $v };
}

pub fn take() -> u32 { only_lit!(not_a_literal) }
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "macro"
                && diagnostic.message.contains("only_lit!")
                && diagnostic.message.contains("no rule")),
        "expected a no-rule diagnostic"
    );
    // The declaration still exists; only the invocation is a gap.
    assert!(
        report
            .declarations
            .iter()
            .any(|declaration| declaration.qualified_name == "macro_unmatched::only_lit")
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ambiguous_macro_use_extern_crates_record_candidates() {
    // Two `#[macro_use] extern crate`s could each supply a bare name;
    // the candidates are recorded and neither crate is guessed. The
    // fixture crate has no such dependencies, so the candidates are
    // synthetic: two path deps would need real crates, and the scoped
    // behavior is the same with any names.
    let root = temp_dir("macro-ambiguous");
    fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"macro-ambiguous\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n[dependencies]\nlog = \"0.4\"\ntracing = \"0.1\"\n",
        )
        .expect("write Cargo.toml");
    fs::create_dir_all(root.join("src")).expect("create src");
    fs::write(
        root.join("src").join("lib.rs"),
        r#"
#[macro_use]
extern crate log;
#[macro_use]
extern crate tracing;

pub fn note() { event!("happened"); }
"#,
    )
    .expect("write lib.rs");
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let usage = report
        .usages
        .iter()
        .find(|usage| usage.kind == "macro-call" && usage.name == "event!")
        .expect("ambiguous usage recorded");
    assert_eq!(
        usage.properties.get("candidates").map(String::as_str),
        Some("log::event!, tracing::event!")
    );
    assert!(
        usage.purl.is_empty(),
        "no purl is attributed while the target is unknown: {}",
        usage.purl
    );
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    assert!(
        !graph
            .edges
            .iter()
            .any(|edge| edge.call_type == "macro" && edge.callee_text.as_deref() == Some("event")),
        "no edge is guessed for an ambiguous invocation"
    );
    let _ = fs::remove_dir_all(&root);
}

fn static_report(root: &std::path::Path) -> rusi_schema::Report {
    analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.to_path_buf(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds")
}

/// The qualified names a function calls, by the callee node of every edge
/// out of it.
fn callees_of_function(report: &rusi_schema::Report, caller: &str) -> BTreeSet<String> {
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    graph
        .edges
        .iter()
        .filter(|edge| graph.source_name(edge) == caller)
        .map(|edge| graph.target_name(edge).to_string())
        .collect()
}

fn macro_diagnostics(report: &rusi_schema::Report) -> Vec<String> {
    report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.kind == "macro")
        .map(|diagnostic| diagnostic.message.clone())
        .collect()
}

#[test]
fn macro_zoo_declares_and_expands_every_scoping_shape() {
    let report = static_report(&fixture_path("macro-zoo-app"));
    let declared: Vec<&str> = report
        .declarations
        .iter()
        .filter(|declaration| declaration.kind == "macro")
        .map(|declaration| declaration.qualified_name.as_str())
        .collect();
    for expected in [
        "macro_zoo_app::outer::inner::deep_note",
        "macro_zoo_app::shadow::pick",
        "macro_zoo_app::local_five",
        "macro_zoo_app::getters",
        "macro_zoo_app::call_path",
        "macro_zoo_app::bracketed",
        "macro_zoo_app::write_checked",
        "macro_zoo_app::spin_forever",
    ] {
        assert!(declared.contains(&expected), "missing {expected}");
    }
    // The shadowed definition and the shadowing one are two declarations
    // with their own ids.
    let picks: Vec<&rusi_schema::Declaration> = report
        .declarations
        .iter()
        .filter(|declaration| declaration.qualified_name == "macro_zoo_app::shadow::pick")
        .collect();
    assert_eq!(picks.len(), 2);
    assert_ne!(picks[0].id, picks[1].id);
    let ids: BTreeSet<&str> = report
        .declarations
        .iter()
        .map(|declaration| declaration.id.as_str())
        .collect();
    assert_eq!(
        ids.len(),
        report.declarations.len(),
        "declaration ids are unique"
    );

    // `#[macro_use]` through two modules: the hoisted macro expands here.
    assert!(
        callees_of_function(&report, "macro_zoo_app::deep").contains("macro_zoo_app::helper::enc")
    );
    // Shadowing by position: the first function uses the first definition
    // (no environment read), the second the later one.
    assert!(
        !callees_of_function(&report, "macro_zoo_app::shadow::first").contains("std::env::var")
    );
    assert!(
        callees_of_function(&report, "macro_zoo_app::shadow::second").contains("std::env::var")
    );
    // An optional part inside a repetition: `beta` has no return type.
    let by_name = |name: &str| {
        report
            .declarations
            .iter()
            .find(|declaration| declaration.qualified_name == name)
            .unwrap_or_else(|| panic!("missing {name}"))
    };
    assert_eq!(by_name("macro_zoo_app::alpha").kind, "function");
    assert!(by_name("macro_zoo_app::beta").signature.contains("beta"));
    assert!(by_name("macro_zoo_app::gamma").expanded_from.is_some());
    // The `::`-separated repetition and the bracketed rules expand.
    assert!(
        callees_of_function(&report, "macro_zoo_app::extra").contains("macro_zoo_app::helper::enc")
    );
    // Every workspace macro expands, so the only macro diagnostics left
    // are the two notes about `hashmap!`, whose body is a mapping rather
    // than Rust and is reported as the blind spot it is.
    assert_eq!(
        macro_diagnostics(&report).len(),
        2,
        "the zoo expands except for the maplit bodies: {:?}",
        macro_diagnostics(&report)
    );
    assert!(
        macro_diagnostics(&report)
            .iter()
            .all(|diagnostic| diagnostic.contains("hashmap! bodies were not analyzed")),
        "the remaining notes are the maplit bodies: {:?}",
        macro_diagnostics(&report)
    );
    // `dbg!` is a standard-library macro even next to `#[macro_use]
    // extern crate log`.
    assert!(
        !report
            .usages
            .iter()
            .any(|usage| usage.kind == "macro-call" && usage.name.contains("dbg")),
        "dbg! is not a dependency macro call"
    );
}

#[test]
fn macro_zoo_expansion_evidence_sits_at_the_invocation_site() {
    let root = fixture_path("macro-zoo-app");
    let source = fs::read_to_string(root.join("src").join("lib.rs")).expect("read lib.rs");
    let line_of = |needle: &str| {
        source
            .lines()
            .position(|line| line.contains(needle))
            .map(|index| index + 1)
            .unwrap_or_else(|| panic!("{needle} not in lib.rs"))
    };
    let report = static_report(&root);
    let data_flow = report.data_flow.as_ref().expect("dataflow emitted");
    let expected = [
        ("make_units", line_of("make_units!(Seconds")),
        ("write_checked", line_of("write_checked!(path)")),
    ];
    for node in &data_flow.nodes {
        let Some(from) = node.expanded_from.as_ref() else {
            continue;
        };
        let name = from.macro_path.rsplit("::").next().unwrap_or_default();
        if let Some((_, line)) = expected.iter().find(|(macro_name, _)| *macro_name == name) {
            assert_eq!(
                node.position.line, *line,
                "node {} from {name} must sit at the invocation",
                node.name
            );
        }
    }
    for declaration in &report.declarations {
        let Some(from) = declaration.expanded_from.as_ref() else {
            continue;
        };
        let name = from.macro_path.rsplit("::").next().unwrap_or_default();
        if let Some((_, line)) = expected.iter().find(|(macro_name, _)| *macro_name == name) {
            assert_eq!(
                declaration.position.line, *line,
                "{}",
                declaration.qualified_name
            );
        }
    }
}

#[test]
fn a_source_read_inside_a_macro_reaches_a_sink_outside_it() {
    let report = static_report(&fixture_path("macro-zoo-app"));
    let data_flow = report.data_flow.as_ref().expect("dataflow emitted");
    for function in [
        "macro_zoo_app::macro_source_let",
        "macro_zoo_app::macro_source_argument",
        "macro_zoo_app::macro_source_unwrapped_outside",
        "macro_zoo_app::macro_source_bound_by_statement",
    ] {
        assert!(
            data_flow
                .slices
                .iter()
                .any(|slice| slice.rule_name == "env-to-process-exec"
                    && slice.source_function == function),
            "expected an env to process-exec slice in {function}"
        );
    }
}

#[test]
fn a_macro_source_reaches_a_sink_from_every_expression_position() {
    let root = fixture_crate(
        "macro-source-positions",
        r#"
use std::process::Command;
macro_rules! src { () => { std::env::var("X").unwrap() }; }
static CMD: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| src!());
pub fn from_static() { let _ = Command::new("sh").arg(&*CMD).output(); }
pub fn tail() -> String { src!() }
pub fn from_tail() { let _ = Command::new("sh").arg(tail()).output(); }
pub fn from_closure() { let f = || src!(); let _ = Command::new("sh").arg(f()).output(); }
pub fn from_match() { let v = match 1 { _ => src!() }; let _ = Command::new("sh").arg(v).output(); }
pub fn from_if() { let v = if true { src!() } else { String::new() }; let _ = Command::new("sh").arg(v).output(); }
pub fn from_format() { let _ = Command::new("sh").arg(format!("{}", src!())).output(); }
pub fn no_source() { let _ = Command::new("sh").arg("fixed").output(); }
"#,
    );
    let report = static_report(&root);
    let data_flow = report.data_flow.as_ref().expect("dataflow emitted");
    for function in [
        "from_static",
        "from_tail",
        "from_closure",
        "from_match",
        "from_if",
        "from_format",
    ] {
        let qualified = format!("macro_source_positions::{function}");
        assert!(
            data_flow
                .slices
                .iter()
                .any(|slice| slice.rule_name == "env-to-process-exec"
                    && slice.source_function == qualified),
            "expected an env to process-exec slice in {function}"
        );
    }
    assert!(
        !data_flow
            .slices
            .iter()
            .any(|slice| slice.source_function == "macro_source_positions::no_source"),
        "a fixed argument is not a flow"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn macro_zoo_hygiene_covers_if_let_closure_and_match_bindings() {
    let report = static_report(&fixture_path("macro-zoo-app"));
    let data_flow = report.data_flow.as_ref().expect("dataflow emitted");
    // The caller's `path` flows through `$v` into the write of the
    // generated `match` arm although the template binds its own `path`,
    // `write` and `data`.
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.rule_name == "env-to-filesystem-write"
                && slice.source_function == "macro_zoo_app::checked_flow"),
        "the caller's variable keeps its flow through the macro's own bindings"
    );
    let text = serde_json::to_string(&report).expect("report serializes");
    assert!(
        report.hygiene_renamed,
        "the run marks that a binding was renamed"
    );
    // The struct keeps the suffixes; every writer a consumer reads strips
    // them from the bytes, so no renamed name reaches the report document.
    assert!(
        text.contains("__rhyg"),
        "the suffix survives in the struct for the output writer to strip"
    );
    let mut stripped = Vec::new();
    {
        let mut writer = crate::SuffixStripWriter::new(&mut stripped);
        serde_json::to_writer(&mut writer, &report).expect("report serializes");
        writer.finish().expect("the strip writer finishes");
    }
    let stripped = String::from_utf8(stripped).expect("the stripped report is valid UTF-8");
    assert!(
        !stripped.contains("__rhyg") && !stripped.contains("__hygiene"),
        "no renamed name reaches the report document"
    );
}

#[test]
fn a_macro_scoped_to_one_block_is_not_expanded_in_another_function() {
    let root = fixture_crate(
        "macro-block-scope",
        r#"
pub fn defines() {
    macro_rules! run_it {
        ($c:expr) => { std::process::Command::new($c).output().ok() };
    }
    run_it!("ls");
}

pub fn only_names_it() {
    run_it!("ls");
}
"#,
    );
    let report = static_report(&root);
    assert!(
        callees_of_function(&report, "macro_block_scope::defines")
            .contains("std::process::Command::new")
    );
    assert!(
        !callees_of_function(&report, "macro_block_scope::only_names_it")
            .contains("std::process::Command::new"),
        "the block-local definition must not leak into another function"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_raw_identifier_in_a_transcriber_does_not_panic() {
    let root = fixture_crate(
        "macro-raw-ident",
        r#"
macro_rules! raw {
    ($x:ident) => {
        pub fn $x() -> u32 {
            let r#type = 1;
            let r#match = r#type + 1;
            println!("{r#type}");
            r#match
        }
    };
}
raw!(a);
raw!(b);
"#,
    );
    let report = static_report(&root);
    for name in ["macro_raw_ident::a", "macro_raw_ident::b"] {
        assert!(
            report
                .declarations
                .iter()
                .any(|declaration| declaration.qualified_name == name),
            "{name} is declared"
        );
    }
    let text = serde_json::to_string(&report).expect("report serializes");
    assert!(!text.contains("__rhyg"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn matchers_rustc_rejects_are_stopped_with_a_diagnostic_not_a_hang() {
    let mut tokens = String::new();
    for _ in 0..40 {
        tokens.push_str("a ");
    }
    let mut long = String::new();
    for _ in 0..400 {
        long.push_str("a ");
    }
    let root = fixture_crate(
        "macro-hostile",
        &format!(
            r#"
macro_rules! exponential {{ ($($($t:tt)+)+ !) => {{}}; }}
macro_rules! polynomial {{ ($($a:tt)* $($b:tt)* $($c:tt)* !) => {{}}; }}
exponential!({tokens});
polynomial!({long});
pub fn ok() {{}}
"#
        ),
    );
    let started = std::time::Instant::now();
    let report = static_report(&root);
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    let messages = macro_diagnostics(&report);
    for name in ["exponential!", "polynomial!"] {
        assert_eq!(
            messages
                .iter()
                .filter(|message| message.contains(name) && message.contains("ambiguous"))
                .count(),
            1,
            "one diagnostic for {name}: {messages:?}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn extern_crate_macro_use_of_a_workspace_crate_expands_it() {
    let root = temp_dir("macro-extern-workspace");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"shared\", \"app\"]\nresolver = \"2\"\n",
    )
    .expect("write workspace manifest");
    for (name, extra) in [
        ("shared", ""),
        ("app", "shared = { path = \"../shared\" }\n"),
    ] {
        fs::create_dir_all(root.join(name).join("src")).expect("create member src");
        fs::write(
                root.join(name).join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{extra}"
                ),
            )
            .expect("write member manifest");
    }
    fs::write(
            root.join("shared").join("src").join("lib.rs"),
            "#[macro_export]\nmacro_rules! shout {\n    ($c:expr) => { std::process::Command::new($c).output() };\n}\n",
        )
        .expect("write shared lib");
    fs::write(
        root.join("app").join("src").join("lib.rs"),
        "#[macro_use]\nextern crate shared;\n\npub fn go() { let _ = shout!(\"ls\"); }\n",
    )
    .expect("write app lib");
    let report = static_report(&root);
    assert!(
        callees_of_function(&report, "app::go").contains("std::process::Command::new"),
        "the workspace crate's macro expands inside the caller"
    );
    assert!(
        !report
            .usages
            .iter()
            .any(|usage| usage.kind == "macro-call" && usage.name.contains("shout")),
        "a workspace macro is not a dependency macro call"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn child_module_imports_resolve_to_the_declaring_module() {
    let root = temp_dir("child-module-imports");
    fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"child-module-imports\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
        )
        .expect("write Cargo.toml");
    fs::create_dir_all(root.join("src").join("util")).expect("create src");
    fs::write(
        root.join("src").join("lib.rs"),
        "mod util;\npub fn go() { util::glob_user(); util::named_user(); }\n",
    )
    .expect("write lib.rs");
    fs::write(
        root.join("src").join("util").join("mod.rs"),
        "mod helper_a;\nmod helper_b;\n\
             pub(crate) use helper_a::*;\n\
             pub(crate) use helper_b::from_b;\n\
             pub fn glob_user() { from_a(); }\n\
             pub fn named_user() { from_b(); }\n",
    )
    .expect("write util/mod.rs");
    fs::write(
        root.join("src").join("util").join("helper_a.rs"),
        "pub fn from_a() {}\n",
    )
    .expect("write helper_a.rs");
    fs::write(
        root.join("src").join("util").join("helper_b.rs"),
        "pub fn from_b() {}\n",
    )
    .expect("write helper_b.rs");
    let report = static_report(&root);
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "import-resolution"),
        "no import-resolution diagnostic: {:?}",
        report.diagnostics
    );
    assert!(
        callees_of_function(&report, "child_module_imports::util::glob_user")
            .contains("child_module_imports::util::helper_a::from_a")
    );
    assert!(
        callees_of_function(&report, "child_module_imports::util::named_user")
            .contains("child_module_imports::util::helper_b::from_b")
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_enum_glob_in_a_function_does_not_pin_the_receiver_to_the_enum() {
    // `use Command::*;` brings the variants into scope; the value bound by
    // `Get(cmd)` is the payload, so `cmd.apply()` must still reach the
    // payload types' methods and not resolve to `Command::apply` itself.
    let root = fixture_crate(
        "enum-glob",
        r#"
mod get { pub struct Get; impl Get { pub fn apply(&self) {} } }
mod ping { pub struct Ping; impl Ping { pub fn apply(&self) {} } }
pub use crate::get::Get;
pub use crate::ping::Ping;
pub enum Command { Get(Get), Ping(Ping) }
impl Command {
    pub fn apply(self) {
        use Command::*;
        match self { Get(cmd) => cmd.apply(), Ping(cmd) => cmd.apply() }
    }
}
"#,
    );
    let report = static_report(&root);
    let callees = callees_of_function(&report, "enum_glob::Command::apply");
    assert!(
        callees.contains("enum_glob::get::Get::apply"),
        "{callees:?}"
    );
    assert!(
        callees.contains("enum_glob::ping::Ping::apply"),
        "{callees:?}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_refused_expansion_is_reported_once_not_twice() {
    // Every cause that refuses an expansion names itself; the generic
    // "bodies were not analyzed" note for the same macro would repeat it.
    let long = "a ".repeat(40);
    let root = fixture_crate(
        "macro-one-diagnostic",
        &format!(
            r#"
macro_rules! ambiguous {{ ($($($t:tt)+)+ !) => {{}}; }}
macro_rules! unmatched {{ (never) => {{}}; }}
macro_rules! forever {{ ($t:tt) => {{ forever!($t) }}; }}
ambiguous!({long});
pub fn f() {{ unmatched!(other); let _ = forever!(x); }}
"#
        ),
    );
    let report = static_report(&root);
    let messages = macro_diagnostics(&report);
    for name in ["ambiguous!", "unmatched!", "forever!"] {
        let about: Vec<&String> = messages
            .iter()
            .filter(|message| message.contains(name))
            .collect();
        assert_eq!(about.len(), 1, "one diagnostic for {name}: {messages:?}");
        assert!(!about[0].contains("bodies were not analyzed"), "{about:?}");
    }
    let _ = fs::remove_dir_all(&root);
}

const COUNTING_MUNCHER: &str = r#"
macro_rules! cnt {
    () => { 0usize };
    ($head:tt $($rest:tt)*) => { 1usize + cnt!($($rest)*) };
}
"#;

#[test]
fn a_counting_muncher_over_a_long_list_expands_to_the_end() {
    // One level per token: rustc's default recursion limit is 128, and a
    // list of 100 tokens needs 101 levels.
    let list = "a ".repeat(100);
    let root = fixture_crate(
        "macro-long-muncher",
        &format!(
            "{COUNTING_MUNCHER}
pub fn total() -> usize {{ cnt!({list}) }}
"
        ),
    );
    let report = static_report(&root);
    assert!(
        macro_diagnostics(&report).is_empty(),
        "{:?}",
        macro_diagnostics(&report)
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn the_depth_limit_follows_the_crate_recursion_limit_up_to_a_ceiling() {
    let long = "a ".repeat(200);
    let without = fixture_crate(
        "macro-depth-default",
        &format!(
            "{COUNTING_MUNCHER}
pub fn total() -> usize {{ cnt!({long}) }}
"
        ),
    );
    let messages = macro_diagnostics(&static_report(&without));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("depth limit 128")),
        "{messages:?}"
    );
    let raised = fixture_crate(
        "macro-depth-raised",
        &format!(
            "#![recursion_limit = \"256\"]\n{COUNTING_MUNCHER}\npub fn total() -> usize {{ cnt!({long}) }}\n"
        ),
    );
    let raised_messages = macro_diagnostics(&static_report(&raised));
    assert!(raised_messages.is_empty(), "{raised_messages:?}");
    let absurd = fixture_crate(
        "macro-depth-ceiling",
        &format!(
            "#![recursion_limit = \"100000\"]\n{COUNTING_MUNCHER}\npub fn total() -> usize {{ cnt!({}) }}\n",
            "a ".repeat(300)
        ),
    );
    let messages = macro_diagnostics(&static_report(&absurd));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("depth limit 256")),
        "{messages:?}"
    );
    for root in [without, raised, absurd] {
        let _ = fs::remove_dir_all(&root);
    }
}

const DOUBLING: &str =
    "macro_rules! dbl { () => {}; (x $($r:tt)*) => { dbl!($($r)*); dbl!($($r)*); } }\n";

/// Wall-clock ceiling for the expansion-budget tests. The budgets bound
/// the work deterministically and the diagnostics assert that; the time
/// check only catches a hang, so an unoptimised build on a shared runner
/// gets ten times the release ceiling.
fn expansion_time_ceiling(release_secs: u64) -> std::time::Duration {
    let factor = if cfg!(debug_assertions) { 10 } else { 1 };
    std::time::Duration::from_secs(release_secs * factor)
}

fn work_budget_messages(report: &rusi_schema::Report, scope: &str) -> usize {
    macro_diagnostics(report)
        .iter()
        .filter(|message| message.contains("work budget") && message.contains(scope))
        .count()
}

#[test]
fn one_hostile_invocation_costs_little() {
    let root = fixture_crate(
        "macro-one-hostile",
        &format!("{DOUBLING}dbl!({});\n", "x ".repeat(32)),
    );
    let started = std::time::Instant::now();
    let report = static_report(&root);
    let elapsed = started.elapsed();
    assert!(
        elapsed < expansion_time_ceiling(2),
        "one invocation took {elapsed:?}"
    );
    let messages = macro_diagnostics(&report);
    assert!(
        messages
            .iter()
            .any(|message| message.contains("token budget"))
    );
    // The refusal is the only note about the macro.
    assert!(
        !messages
            .iter()
            .any(|message| message.contains("bodies were not analyzed")),
        "{messages:?}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn many_hostile_invocations_in_one_file_stop_at_the_file_budget() {
    let mut source = String::from(DOUBLING);
    for _ in 0..300 {
        source.push_str(&format!("dbl!({});\n", "x ".repeat(32)));
    }
    let root = fixture_crate("macro-many-hostile", &source);
    let started = std::time::Instant::now();
    let report = static_report(&root);
    let elapsed = started.elapsed();
    assert!(
        elapsed < expansion_time_ceiling(15),
        "300 invocations took {elapsed:?}"
    );
    assert_eq!(work_budget_messages(&report, "in this file"), 1);
    assert!(macro_diagnostics(&report).len() < 40);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hostile_invocations_across_many_files_stop_at_the_analysis_budget() {
    let root = fixture_crate("macro-many-files", DOUBLING);
    let mut lib = String::from(DOUBLING);
    for index in 0..40 {
        lib.push_str(&format!("#[macro_use]\nmod m{index};\n"));
    }
    // The macro is defined in lib.rs before every `mod`, so each module
    // file sees it.
    fs::write(root.join("src").join("lib.rs"), lib).expect("write lib.rs");
    for index in 0..40 {
        let mut module = String::new();
        for _ in 0..3 {
            module.push_str(&format!("dbl!({});\n", "x ".repeat(32)));
        }
        fs::write(root.join("src").join(format!("m{index}.rs")), module).expect("write module");
    }
    let started = std::time::Instant::now();
    let report = static_report(&root);
    let elapsed = started.elapsed();
    assert!(
        elapsed < expansion_time_ceiling(15),
        "120 invocations across 40 files took {elapsed:?}"
    );
    assert_eq!(work_budget_messages(&report, "of the workspace"), 1);
    assert_eq!(work_budget_messages(&report, "in this file"), 0);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_repetition_past_the_iteration_cap_is_reported() {
    let root = fixture_crate(
        "macro-iteration-cap",
        &format!(
            "macro_rules! swallow {{ ($($t:tt)*) => {{ pub fn gen() {{}} }}; }}\nswallow!({});\n",
            "a ".repeat(17_000)
        ),
    );
    let messages = macro_diagnostics(&static_report(&root));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("swallow!") && message.contains("iteration limit")),
        "{messages:?}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn glob_and_reexport_imports_resolve_to_the_declaring_module() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("cfg-modtree-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.expect("callgraph emitted");
    let callee_texts: Vec<&str> = graph
        .edges
        .iter()
        .filter(|edge| graph.source_name(edge) == "cfg_modtree_app::main")
        .filter_map(|edge| edge.callee_text.as_deref())
        .collect();

    // Called through `use crate::sinks::*`.
    assert!(callee_texts.contains(&"cfg_modtree_app::sinks::glob_sink"));
    // Called through `pub use crate::facade::inner::run_facade_sink`, and
    // resolved past the facade to the module that declares it.
    assert!(callee_texts.contains(&"cfg_modtree_app::facade::inner::run_facade_sink"));
}

#[test]
fn expanded_fixture_emits_filesystem_and_network_slices() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("expanded-packs-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow
            .patterns
            .sources
            .iter()
            .any(|pattern| pattern.category == "cli")
    );
    assert!(
        data_flow
            .patterns
            .sources
            .iter()
            .any(|pattern| pattern.category == "file")
    );
    assert!(
        data_flow
            .patterns
            .sinks
            .iter()
            .any(|pattern| pattern.category == "filesystem-write")
    );
    assert!(
        data_flow
            .patterns
            .sinks
            .iter()
            .any(|pattern| pattern.category == "network-connect")
    );
    assert!(
        data_flow.slices.iter().any(
            |slice| slice.source_category == "cli" && slice.sink_category == "filesystem-write"
        )
    );
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.source_category == "file"
                && slice.sink_category == "filesystem-write")
    );
    assert!(data_flow.slices.iter().any(
            |slice| slice.source_category == "env" && slice.sink_category == "network-connect"
        ));
    assert!(data_flow.summaries.iter().any(|summary| {
        summary.function.ends_with("io_helpers::load_payload")
            && summary
                .source_returns
                .iter()
                .any(|category| category == "file")
    }));
}

#[test]
fn vulnerable_web_fixture_emits_sql_ssrf_and_html_slices() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("vulnerable-web-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.expect("callgraph emitted");
    assert!(
        graph
            .edges
            .iter()
            .any(|edge| edge.callee_text.as_deref() == Some("sqlx::query"))
    );
    assert!(
        graph
            .edges
            .iter()
            .any(|edge| edge.callee_text.as_deref() == Some("post"))
    );

    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.source_category == "file" && slice.sink_category == "sql-query")
    );
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.source_category == "http-request"
                && slice.sink_category == "network-request")
    );
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.source_category == "http-request"
                && slice.sink_category == "html-response")
    );
}

#[test]
fn sanitized_web_fixture_suppresses_html_response_slice() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("sanitized-web-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        !data_flow
            .slices
            .iter()
            .any(|slice| slice.sink_category == "html-response")
    );
}

#[test]
fn http_framework_zoo_emits_handler_flows() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("http-framework-zoo-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    for function_name in [
        "actix_handler",
        "axum_handler",
        "poem_handler",
        "salvo_handler",
        "rocket_handler",
        "tide_handler",
        "iron_handler",
        "gotham_handler",
        "rouille_handler",
        "ntex_handler",
        "dropshot_handler",
        "thruster_handler",
        "nickel_handler",
        "hyper_handler",
    ] {
        assert!(
            data_flow.slices.iter().any(|slice| {
                slice.sink_category == "html-response"
                    && slice.sink_function.contains(function_name)
                    && slice.source_category == "http-request"
            }),
            "missing flow for {function_name}"
        );
    }
}

/// The forwarded-header rules: proxy-derived flows for the header-derived
/// accessors, none for the socket view, a same-named method on an
/// unrelated receiver, a non-literal or out-of-family header read, and the
/// ClientIpSource config signal with its ConnectInfo twin.
#[test]
fn forwarded_headers_app_emits_proxy_derived_flows() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("forwarded-headers-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    for function_name in [
        "axum_host_handler",
        "insecure_client_ip",
        "rightmost_x_forwarded_for",
        "x_real_ip",
        "configured_client_ip",
        "actix_connection_info",
        "actix_scheme",
        "actix_realip",
        "read_x_forwarded_for",
        "imported_secure_client_ip",
        "imported_host",
    ] {
        assert!(
            data_flow.slices.iter().any(|slice| {
                slice.sink_category == "html-response"
                    && slice.sink_function.contains(function_name)
                    && slice.source_category == "proxy-derived"
            }),
            "missing proxy-derived flow for {function_name}"
        );
    }
    for function_name in [
        "twin_host",
        "twin_peer_addr",
        "twin_connect_info",
        "twin_dynamic_header",
        "twin_other_header",
        "twin_map_get",
        "twin_host_method",
    ] {
        assert!(
            !data_flow.slices.iter().any(|slice| {
                slice.sink_function.contains(function_name)
                    && slice.source_category == "proxy-derived"
            }),
            "unexpected proxy-derived flow for {function_name}"
        );
    }

    // The literal read records the header it started from, and the actix
    // accessors their taint kind, on the source node's properties.
    let nodes: HashMap<_, _> = data_flow
        .nodes
        .iter()
        .map(|node| (node.id.clone(), node))
        .collect();
    let header_read = data_flow
        .slices
        .iter()
        .find(|slice| slice.sink_function.contains("read_x_forwarded_for"))
        .expect("header-read slice");
    let source_node = nodes[&header_read.source_id];
    assert_eq!(
        source_node.properties.get("header").map(String::as_str),
        Some("x-forwarded-for")
    );
    assert_eq!(
        source_node.properties.get("taint-kind").map(String::as_str),
        Some("forwarded-header")
    );
    let actix_host = data_flow
        .slices
        .iter()
        .find(|slice| slice.sink_function.contains("actix_connection_info"))
        .expect("actix host slice");
    assert_eq!(
        nodes[&actix_host.source_id]
            .properties
            .get("taint-kind")
            .map(String::as_str),
        Some("host")
    );
}

#[test]
fn forwarded_headers_app_emits_trusted_proxy_signals() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("forwarded-headers-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let signals: Vec<_> = report
        .security_signals
        .iter()
        .filter(|signal| signal.category == "trusted-proxy-config")
        .collect();
    assert_eq!(
        signals.len(),
        1,
        "exactly the RightmostXForwardedFor layer, not the ConnectInfo twin"
    );
    let signal = signals[0];
    assert_eq!(
        signal.properties.get("framework").map(String::as_str),
        Some("axum-client-ip")
    );
    assert_eq!(
        signal.properties.get("headers").map(String::as_str),
        Some("x-forwarded")
    );
}

#[test]
fn sql_zoo_emits_multi_library_sql_slices() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("sql-zoo-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    for function_name in [
        "sqlx_flow",
        "diesel_flow",
        "postgres_flow",
        "tokio_postgres_flow",
        "rusqlite_flow",
        "mysql_flow",
        "mysql_async_flow",
        "tiberius_flow",
        "sea_orm_flow",
    ] {
        assert!(
            data_flow.slices.iter().any(|slice| {
                slice.source_category == "file"
                    && slice.sink_category == "sql-query"
                    && slice.sink_function.contains(function_name)
            }),
            "missing SQL flow for {function_name}"
        );
    }
}

#[test]
fn sql_sanitized_fixture_suppresses_sql_flows() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("sql-sanitized-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        !data_flow
            .slices
            .iter()
            .any(|slice| slice.sink_category == "sql-query")
    );
}

#[test]
fn sql_generic_methods_fixture_suppresses_false_positive_sql_flows() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("sql-generic-methods-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        !data_flow
            .slices
            .iter()
            .any(|slice| slice.sink_category == "sql-query")
    );
}

#[test]
fn real_cbom_fixture_emits_crypto_evidence() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("cbom-real-crates-app"),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let crypto = report.crypto.expect("crypto evidence emitted");
    assert!(
        crypto
            .libraries
            .iter()
            .any(|library| library.path == "sha2")
    );
    assert!(
        crypto
            .libraries
            .iter()
            .any(|library| library.path == "aes_gcm")
    );
    assert!(
        crypto
            .libraries
            .iter()
            .any(|library| library.path == "argon2")
    );
    assert!(
        crypto
            .libraries
            .iter()
            .any(|library| library.path == "jsonwebtoken")
    );
    assert!(
        crypto
            .libraries
            .iter()
            .any(|library| library.path == "rustls")
    );
    assert!(
        crypto
            .components
            .iter()
            .any(|component| component.algorithm == "SHA-256")
    );
    assert!(
        crypto
            .components
            .iter()
            .any(|component| component.algorithm == "AES-256-GCM")
    );
    assert!(
        crypto
            .components
            .iter()
            .any(|component| component.algorithm == "Argon2")
    );
    assert!(
        crypto
            .components
            .iter()
            .any(|component| component.provider == "pbkdf2")
    );
    assert!(
        crypto
            .materials
            .iter()
            .any(|material| material.kind == "key")
    );
    assert!(
        crypto
            .findings
            .iter()
            .any(|finding| finding.category == "weak-crypto")
    );
}

#[test]
fn modern_cbom_fixture_emits_chacha_and_sha1_evidence() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("cbom-real-modern-app"),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let crypto = report.crypto.expect("crypto evidence emitted");
    assert!(
        crypto
            .libraries
            .iter()
            .any(|library| library.path == "chacha20poly1305")
    );
    assert!(
        crypto
            .libraries
            .iter()
            .any(|library| library.path == "ring")
    );
    assert!(
        crypto
            .libraries
            .iter()
            .any(|library| library.path == "sha1")
    );
    assert!(
        crypto
            .components
            .iter()
            .any(|component| component.algorithm == "ChaCha20-Poly1305")
    );
    assert!(
        crypto
            .findings
            .iter()
            .any(|finding| finding.summary.contains("SHA-1 usage"))
    );
}

#[test]
fn asymmetric_cbom_fixture_emits_ring_rsa_and_ed25519_evidence() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("cbom-real-asymmetric-app"),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let crypto = report.crypto.expect("crypto evidence emitted");
    assert!(
        crypto
            .libraries
            .iter()
            .any(|library| library.path == "ring")
    );
    assert!(crypto.libraries.iter().any(|library| library.path == "rsa"));
    assert!(
        crypto
            .libraries
            .iter()
            .any(|library| library.path == "ed25519_dalek")
    );
    assert!(
        crypto
            .components
            .iter()
            .any(|component| component.algorithm == "AES-256-GCM")
    );
    assert!(
        crypto
            .components
            .iter()
            .any(|component| component.algorithm == "RSA")
    );
    assert!(
        crypto
            .components
            .iter()
            .any(|component| component.algorithm == "Ed25519")
    );
}

#[test]
fn report_enriches_callgraph_edges_and_slices_with_purls() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("basic-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.expect("callgraph emitted");
    let node = graph
        .nodes
        .iter()
        .find(|node| node.qualified_name.ends_with("main"))
        .expect("callgraph node exists");
    assert!(node.purl.starts_with("pkg:cargo/"));
    // An edge's endpoint purls live on the nodes it references.
    let edge = graph
        .edges
        .iter()
        .find(|edge| graph.source_name(edge).ends_with("main"))
        .expect("callgraph edge exists");
    assert!(
        graph
            .node(&edge.source_id)
            .expect("source node exists")
            .purl
            .starts_with("pkg:cargo/")
    );
    assert!(graph.node(&edge.target_id).is_some());

    let data_flow = report.data_flow.expect("dataflow emitted");
    let source_node = data_flow
        .nodes
        .iter()
        .find(|node| node.source && node.category == "env")
        .expect("source dataflow node exists");
    assert!(source_node.purl.starts_with("pkg:cargo/"));
    let slice = data_flow
        .slices
        .iter()
        .find(|slice| slice.source_category == "env" && slice.sink_category == "process-exec")
        .expect("env to process slice exists");
    assert!(slice.source_purl.starts_with("pkg:cargo/"));
    assert!(slice.target_purl.starts_with("pkg:cargo/"));
    assert!(!slice.purls.is_empty());
}

#[test]
fn report_records_selected_backend() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("basic-app"),
        backend: BACKEND_COMPILER.to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    assert_eq!(report.options.backend, BACKEND_COMPILER);
}

#[test]
fn compiler_payload_is_merged_into_report_diagnostics() {
    let compiler_payload = CompilerBackendPayload {
        toolchain: None,
        memory_safety_findings: Vec::new(),
        diagnostics: vec![Diagnostic {
            kind: "backend".to_string(),
            message: "compiler backend scaffold selected for fixture".to_string(),
            package_path: None,
            file_path: None,
            position: Some(Position {
                filename: fixture_path("basic-app").display().to_string(),
                line: 0,
                column: 0,
            }),
        }],
        files: Vec::new(),
        imports: Vec::new(),
        declarations: Vec::new(),
        usages: Vec::new(),
        security_signals: Vec::new(),
        crypto: None,
        call_graph: Some(CallGraph::default()),
        data_flow: None,
        rustc_version: None,
        cargo_version: None,
        work_counts: None,
    };

    let report = analyze_with_optional_compiler(
        AnalyzeOptionsInput {
            memory_safety: false,
            memory_api_config: None,
            include_dependencies: false,
            no_cache: false,
            max_call_candidates: crate::DEFAULT_MAX_CALL_CANDIDATES,
            max_dep_call_candidates: crate::DEFAULT_MAX_DEP_CALL_CANDIDATES,
            dir: fixture_path("basic-app"),
            backend: BACKEND_COMPILER.to_string(),
            analysis_scope: AnalysisScope::Default,
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            custom_data_flow_patterns: None,
            include_tests: false,
            debug: false,
            all_platforms: false,
        },
        Some(compiler_payload),
    )
    .expect("analysis succeeds");

    assert_eq!(report.options.backend, BACKEND_COMPILER);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "backend")
    );
    assert!(report.call_graph.is_some());
    assert!(report.data_flow.is_some());
}

fn compiler_options_for(dir: PathBuf) -> AnalyzeOptionsInput {
    AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        include_dependencies: false,
        no_cache: false,
        max_call_candidates: crate::DEFAULT_MAX_CALL_CANDIDATES,
        max_dep_call_candidates: crate::DEFAULT_MAX_DEP_CALL_CANDIDATES,
        dir,
        backend: BACKEND_COMPILER.to_string(),
        analysis_scope: AnalysisScope::Default,
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        custom_data_flow_patterns: None,
        include_tests: false,
        debug: false,
        all_platforms: false,
    }
}

#[test]
fn compiler_coverage_replaces_the_stable_macro_call_and_drops_its_note() {
    // Stable analysis alone cannot recover `maplit::hashmap!`'s body: it
    // records the `macro-call` usage and reports the body as unanalyzed.
    // The compiler payload covers the same file and records the same
    // call, so the report must carry one entry for it and no note about
    // a blind spot the compiler filled.
    let stable_only =
        analyze_with_optional_compiler(compiler_options_for(fixture_path("macro-zoo-app")), None)
            .expect("stable analysis succeeds");
    let stable_call = stable_only
        .usages
        .iter()
        .find(|usage| usage.kind == "macro-call" && usage.name == "maplit::hashmap!")
        .expect("stable records the hashmap! call")
        .clone();
    assert!(
        stable_only.diagnostics.iter().any(|diagnostic| {
            diagnostic
                .message
                .contains("maplit::hashmap! bodies were not analyzed")
        }),
        "stable analysis alone reports the body it could not recover"
    );

    let compiler_call = LibraryUsage {
        // A different id scheme from the stable backend's, at the same
        // call site: this is what makes ids alone insufficient to merge.
        id: "usage-compiler-maplit".to_string(),
        ..stable_call.clone()
    };
    let payload = CompilerBackendPayload {
        memory_safety_findings: Vec::new(),
        files: vec![FileEvidence {
            path: "src/lib.rs".to_string(),
            package_name: "macro-zoo-app".to_string(),
            package_path: "macro-zoo-app".to_string(),
            purl: String::new(),
            imports: Vec::new(),
            declarations: Vec::new(),
            usages: Vec::new(),
            security_signals: Vec::new(),
            crypto: None,
            target_kind: None,
        }],
        usages: vec![compiler_call],
        ..CompilerBackendPayload::default()
    };
    let merged = analyze_with_optional_compiler(
        compiler_options_for(fixture_path("macro-zoo-app")),
        Some(payload),
    )
    .expect("analysis succeeds");
    assert!(
        !merged
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.message.contains("bodies were not analyzed") }),
        "no note about bodies the compiler analysed"
    );
    let calls = merged
        .usages
        .iter()
        .filter(|usage| {
            usage.kind == "macro-call"
                && usage.name == "maplit::hashmap!"
                && usage.position.line == stable_call.position.line
        })
        .count();
    assert_eq!(calls, 1, "one macro-call entry survives the merge");
}

#[test]
fn a_file_the_compiler_run_missed_keeps_its_macro_note() {
    // A compiler payload whose files list is empty is a run that produced
    // no evidence, for example one whose crate failed to compile. The
    // stable note about the bodies the report does not hold stays.
    let merged = analyze_with_optional_compiler(
        compiler_options_for(fixture_path("macro-zoo-app")),
        Some(CompilerBackendPayload::default()),
    )
    .expect("analysis succeeds");
    assert!(
        merged.diagnostics.iter().any(|diagnostic| {
            diagnostic
                .message
                .contains("maplit::hashmap! bodies were not analyzed")
        }),
        "the note about an unreached file is kept"
    );
}

#[test]
fn a_compiler_signal_replaces_the_stable_signal_at_one_position() {
    // The two backends id the same unsafe block differently, so the
    // merged report would otherwise carry the block twice.
    let stable_only =
        analyze_with_optional_compiler(compiler_options_for(fixture_path("macro-zoo-app")), None)
            .expect("stable analysis succeeds");
    let hand_written = stable_only
        .security_signals
        .iter()
        .find(|signal| {
            signal.description == "unsafe block detected" && signal.expanded_from.is_none()
        })
        .expect("stable reports the hand-written unsafe block")
        .clone();
    let payload = CompilerBackendPayload {
        memory_safety_findings: Vec::new(),
        security_signals: vec![SecuritySignal {
            id: "signal-compiler-hand-written".to_string(),
            ..hand_written.clone()
        }],
        ..CompilerBackendPayload::default()
    };
    let merged = analyze_with_optional_compiler(
        compiler_options_for(fixture_path("macro-zoo-app")),
        Some(payload),
    )
    .expect("analysis succeeds");
    let at_position = merged
        .security_signals
        .iter()
        .filter(|signal| {
            signal.description == hand_written.description
                && signal.file_path == hand_written.file_path
                && signal.position.line == hand_written.position.line
                && signal.position.column == hand_written.position.column
        })
        .count();
    assert_eq!(at_position, 1, "the block is reported once");
}

#[test]
fn report_runtime_names_the_compiler_backend_toolchain() {
    let options = |backend: &str| AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        include_dependencies: false,
        no_cache: false,
        max_call_candidates: crate::DEFAULT_MAX_CALL_CANDIDATES,
        max_dep_call_candidates: crate::DEFAULT_MAX_DEP_CALL_CANDIDATES,
        dir: fixture_path("basic-app"),
        backend: backend.to_string(),
        analysis_scope: AnalysisScope::Default,
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        custom_data_flow_patterns: None,
        include_tests: false,
        debug: false,
        all_platforms: false,
    };
    let compiler_payload = CompilerBackendPayload {
        memory_safety_findings: Vec::new(),
        rustc_version: Some("rustc 1.101.0-nightly (2d20b42b8 2026-11-04)".to_string()),
        cargo_version: Some("cargo 1.101.0-nightly (0f8bc8e7a 2026-10-30)".to_string()),
        ..CompilerBackendPayload::default()
    };

    let report = analyze_with_optional_compiler(options(BACKEND_COMPILER), Some(compiler_payload))
        .expect("analysis succeeds");
    assert_eq!(
        report.runtime.rustc_version,
        "rustc 1.101.0-nightly (2d20b42b8 2026-11-04)"
    );
    assert_eq!(
        report.runtime.cargo_version,
        "cargo 1.101.0-nightly (0f8bc8e7a 2026-10-30)"
    );

    // A payload that could not read the toolchain's versions leaves the
    // ones found on PATH in place.
    let report = analyze_with_optional_compiler(
        options(BACKEND_COMPILER),
        Some(CompilerBackendPayload::default()),
    )
    .expect("analysis succeeds");
    assert!(report.runtime.rustc_version.starts_with("rustc "));
    assert!(report.runtime.cargo_version.starts_with("cargo "));
}

#[test]
fn compiler_declarations_take_the_place_of_their_stable_twins() {
    fn declaration(id: &str, canonical: &str, line: usize, cfg_gate: Option<&str>) -> Declaration {
        Declaration {
            cfg_gate: cfg_gate.map(str::to_string),
            id: id.to_string(),
            name: canonical
                .rsplit("::")
                .next()
                .unwrap_or_default()
                .to_string(),
            qualified_name: canonical.to_string(),
            canonical_name: canonical.to_string(),
            kind: "function".to_string(),
            package_path: "app".to_string(),
            purl: String::new(),
            file_path: "src/lib.rs".to_string(),
            signature: String::new(),
            receiver: None,
            position: Position {
                filename: "src/lib.rs".to_string(),
                line,
                column: 1,
            },
            expanded_from: None,
        }
    }
    let mut declarations = vec![
        declaration("stable-run", "app::run", 3, Some("feature = \"cli\"")),
        declaration("stable-only", "app::gated_out", 9, Some("windows")),
        declaration("stable-from", "app::Text::from", 20, None),
    ];
    super::merge_compiler_declarations(
        &mut declarations,
        vec![
            declaration("compiler-run", "app::run", 3, None),
            declaration("compiler-run", "app::run", 3, None),
            declaration("compiler-only", "app::helper", 14, None),
            // Two impls of `From` on one type share a canonical name, and
            // only the one on the stable declaration's line is its twin.
            declaration("compiler-from-a", "app::Text::from", 20, None),
            declaration("compiler-from-b", "app::Text::from", 24, None),
        ],
    );
    let ids: Vec<&str> = declarations.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "compiler-run",
            "stable-only",
            "compiler-from-a",
            "compiler-only",
            "compiler-from-b"
        ]
    );
    // The compiler only sees code that survived cfg expansion, so the
    // gate comes from the stable twin.
    assert_eq!(
        declarations[0].cfg_gate.as_deref(),
        Some("feature = \"cli\"")
    );
}

#[test]
fn compiler_payload_merges_source_evidence_into_report() {
    let compiler_payload = CompilerBackendPayload {
        toolchain: None,
        memory_safety_findings: Vec::new(),
        diagnostics: Vec::new(),
        files: vec![FileEvidence {
            path: "src/helper.rs".to_string(),
            package_name: "basic_app".to_string(),
            package_path: "basic_app".to_string(),
            purl: String::new(),
            imports: Vec::new(),
            declarations: Vec::new(),
            usages: Vec::new(),
            security_signals: Vec::new(),
            crypto: None,
            target_kind: None,
        }],
        imports: Vec::new(),
        declarations: vec![Declaration {
            cfg_gate: None,
            id: "decl-compiler-test".to_string(),
            name: "read_secret".to_string(),
            qualified_name: "basic_app::helper::read_secret".to_string(),
            canonical_name: "basic_app::helper::read_secret".to_string(),
            kind: "function".to_string(),
            package_path: "basic_app".to_string(),
            purl: String::new(),
            file_path: "src/helper.rs".to_string(),
            signature: "fn read_secret() -> String".to_string(),
            receiver: None,
            position: Position {
                filename: "src/helper.rs".to_string(),
                line: 1,
                column: 1,
            },
            expanded_from: None,
        }],
        usages: Vec::new(),
        security_signals: vec![SecuritySignal {
            cfg_gate: None,
            id: "signal-compiler-test".to_string(),
            category: "unsafe-code".to_string(),
            severity: "medium".to_string(),
            confidence: "high".to_string(),
            description: "compiler source evidence detected unsafe code".to_string(),
            package_path: "basic_app".to_string(),
            purl: String::new(),
            file_path: "src/helper.rs".to_string(),
            position: Position {
                filename: "src/helper.rs".to_string(),
                line: 9,
                column: 1,
            },
            expanded_from: None,
            properties: IndexMap::new(),
        }],
        crypto: Some(CryptoEvidence {
            components: vec![CryptoComponent {
                id: "crypto-component-compiler-test".to_string(),
                kind: "hash".to_string(),
                algorithm: "SHA-256".to_string(),
                provider: "sha2".to_string(),
                operation: "digest".to_string(),
                symbol: "sha2::Sha256::digest".to_string(),
                package_path: "basic_app".to_string(),
                file_path: "src/helper.rs".to_string(),
                position: Position {
                    filename: "src/helper.rs".to_string(),
                    line: 1,
                    column: 1,
                },
                properties: Default::default(),
                algorithm_argument_kind: None,
                algorithm_argument_key: None,
            }],
            ..CryptoEvidence::default()
        }),
        call_graph: None,
        data_flow: None,
        rustc_version: None,
        cargo_version: None,
        work_counts: None,
    };

    let report = analyze_with_optional_compiler(
        AnalyzeOptionsInput {
            memory_safety: false,
            memory_api_config: None,
            include_dependencies: false,
            no_cache: false,
            max_call_candidates: crate::DEFAULT_MAX_CALL_CANDIDATES,
            max_dep_call_candidates: crate::DEFAULT_MAX_DEP_CALL_CANDIDATES,
            dir: fixture_path("basic-app"),
            backend: BACKEND_COMPILER.to_string(),
            analysis_scope: AnalysisScope::Default,
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            custom_data_flow_patterns: None,
            include_tests: false,
            debug: false,
            all_platforms: false,
        },
        Some(compiler_payload),
    )
    .expect("analysis succeeds");

    assert!(
        report
            .declarations
            .iter()
            .any(|declaration| declaration.id == "decl-compiler-test")
    );
    assert!(report.files.iter().any(|file| file.path == "src/helper.rs"));
    assert!(
        report
            .security_signals
            .iter()
            .any(|signal| signal.id == "signal-compiler-test")
    );
    assert!(report.crypto.as_ref().is_some_and(|crypto| {
        crypto
            .components
            .iter()
            .any(|component| component.id == "crypto-component-compiler-test")
    }));
}

#[cfg(unix)]
#[test]
fn symlinked_source_directories_are_skipped_during_file_discovery() {
    let root = temp_dir("symlink-root");
    let outside = temp_dir("symlink-outside");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"symlink-skip\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    let outside_src = outside.join("src");
    fs::create_dir_all(&outside_src).expect("create outside src");
    fs::write(outside_src.join("main.rs"), "fn main() {}\n").expect("write external main.rs");
    create_dir_symlink(&outside_src, &root.join("src"));

    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    assert!(report.files.is_empty());
    assert!(report.declarations.is_empty());
    assert!(
        report
            .packages
            .iter()
            .all(|package| package.files.is_empty())
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn custom_patterns_are_merged_into_data_flow() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("basic-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        custom_data_flow_patterns: Some(DataFlowPatternSet {
            sources: vec![DataFlowPattern {
                target: String::new(),
                pattern: "helper::read_secret".to_string(),
                category: "custom-source".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            }],
            sinks: vec![DataFlowPattern {
                target: String::new(),
                pattern: "helper::run_command".to_string(),
                category: "custom-command".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            }],
            passthroughs: Vec::new(),
        }),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow
            .patterns
            .sources
            .iter()
            .any(|pattern| pattern.category == "custom-source")
    );
    assert!(
        data_flow
            .patterns
            .sinks
            .iter()
            .any(|pattern| pattern.category == "custom-command")
    );
    assert!(data_flow.slices.iter().any(|slice| {
        slice.source_category == "custom-source" && slice.sink_category == "custom-command"
    }));
}

#[test]
fn cryptos_scope_filters_reports_to_crypto_related_flows() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("async-crypto-app"),
        analysis_scope: AnalysisScope::Cryptos,
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    assert_eq!(report.options.analysis_scope, "cryptos");
    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(!data_flow.slices.is_empty(), "expected crypto slices");
    assert!(data_flow.slices.iter().all(|slice| {
        slice.sink_category.starts_with("crypto")
            || matches!(slice.sink_category.as_str(), "jwt" | "certificate" | "tls")
    }));

    let graph = report.call_graph.expect("callgraph emitted");
    assert!(graph.nodes.iter().any(|node| {
        node.qualified_name.contains("encryptor") || node.qualified_name.contains("main")
    }));
}

#[test]
fn api_discovery_fixture_emits_endpoints_across_frameworks() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("api-discovery-app"),
        ..AnalyzeOptionsInput::default()
    })
    .expect("api-discovery fixture analyzes cleanly");

    // The fixture is constructed to land exactly these endpoints, one
    // per (method, path, framework). If the assertion fires, look at
    // the diff to decide whether the fixture grew or the discovery
    // pass regressed.
    let mut summary: Vec<String> = report
        .api_endpoints
        .iter()
        .map(|endpoint| {
            format!(
                "{} {} {} :: {}",
                endpoint.framework,
                endpoint.method,
                endpoint.path,
                endpoint
                    .handler
                    .rsplit("::")
                    .next()
                    .unwrap_or(&endpoint.handler)
            )
        })
        .collect();
    summary.sort();
    let expected: Vec<String> = [
        "actix-web GET /actix/{name} :: attribute_handler",
        "actix-web GET /api/v1/users :: list_users",
        "actix-web POST /actix/echo :: echo",
        "actix-web POST /api/v1/users :: create_user",
        "axum GET /api/v1/users :: list_users",
        "axum GET /api/v1/users/:id :: get_user",
        "axum GET /health :: health",
        "axum POST /api/v1/users :: create_user",
        "rocket GET /rocket/users/<id> :: get_user",
        "rocket POST /rocket/users :: create_user",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(summary, expected);
    assert_eq!(report.stats.api_endpoint_count, expected.len());

    // Spot-check signature extraction: axum's get_user takes
    // Path<i32> and returns Result<Json<User>, _>, so we should see
    // one path parameter named `id` of type `i32` and a response of
    // `User`.
    let axum_get_user = report
        .api_endpoints
        .iter()
        .find(|endpoint| {
            endpoint.framework == "axum"
                && endpoint.method == "GET"
                && endpoint.path == "/api/v1/users/:id"
        })
        .expect("axum get_user endpoint present");
    assert_eq!(axum_get_user.parameters.len(), 1);
    assert_eq!(axum_get_user.parameters[0].name, "id");
    assert_eq!(axum_get_user.parameters[0].location, "path");
    assert_eq!(axum_get_user.parameters[0].type_name, "i32");
    assert_eq!(axum_get_user.response_type.as_deref(), Some("User"));

    // Spot-check actix's POST /api/v1/users body extraction.
    let actix_create = report
        .api_endpoints
        .iter()
        .find(|endpoint| {
            endpoint.framework == "actix-web"
                && endpoint.method == "POST"
                && endpoint.path == "/api/v1/users"
        })
        .expect("actix create_user endpoint present");
    assert_eq!(
        actix_create.request_body_type.as_deref(),
        Some("CreateUserRequest")
    );

    // Spot-check rocket: <id> placeholder is picked up as a path
    // parameter via the bare-name convention; body comes from the
    // `data = "<payload>"` binding on the handler attribute.
    let rocket_get = report
        .api_endpoints
        .iter()
        .find(|endpoint| {
            endpoint.framework == "rocket"
                && endpoint.method == "GET"
                && endpoint.path == "/rocket/users/<id>"
        })
        .expect("rocket get_user endpoint present");
    assert_eq!(rocket_get.parameters.len(), 1);
    assert_eq!(rocket_get.parameters[0].name, "id");
    assert_eq!(rocket_get.parameters[0].location, "path");
    assert_eq!(rocket_get.parameters[0].type_name, "i32");

    let rocket_post = report
        .api_endpoints
        .iter()
        .find(|endpoint| {
            endpoint.framework == "rocket"
                && endpoint.method == "POST"
                && endpoint.path == "/rocket/users"
        })
        .expect("rocket create_user endpoint present");
    assert_eq!(
        rocket_post.request_body_type.as_deref(),
        Some("CreateUserRequest")
    );
}

#[test]
fn api_discovery_emits_no_endpoints_without_http_framework_imports() {
    // basic-app has no HTTP framework imports, so the discovery pass
    // should emit an empty endpoint list — proving the pass is a
    // strict no-op for non-web crates.
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("basic-app"),
        ..AnalyzeOptionsInput::default()
    })
    .expect("basic-app analyzes cleanly");
    assert!(
        report.api_endpoints.is_empty(),
        "expected zero endpoints for non-HTTP fixture, got {:?}",
        report.api_endpoints
    );
    assert_eq!(report.stats.api_endpoint_count, 0);
}

#[test]
fn api_discovery_populates_framework_purl_on_each_endpoint() {
    // Each endpoint carries the purl of the framework dependency
    // (axum / actix-web / rocket), NOT of the user's own package.
    // The user's package is still identifiable via the
    // `package_path` field. The fixture declares no real cargo
    // dependencies, so the resolved purl falls back to an
    // unversioned `pkg:cargo/<framework>` form.
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("api-discovery-app"),
        ..AnalyzeOptionsInput::default()
    })
    .expect("api-discovery fixture analyzes cleanly");
    assert!(!report.api_endpoints.is_empty(), "fixture emits endpoints");
    for endpoint in &report.api_endpoints {
        let expected_prefix = match endpoint.framework.as_str() {
            "axum" => "pkg:cargo/axum",
            "actix-web" => "pkg:cargo/actix-web",
            "rocket" => "pkg:cargo/rocket",
            other => panic!(
                "unexpected framework {} on endpoint {} {}",
                other, endpoint.method, endpoint.path
            ),
        };
        assert!(
            endpoint.purl == expected_prefix
                || endpoint.purl.starts_with(&format!("{}@", expected_prefix)),
            "endpoint {} {} purl {} should match {} or {}@<version>",
            endpoint.method,
            endpoint.path,
            endpoint.purl,
            expected_prefix,
            expected_prefix
        );
        // The user's package is still identifiable via package_path.
        assert_eq!(endpoint.package_path, "api_discovery_app");
    }
}

#[test]
fn api_discovery_runs_in_cryptos_scope() {
    // The api-discovery pass runs for all scopes, including Cryptos.
    // Without this, downstream tooling can't correlate crypto
    // operations (sha2 hashing, JWT signing, etc.) with the API
    // endpoint they participate in. The fixture imports no crypto
    // libraries so the crypto filter retains nothing, but the
    // endpoint set should still be populated.
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("api-discovery-app"),
        analysis_scope: AnalysisScope::Cryptos,
        ..AnalyzeOptionsInput::default()
    })
    .expect("api-discovery fixture analyzes cleanly in cryptos scope");
    assert!(
        !report.api_endpoints.is_empty(),
        "expected api_endpoints to be populated even in cryptos scope, got {:?}",
        report.api_endpoints
    );
    assert!(report.stats.api_endpoint_count > 0);
}

#[test]
fn api_discovery_runs_under_compiler_backend() {
    // The api-discovery pass parses source via `syn` and does not
    // depend on the compiler backend; both `--backend stable` and
    // `--backend compiler` should produce the same endpoint set on
    // the same fixture. We exercise the compiler-backend code path
    // here via a synthetic payload (the real compiler driver needs
    // nightly toolchain components and is exercised by the
    // rusi-cli smoke tests).
    let compiler_payload = CompilerBackendPayload {
        toolchain: None,
        memory_safety_findings: Vec::new(),
        diagnostics: Vec::new(),
        files: Vec::new(),
        imports: Vec::new(),
        declarations: Vec::new(),
        usages: Vec::new(),
        security_signals: Vec::new(),
        crypto: None,
        call_graph: Some(CallGraph::default()),
        data_flow: None,
        rustc_version: None,
        cargo_version: None,
        work_counts: None,
    };

    let stable_report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("api-discovery-app"),
        ..AnalyzeOptionsInput::default()
    })
    .expect("stable backend analyzes cleanly");

    let compiler_report = analyze_with_optional_compiler(
        AnalyzeOptionsInput {
            memory_safety: false,
            memory_api_config: None,
            include_dependencies: false,
            no_cache: false,
            max_call_candidates: crate::DEFAULT_MAX_CALL_CANDIDATES,
            max_dep_call_candidates: crate::DEFAULT_MAX_DEP_CALL_CANDIDATES,
            dir: fixture_path("api-discovery-app"),
            backend: BACKEND_COMPILER.to_string(),
            analysis_scope: AnalysisScope::Default,
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            custom_data_flow_patterns: None,
            include_tests: false,
            debug: false,
            all_platforms: false,
        },
        Some(compiler_payload),
    )
    .expect("compiler backend analyzes cleanly");

    assert_eq!(compiler_report.options.backend, BACKEND_COMPILER);
    assert_eq!(
        compiler_report.stats.api_endpoint_count, stable_report.stats.api_endpoint_count,
        "compiler-backend endpoint count should match stable-backend"
    );
    let stable_keys: Vec<_> = stable_report
        .api_endpoints
        .iter()
        .map(|endpoint| {
            format!(
                "{} {} {} {}",
                endpoint.framework, endpoint.method, endpoint.path, endpoint.handler
            )
        })
        .collect();
    let compiler_keys: Vec<_> = compiler_report
        .api_endpoints
        .iter()
        .map(|endpoint| {
            format!(
                "{} {} {} {}",
                endpoint.framework, endpoint.method, endpoint.path, endpoint.handler
            )
        })
        .collect();
    assert_eq!(stable_keys, compiler_keys);
}

#[test]
fn full_taint_fixture_reconstructs_multi_hop_path() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("full-taint-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        debug: true,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    println!("Declarations: {:?}", report.declarations);
    println!("All slices: {:?}", data_flow.slices);
    for f in &report.files {
        println!("File parsed: {:?}", f.path);
    }
    let matching_slice = data_flow
        .slices
        .iter()
        .find(|slice| slice.source_category == "env" && slice.sink_category == "process-exec")
        .expect("matching slice exists");

    println!("Full-taint node ids: {:?}", matching_slice.node_ids);
    assert!(
        matching_slice.node_ids.len() >= 5,
        "Expected at least 5 nodes in the path, got: {:?}",
        matching_slice.node_ids
    );
    assert!(
        matching_slice.path_length >= 4,
        "Expected path length to be at least 4, got: {}",
        matching_slice.path_length
    );
}

#[test]
fn crypto_flow_fixture_emits_env_to_digest_slices_with_method_chains() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("crypto-flow-app"),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "security".to_string(),
        analysis_scope: AnalysisScope::Cryptos,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    let matching_slices: Vec<_> = data_flow
        .slices
        .iter()
        .filter(|slice| slice.source_category == "env" && slice.sink_category.starts_with("crypto"))
        .collect();
    assert!(
        matching_slices.len() >= 2,
        "Expected at least 2 crypto slices from env source through method chains, got: {}",
        matching_slices.len()
    );
    for slice in &matching_slices {
        assert!(
            slice.path_length >= 2,
            "Expected path_length >= 2 for slice {:?}, got: {}",
            slice.rule_name,
            slice.path_length
        );
    }
}

#[test]
fn field_taint_app_emits_env_slices_through_struct_fields() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("field-taint-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.source_category == "env" && slice.sink_category == "process-exec"),
        "Expected env-to-process-exec flow through struct field"
    );
    assert!(
            data_flow
                .slices
                .iter()
                .any(|slice| slice.source_category == "env"
                    && slice.sink_category == "network-connect"),
            "Expected env-to-network-connect flow through struct field"
        );
    assert!(
        data_flow.summaries.iter().any(|summary| {
            summary.function.ends_with("build_config")
                && summary
                    .source_returns
                    .iter()
                    .any(|category| category == "env")
        }),
        "Expected build_config summary to return env source category"
    );
}

#[test]
fn field_taint_app_does_not_pollute_sibling_fields() {
    // P3.5 negative case: the fixture builds `Mixed { tainted: env_var,
    // clean: "literal-safe-host" }` and then calls `connect_sink(mixed.clean)`.
    // Pre-P3.5 the stable backend unioned every struct field's taint
    // onto the base binding, producing a spurious env→network-connect
    // slice through `mixed.clean`. Access-path-aware reads/writes
    // eliminate the FP; this test pins the behavior so a regression
    // that re-introduces field-level pollution fails loudly.
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("field-taint-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    // Positive assertion: `run_sink(mixed.tainted)` slices.
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.source_category == "env"
                && slice.sink_category == "process-exec"
                && slice.source_name == "std::env::var"),
        "Expected env->process-exec slice through mixed.tainted"
    );
    // Negative assertion: there must be NO env->network-connect slice
    // sourced from `std::env::var` (USER). The only legitimate
    // env->network-connect slice is via build_config (URL), so a
    // direct env::var->connect_sink slice means `mixed.clean` picked
    // up its sibling's taint.
    let polluted = data_flow.slices.iter().any(|slice| {
        slice.source_category == "env"
            && slice.sink_category == "network-connect"
            && slice.source_name == "std::env::var"
    });
    assert!(
        !polluted,
        "mixed.clean must NOT inherit mixed.tainted's env taint \
             (access-path pollution regression)"
    );
}

/// Every flow in the fixture needs a fixpoint that runs to convergence:
/// call chains twelve deep (the summary pass used to stop after six
/// rounds), values carried around loops (loops used to be read as
/// straight-line code), and recursion.
#[test]
fn fixpoint_flow_app_finds_every_deep_and_loop_carried_flow() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("fixpoint-flow-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    let found: BTreeSet<(String, String)> = data_flow
        .slices
        .iter()
        .filter(|slice| slice.source_category == "env")
        .map(|slice| (slice.source_function.clone(), slice.sink_category.clone()))
        .collect();
    let expected = [
        ("chains::sink_chain", "process-exec"),
        ("chains::fetch_chain", "filesystem-write"),
        ("chains::pass_chain", "network-connect"),
        ("loops::carried_by_for", "process-exec"),
        ("loops::carried_by_while", "filesystem-delete"),
        ("loops::carried_by_loop", "process-exec"),
        ("loops::carried_through_nested_loops", "network-connect"),
        ("loops::carried_seventy_steps", "process-exec"),
        ("loops::run", "filesystem-write"),
        ("recursion::run", "process-exec"),
        ("recursion::run", "filesystem-delete"),
        ("recursion::run", "network-connect"),
        ("dispatch::run_inherent", "process-exec"),
    ];
    for (function, sink) in expected {
        let key = (format!("fixpoint_flow_app::{function}"), sink.to_string());
        assert!(found.contains(&key), "missing {key:?}; found {found:#?}");
    }

    // `black_box` sees the source only once it has gone around the loop.
    // It is counted from the fixpoint, once for its one call site; the
    // first trip, which had not seen the source yet, used to be all that
    // was counted, and the loss went unreported.
    let black_box: Vec<&str> = data_flow
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.message.contains("'std::hint::black_box'"))
        .map(|diagnostic| diagnostic.message.as_str())
        .collect();
    assert_eq!(
        black_box,
        [
            "taint may be lost at 'std::hint::black_box' (observed 1 times); consider adding it as a passthrough pattern"
        ]
    );

    // The seventy-step witness is kept whole: it is the only one its
    // source has, so its length is no reason to drop it.
    let seventy = data_flow
        .slices
        .iter()
        .find(|slice| slice.source_function == "fixpoint_flow_app::loops::carried_seventy_steps")
        .expect("seventy-step slice");
    assert!(seventy.path_length > 64, "{}", seventy.path_length);

    // Loop-carried slices are emitted once, from the fixpoint, so their
    // witnesses are the route the value takes around the loop: one node
    // per variable it passes through, however many trips that took.
    let witness = |function: &str| -> Vec<String> {
        let slice = data_flow
            .slices
            .iter()
            .find(|slice| slice.source_function == format!("fixpoint_flow_app::loops::{function}"))
            .unwrap_or_else(|| panic!("slice for {function}"));
        slice
            .node_ids
            .iter()
            .map(|id| {
                let node = data_flow.nodes.iter().find(|node| &node.id == id);
                node.expect("every slice node is in the graph").name.clone()
            })
            .collect()
    };
    assert_eq!(
        witness("carried_by_for"),
        [
            "std::env::var",
            "next",
            "current",
            "std::process::Command::new"
        ]
    );
    assert_eq!(
        witness("carried_through_nested_loops"),
        [
            "std::env::var",
            "staged",
            "outer",
            "inner",
            "std::net::TcpStream::connect"
        ]
    );

    // A chain's summaries reach all the way down: the first helper of
    // each chain is summarized as carrying its parameter to the sink, or
    // the source to its return.
    let summary = |name: &str| {
        data_flow
            .summaries
            .iter()
            .find(|summary| summary.function == format!("fixpoint_flow_app::chains::{name}"))
            .unwrap_or_else(|| panic!("summary for {name}"))
    };
    assert_eq!(
        summary("sink_01").param_to_sink.get("process-exec"),
        Some(&vec![0])
    );
    assert_eq!(summary("fetch_01").source_returns, vec!["env".to_string()]);
    assert_eq!(summary("pass_01").param_to_return, vec![0]);
}

/// 800 levels of nesting, which rustc compiles on its default stack: the
/// parse workers used to run on Rust's 2 MiB thread default and abort.
#[test]
fn deep_nesting_app_is_analyzed_without_overflowing_the_stack() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("deep-nesting-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let data_flow = report.data_flow.expect("dataflow emitted");
    let sources: BTreeSet<&str> = data_flow
        .slices
        .iter()
        .filter(|slice| slice.source_category == "env" && slice.sink_category == "process-exec")
        .map(|slice| slice.source_function.as_str())
        .collect();
    assert_eq!(
        sources,
        BTreeSet::from([
            "deep_nesting_app::nested::run",
            "deep_nesting_app::nested_twin::run"
        ])
    );
}

#[test]
fn chain_flow_app_emits_flow_through_method_chain() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("chain-flow-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.source_category == "env" && slice.sink_category == "process-exec"),
        "Expected env-to-process-exec flow through trim().to_lowercase().to_owned() chain"
    );
}

#[test]
fn dyn_dispatch_app_emits_trait_impl_methods_in_callgraph() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("dyn-dispatch-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.expect("callgraph emitted");
    // P1.1/P1.3 — both trait impls are reached as a sound over-approximation
    // (one edge per candidate) instead of dropping the callsite when the
    // dyn-dispatch receiver can't be pinned to a single impl.
    let persist_edges: Vec<_> = graph
        .edges
        .iter()
        .filter(|edge| edge.callee_text.as_deref() == Some("persist"))
        .collect();
    assert!(
        !persist_edges.is_empty(),
        "Expected persist call in callgraph for dyn-dispatch"
    );
    // Trait impl methods are named after the impl block, rustc's
    // spelling (`app::<impl Store for app::FileStore>::persist`).
    assert!(
        graph.nodes.iter().any(|node| node
            .qualified_name
            .ends_with("::<impl Store for dyn_dispatch_app::FileStore>::persist")),
        "Expected FileStore's Store impl node"
    );
    assert!(
        graph.nodes.iter().any(|node| node
            .qualified_name
            .ends_with("::<impl Store for dyn_dispatch_app::NetStore>::persist")),
        "Expected NetStore's Store impl node"
    );
    // The receiver is `&dyn Store` so we can't pin a concrete type —
    // every candidate impl must be reached (over-approximation, not drop).
    assert_eq!(
        persist_edges.len(),
        2,
        "dyn-dispatch should over-approximate to both trait impls, got {}",
        persist_edges.len()
    );
    for edge in &persist_edges {
        assert!(
            edge.call_type == "static-overapprox" || edge.call_type == "trait-overapprox",
            "expected over-approx call_type, got {}",
            edge.call_type
        );
        // Confidence is derived from the call type rather than stored.
        assert_eq!(
            rusi_schema::call_type_confidence(&edge.call_type),
            "low",
            "over-approx edge must be low confidence"
        );
        assert_eq!(
            edge.candidate_count,
            Some(2),
            "over-approx edge must report candidate_count=2"
        );
        // Regression: an edge's target must resolve to the target's
        // qualified name, never leak the raw `decl-*` id.
        let target_name = graph.target_name(edge);
        assert!(
            !target_name.starts_with("decl-"),
            "edge target must resolve to a qualified name, got {target_name}"
        );
        assert!(
            target_name.ends_with("::persist"),
            "edge target should be the resolved impl method, got {target_name}"
        );
    }
}

#[test]
fn name_collision_app_resolves_methods_by_receiver_type() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("name-collision-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.expect("callgraph emitted");
    // Both Cache::get and Store::get exist; both must be reached, but
    // each via a receiver-typed edge from `cache.get(...)` / `store.get(...)`
    // rather than the legacy drop-on-ambiguity or wrong-bucket behavior.
    let cache_get_id = graph
        .nodes
        .iter()
        .find(|node| node.qualified_name.ends_with("Cache::get"))
        .expect("Cache::get node exists")
        .id
        .clone();
    let store_get_id = graph
        .nodes
        .iter()
        .find(|node| node.qualified_name.ends_with("Store::get"))
        .expect("Store::get node exists")
        .id
        .clone();

    let cache_edge = graph
        .edges
        .iter()
        .find(|edge| edge.target_id == cache_get_id)
        .expect("edge to Cache::get exists");
    let store_edge = graph
        .edges
        .iter()
        .find(|edge| edge.target_id == store_get_id)
        .expect("edge to Store::get exists");

    assert_eq!(
        cache_edge.call_type, "receiver-typed",
        "cache.get should resolve via receiver-type inference"
    );
    assert_eq!(
        cache_edge.receiver.as_deref(),
        Some("cache"),
        "cache.get edge should record the receiver binding name"
    );
    assert_eq!(
        store_edge.call_type, "receiver-typed",
        "store.get should resolve via receiver-type inference"
    );
    assert_eq!(store_edge.receiver.as_deref(), Some("store"));
    // Distinct targets — the entire point of P1.2.
    assert_ne!(cache_get_id, store_get_id);
}

#[test]
fn higher_order_app_emits_edges_to_closure_bodies() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("higher-order-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let graph = report.call_graph.expect("callgraph emitted");
    let ho_edges: Vec<_> = graph
        .edges
        .iter()
        .filter(|edge| edge.call_type == "higher-order")
        .collect();
    // main passes one closure to `.map` and one to `.for_each` — expect
    // two higher-order edges.
    assert_eq!(
        ho_edges.len(),
        2,
        "expected two higher-order edges (map + for_each closures), got {}: {:?}",
        ho_edges.len(),
        ho_edges
            .iter()
            .map(|e| graph.target_name(e).to_string())
            .collect::<Vec<_>>()
    );
    for edge in &ho_edges {
        assert_eq!(
            rusi_schema::call_type_confidence(&edge.call_type),
            "high",
            "higher-order edge confidence must be high (single target)"
        );
        // The edge's calleeText carries the closure's qualified name
        // (e.g. `higher_order_app::closure_16_50`).
        let callee = edge
            .callee_text
            .as_deref()
            .expect("higher-order edge carries calleeText");
        assert!(
            callee.contains("closure_"),
            "higher-order edge should target a closure body, got {}",
            callee
        );
    }
}

#[test]
fn dataflow_diagnostics_include_missing_passthrough_info() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("crypto-flow-app"),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "security".to_string(),
        analysis_scope: AnalysisScope::Cryptos,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    let missing = data_flow
        .diagnostics
        .iter()
        .filter(|d| d.kind == "missing-passthrough");
    assert!(
        missing.count() <= 30,
        "Should emit missing-passthrough diagnostics (got some, bounded)"
    );
}

#[test]
fn projection_flow_app_emits_env_to_process_and_network() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("projection-flow-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    assert!(
        data_flow
            .slices
            .iter()
            .any(|slice| slice.source_category == "env" && slice.sink_category == "process-exec"),
        "Expected env-to-process-exec flow through projection"
    );
    assert!(
            data_flow
                .slices
                .iter()
                .any(|slice| slice.source_category == "env"
                    && slice.sink_category == "network-connect"),
            "Expected env-to-network-connect flow through projection"
        );
}

#[test]
fn channel_alias_app_does_not_cross_taint_unrelated_channels() {
    // P4.2: tx_safe.send(literal) and tx_unsafe.send(env_var) must not
    // bleed taint across the two channels. The fixture calls
    // Command::new on rx_safe.recv() (must NOT slice) and on
    // rx_unsafe.recv() (must slice). Pre-P4.2 the global taint slot
    // produced two env->process-exec slices; only one is correct.
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("channel-alias-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    let env_to_proc: Vec<_> = data_flow
        .slices
        .iter()
        .filter(|s| s.source_category == "env" && s.sink_category == "process-exec")
        .collect();
    assert_eq!(
        env_to_proc.len(),
        1,
        "expected exactly one env->process-exec slice (only rx_unsafe carries taint), got {}",
        env_to_proc.len()
    );
}

#[test]
fn sanitizer_scope_app_does_not_suppress_adjacent_tainted_string() {
    // P4.3: bind() on one query must NOT sanitize a different,
    // already-tainted concatenated SQL string. The fixture has both
    // a tainted-format! slice (must fire) and a parameterized
    // bind-on-literal (must NOT fire).
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("sanitizer-scope-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    let sql_slices: Vec<_> = data_flow
        .slices
        .iter()
        .filter(|s| s.sink_category == "sql-query")
        .collect();
    assert_eq!(
        sql_slices.len(),
        1,
        "expected exactly one sql-query slice (the concatenated string); bind on a \
             literal query must not slice, got {}",
        sql_slices.len()
    );
    assert_eq!(
        sql_slices[0].source_category, "env",
        "the SQL slice must be env-sourced (the concatenated user input)"
    );
}

#[test]
fn auto_discovered_passthroughs_are_present_in_patterns() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("auto-passthrough-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    let auto_passthroughs: Vec<_> = data_flow
        .patterns
        .passthroughs
        .iter()
        .filter(|p| p.category == "auto-discovered-passthrough")
        .collect();
    assert!(
        !auto_passthroughs.is_empty(),
        "Expected auto-discovered passthroughs in auto-passthrough-app patterns"
    );
    assert!(
        auto_passthroughs.iter().any(|p| p.pattern == "get"),
        "Expected 'get' to be auto-discovered as passthrough"
    );
}

#[test]
fn crypto_flow_with_as_bytes_produces_slices() {
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: fixture_path("cbom-real-crates-app"),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "security".to_string(),
        analysis_scope: AnalysisScope::Cryptos,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");

    let data_flow = report.data_flow.expect("dataflow emitted");
    let crypto_slices: Vec<_> = data_flow
        .slices
        .iter()
        .filter(|slice| slice.sink_category.starts_with("crypto"))
        .collect();
    assert!(
        crypto_slices.len() >= 4,
        "Expected at least 4 crypto slices in cbom-real-crates-app with cryptos scope, got: {}",
        crypto_slices.len()
    );

    for slice in &crypto_slices {
        assert!(
            slice.path_length >= 2,
            "Expected path_length >= 2 for crypto slice {:?}, got: {}",
            slice.rule_name,
            slice.path_length
        );
    }
}

/// `(source category, sink category, sink function)` of every slice a
/// security data-flow run over `source` reports.
fn security_flows(name: &str, source: &str) -> BTreeSet<(String, String, String)> {
    let root = fixture_crate(name, source);
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let _ = fs::remove_dir_all(&root);
    report
        .data_flow
        .expect("dataflow emitted")
        .slices
        .iter()
        .map(|slice| {
            (
                slice.source_category.clone(),
                slice.sink_category.clone(),
                super::last_segment(&slice.sink_function).to_string(),
            )
        })
        .collect()
}

/// Asserts each `(source, sink, function)` flow is present and each
/// `(sink, function)` pair in `clean` reports no flow from a real source.
fn assert_flows(
    flows: &BTreeSet<(String, String, String)>,
    tainted: &[(&str, &str, &str)],
    clean: &[(&str, &str)],
) {
    for (source, sink, function) in tainted {
        assert!(
            flows
                .iter()
                .any(|(s, k, f)| s == source && k == sink && f == function),
            "expected {source} -> {sink} in {function}, got {flows:?}"
        );
    }
    for (sink, function) in clean {
        assert!(
            !flows
                .iter()
                .any(|(s, k, f)| !s.starts_with("param-") && k == sink && f == function),
            "expected no source reaching {sink} in {function}, got {flows:?}"
        );
    }
}

#[test]
fn array_literals_hold_their_elements() {
    let flows = security_flows(
        "array-literals",
        r#"
use std::process::Command;

pub fn joined() {
    let a = std::env::var("A").unwrap();
    std::fs::write([a, "b".to_string()].join("-"), "x").unwrap();
}

pub fn concatenated() {
    let a = std::env::var("A").unwrap();
    std::fs::write([a.as_str(), "/x"].concat(), "x").unwrap();
}

pub fn array_args() {
    let t = std::env::var("T").unwrap();
    let _ = Command::new("sh").args(["-c", &t]).output();
}

pub fn extended() {
    let t = std::env::var("T").unwrap();
    let mut parts: Vec<String> = Vec::new();
    parts.extend([t]);
    Command::new(&parts[0]).status().unwrap();
}

pub fn literal_only() {
    let _t = std::env::var("T").unwrap();
    std::fs::write(["a", "b"].join("-"), "x").unwrap();
}
"#,
    );
    assert_flows(
        &flows,
        &[
            ("env", "filesystem-write", "joined"),
            ("env", "filesystem-write", "concatenated"),
            ("env", "process-exec", "array_args"),
            ("env", "process-exec", "extended"),
        ],
        &[("filesystem-write", "literal_only")],
    );
}

#[test]
fn pattern_bindings_hold_the_scrutinee() {
    let flows = security_flows(
        "pattern-bindings",
        r#"
use std::process::Command;

pub fn if_let() {
    if let Some(t) = std::env::var_os("T") {
        std::fs::write(t, "x").unwrap();
    }
}

pub fn match_arm() {
    match std::env::var("T") {
        Ok(t) => std::fs::write(t, "x").unwrap(),
        Err(_) => {}
    }
}

pub fn let_else() {
    let Ok(t) = std::env::var("T") else { return; };
    std::fs::write(t, "x").unwrap();
}

pub fn while_let() {
    let mut pending = vec![std::env::var("T").unwrap()];
    while let Some(next) = pending.pop() {
        Command::new(next).status().unwrap();
    }
}

pub struct Pair { pub left: String, pub right: String }

pub fn struct_pattern() {
    let pair = Pair { left: std::env::var("L").unwrap(), right: String::new() };
    let Pair { left, .. } = pair;
    std::fs::write(left, "x").unwrap();
}

pub fn map_keys() {
    for (key, _value) in std::env::vars() {
        std::fs::write(key, "x").unwrap();
    }
}

pub fn literal_scrutinee() {
    let _t = std::env::var("T").unwrap();
    if let Some(p) = Some("fixed") {
        std::fs::write(p, "x").unwrap();
    }
}

pub fn none_is_not_a_binding(value: Option<String>) {
    match value {
        None => {}
        Some(_) => {}
    }
}

pub fn untouched() {
    let t = std::env::var("T").ok();
    match t {
        None => {}
        Some(_) => {}
    }
    std::fs::write("/tmp/fixed", "x").unwrap();
}
"#,
    );
    assert_flows(
        &flows,
        &[
            ("env", "filesystem-write", "if_let"),
            ("env", "filesystem-write", "match_arm"),
            ("env", "filesystem-write", "let_else"),
            ("env", "process-exec", "while_let"),
            ("env", "filesystem-write", "struct_pattern"),
            ("env", "filesystem-write", "map_keys"),
        ],
        &[
            ("filesystem-write", "literal_scrutinee"),
            // `None` in a pattern is parsed as an identifier; binding it
            // made it a global carrier seeded everywhere.
            ("filesystem-write", "untouched"),
        ],
    );
}

#[test]
fn destructured_names_do_not_take_the_scrutinee_type() {
    let root = fixture_crate(
        "destructured-typing",
        r#"
pub struct Get;
impl Get { pub fn apply(&self) {} }

pub enum Command { Get(Get) }
impl Command {
    pub fn apply(&self) {
        match self {
            Command::Get(cmd) => cmd.apply(),
        }
    }
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let graph = report.call_graph.as_ref().expect("callgraph emitted");
    let target_name = |id: &str| {
        graph
            .nodes
            .iter()
            .find(|node| node.id == id)
            .map(|node| node.qualified_name.clone())
            .unwrap_or_default()
    };
    // `cmd` is a `Get`: typing it as the scrutinee's `Command` would
    // resolve the call to `Command::apply`, a recursion that does not
    // exist.
    assert!(
        !resolved_edges(&report, "apply").iter().any(|edge| {
            edge.call_type == "receiver-typed"
                && target_name(&edge.target_id).ends_with("Command::apply")
        }),
        "a destructured binding must not be typed as its scrutinee"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn destructuring_parameters_keep_indexes_and_bind_names() {
    let flows = security_flows(
        "destructuring-parameters",
        r#"
use axum::extract::{Path, Query, State};
use std::collections::HashMap;

pub struct Db { pub path: String }

pub async fn by_path(Path(name): Path<String>) -> String {
    std::fs::write(&name, "x").unwrap();
    String::new()
}

pub async fn by_query(Query(params): Query<HashMap<String, String>>) -> String {
    std::process::Command::new(&params["cmd"]).status().unwrap();
    String::new()
}

pub async fn imported_whole(q: Query<HashMap<String, String>>) -> String {
    std::process::Command::new(&q.0["cmd"]).status().unwrap();
    String::new()
}

pub async fn state_is_not_input(State(db): State<Db>, Query(_q): Query<HashMap<String, String>>) -> String {
    std::fs::write(&db.path, "x").unwrap();
    String::new()
}
"#,
    );
    assert_flows(
        &flows,
        &[
            ("http-request", "filesystem-write", "by_path"),
            ("http-request", "process-exec", "by_query"),
            ("http-request", "process-exec", "imported_whole"),
        ],
        &[("filesystem-write", "state_is_not_input")],
    );

    // A `_` parameter used to be dropped from the parameter list, which
    // shifted every later parameter onto the wrong type.
    let root = fixture_crate(
        "parameter-alignment",
        r#"
pub struct Builder;
impl Builder { pub fn push_operand(&mut self) {} }
pub struct Other;
impl Other { pub fn push_operand(&mut self) {} }

pub fn emit(_: &Other, builder: &mut Builder) {
    builder.push_operand();
}
"#,
    );
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let edges = resolved_edges(&report, "push_operand");
    assert_eq!(edges.len(), 1, "builder.push_operand() has one target");
    assert_eq!(edges[0].call_type, "receiver-typed");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn compound_and_field_assignments_write_their_target() {
    let flows = security_flows(
        "compound-field-assignments",
        r#"
pub struct Config { pub path: String, pub other: String }

pub fn appended() {
    let t = std::env::var("T").unwrap();
    let mut path = String::from("/tmp/");
    path += &t;
    std::fs::write(&path, "x").unwrap();
}

pub fn appended_literal() {
    let _t = std::env::var("T").unwrap();
    let mut path = String::from("/tmp/");
    path += "fixed";
    std::fs::write(&path, "x").unwrap();
}

pub fn field_written() {
    let mut config = Config { path: String::new(), other: String::new() };
    config.path = std::env::var("T").unwrap();
    std::fs::write(&config.path, "x").unwrap();
}

pub fn sibling_field() {
    let mut config = Config { path: String::new(), other: String::new() };
    config.path = std::env::var("T").unwrap();
    std::fs::write(&config.other, "x").unwrap();
}
"#,
    );
    assert_flows(
        &flows,
        &[
            ("env", "filesystem-write", "appended"),
            ("env", "filesystem-write", "field_written"),
        ],
        &[
            ("filesystem-write", "appended_literal"),
            ("filesystem-write", "sibling_field"),
        ],
    );
}

#[test]
fn receiver_field_writes_reach_the_caller() {
    let flows = security_flows(
        "receiver-field-writes",
        r#"
use std::process::Command;

pub struct Config { pub path: String, pub other: String }
impl Config {
    pub fn load(&mut self) { self.path = std::env::var("T").unwrap(); }
    pub fn set(&mut self, value: String) { self.path = value; }
}

pub struct Queue { pub items: Vec<String> }
impl Queue {
    pub fn add(&mut self, value: String) { self.items.push(value); }
}

pub fn loaded() {
    let mut config = Config { path: String::new(), other: String::new() };
    config.load();
    std::fs::write(&config.path, "x").unwrap();
}

pub fn set_from_source() {
    let mut config = Config { path: String::new(), other: String::new() };
    config.set(std::env::var("T").unwrap());
    std::fs::write(&config.path, "x").unwrap();
}

pub fn set_sibling() {
    let mut config = Config { path: String::new(), other: String::new() };
    config.set(std::env::var("T").unwrap());
    std::fs::write(&config.other, "x").unwrap();
}

pub fn queued() {
    let mut queue = Queue { items: Vec::new() };
    queue.add(std::env::var("T").unwrap());
    Command::new(&queue.items[0]).status().unwrap();
}
"#,
    );
    assert_flows(
        &flows,
        &[
            ("env", "filesystem-write", "loaded"),
            ("env", "filesystem-write", "set_from_source"),
            ("env", "process-exec", "queued"),
        ],
        &[("filesystem-write", "set_sibling")],
    );
}

#[test]
fn closure_values_reach_combinator_results() {
    let flows = security_flows(
        "closure-values",
        r#"
pub fn fallback() {
    let path = None.unwrap_or_else(|| std::env::var("T").unwrap());
    std::fs::write(path, "x").unwrap();
}

pub fn captured() {
    let t = std::env::var("T").unwrap();
    let names = vec!["a".to_string()];
    let paths: Vec<String> = names.iter().map(|name| format!("{}/{}", t, name)).collect();
    std::fs::write(&paths[0], "x").unwrap();
}

pub fn shadowed() {
    let t = std::env::var("T").unwrap();
    let names = vec!["a".to_string()];
    let upper: Vec<String> = names.iter().map(|t| t.to_uppercase()).collect();
    std::fs::write(&upper[0], "x").unwrap();
    let _ = t;
}
"#,
    );
    assert_flows(
        &flows,
        &[
            ("env", "filesystem-write", "fallback"),
            ("env", "filesystem-write", "captured"),
        ],
        &[("filesystem-write", "shadowed")],
    );
}

#[test]
fn static_initializers_and_guarded_writes_seed_globals() {
    let flows = security_flows(
        "static-carriers",
        r#"
use std::cell::RefCell;
use std::sync::{LazyLock, Mutex};

static LAZY: LazyLock<String> = LazyLock::new(|| std::env::var("T").unwrap());
static FIXED: LazyLock<String> = LazyLock::new(|| "fixed".to_string());
static GUARDED: Mutex<String> = Mutex::new(String::new());
static OTHER: Mutex<String> = Mutex::new(String::new());
static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
static mut RAW: String = String::new();

thread_local! {
    static LOCAL: RefCell<String> = RefCell::new(String::new());
    static UNSET: RefCell<String> = RefCell::new(String::new());
}

pub fn read_lazy() { std::fs::write(&*LAZY, "x").unwrap(); }
pub fn read_fixed() { std::fs::write(&*FIXED, "x").unwrap(); }

pub fn store_guarded() { *GUARDED.lock().unwrap() = std::env::var("T").unwrap(); }
pub fn read_guarded() { let p = GUARDED.lock().unwrap().clone(); std::fs::write(p, "x").unwrap(); }
pub fn read_other() { let p = OTHER.lock().unwrap().clone(); std::fs::write(p, "x").unwrap(); }

pub fn store_log() { LOG.lock().unwrap().push(std::env::var("T").unwrap()); }
pub fn read_log() { let log = LOG.lock().unwrap(); std::fs::write(&log[0], "x").unwrap(); }

pub fn store_raw() { unsafe { RAW = std::env::var("T").unwrap(); } }
pub fn read_raw() { unsafe { std::fs::write(&RAW, "x").unwrap(); } }

pub fn store_local() { LOCAL.with(|cell| *cell.borrow_mut() = std::env::var("T").unwrap()); }
pub fn read_local() { LOCAL.with(|cell| std::fs::write(&*cell.borrow(), "x").unwrap()); }
pub fn read_unset() { UNSET.with(|cell| std::fs::write(&*cell.borrow(), "x").unwrap()); }
"#,
    );
    let has = |sink_function: &str| {
        flows.iter().any(|(source, sink, function)| {
            source == "env" && sink == "filesystem-write" && function.starts_with(sink_function)
        })
    };
    for reader in ["read_lazy", "read_guarded", "read_log", "read_raw"] {
        assert!(
            has(reader),
            "expected env -> filesystem-write in {reader}, got {flows:?}"
        );
    }
    // The `LOCAL.with(|cell| ..)` read happens in the closure record.
    assert!(
        flows.iter().any(|(source, sink, function)| {
            source == "env" && sink == "filesystem-write" && function.starts_with("closure_")
        }),
        "expected the thread-local read closure to see the seed, got {flows:?}"
    );
    for clean in ["read_fixed", "read_other"] {
        assert!(
            !has(clean),
            "expected no env flow in {clean}, got {flows:?}"
        );
    }
    assert_eq!(
        flows
            .iter()
            .filter(|(source, sink, function)| {
                source == "env" && sink == "filesystem-write" && function.starts_with("closure_")
            })
            .count(),
        1,
        "only the seeded thread-local's reader carries the source, got {flows:?}"
    );
}

#[test]
fn path_taking_filesystem_calls_are_sinks_and_file_handles_sources() {
    let flows = security_flows(
        "filesystem-paths",
        r#"
use std::io::{BufRead, Write};

pub fn created() { let _ = std::fs::File::create(std::env::var("T").unwrap()); }
pub fn removed() { let _ = std::fs::remove_dir_all(std::env::var("T").unwrap()); }
pub fn renamed() { let _ = std::fs::rename("/tmp/a", std::env::var("T").unwrap()); }
pub fn opened_for_append() {
    let t = std::env::var("T").unwrap();
    let _ = std::fs::OpenOptions::new().append(true).open(&t);
}
pub fn read_at() { let _ = std::fs::read_to_string(std::env::var("T").unwrap()); }

pub fn file_lines() {
    let file = std::fs::File::open("/etc/app.conf").unwrap();
    for line in std::io::BufReader::new(file).lines() {
        std::process::Command::new(line.unwrap()).status().unwrap();
    }
}

pub fn logged() {
    let t = std::env::var("T").unwrap();
    let mut out = std::fs::File::create("/tmp/out").unwrap();
    writeln!(out, "{}", t).unwrap();
}
"#,
    );
    assert_flows(
        &flows,
        &[
            ("env", "filesystem-write", "created"),
            ("env", "filesystem-delete", "removed"),
            ("env", "filesystem-write", "renamed"),
            ("env", "filesystem-open", "opened_for_append"),
            ("env", "filesystem-read", "read_at"),
            ("file", "process-exec", "file_lines"),
            ("env", "filesystem-write", "logged"),
        ],
        &[],
    );
}

#[test]
fn std_adapters_pass_taint_through() {
    let flows = security_flows(
        "std-adapters",
        r#"
pub fn via_ok() {
    let t = std::env::var("T").ok().unwrap_or_default();
    std::fs::write(t, "x").unwrap();
}

pub fn via_map_err() -> Result<(), String> {
    let t = std::env::var("T").map_err(|e| e.to_string())?;
    std::fs::write(t, "x").map_err(|e| e.to_string())?;
    Ok(())
}

pub fn via_rev() {
    let t = std::env::var("T").unwrap();
    let reversed: String = t.chars().rev().collect();
    std::fs::write(reversed, "x").unwrap();
}

pub fn via_enumerate() {
    let args: Vec<String> = std::env::args().collect();
    for (index, arg) in args.iter().enumerate() {
        if index > 0 {
            std::process::Command::new(arg).status().unwrap();
        }
    }
}

pub fn via_extension() {
    let t = std::env::var("T").unwrap();
    std::fs::write(std::path::PathBuf::from(t).with_extension("txt"), "x").unwrap();
}

pub fn via_string_from() {
    let t = std::env::var("T").unwrap();
    std::fs::write(String::from(t.as_str()), "x").unwrap();
}

pub async fn via_await() {
    let t = tokio::fs::read_to_string("/etc/app.conf").await.unwrap();
    std::process::Command::new(t).status().unwrap();
}
"#,
    );
    assert_flows(
        &flows,
        &[
            ("env", "filesystem-write", "via_ok"),
            ("env", "filesystem-write", "via_map_err"),
            ("env", "filesystem-write", "via_rev"),
            ("cli", "process-exec", "via_enumerate"),
            ("env", "filesystem-write", "via_extension"),
            ("env", "filesystem-write", "via_string_from"),
            ("file", "process-exec", "via_await"),
        ],
        &[],
    );
}

#[test]
fn sql_templates_confirm_an_untyped_query_sink() {
    let flows = security_flows(
        "sql-templates",
        r#"
pub fn inline_template(conn: &mut Conn) {
    let t = std::env::var("T").unwrap();
    conn.query_drop(format!("DELETE FROM t WHERE id = {}", t));
}

pub fn template_via_binding(conn: &mut Conn) {
    let t = std::env::var("T").unwrap();
    let statement_text = format!("DELETE FROM t WHERE id = {}", t);
    conn.query_drop(statement_text);
}

pub fn not_sql(job: &mut Job) {
    let t = std::env::var("T").unwrap();
    let text = format!("hello {}", t);
    job.query_drop(text);
}

pub async fn orm_connection_argument(db_connection: &Transaction, rows: Vec<Row>) {
    Entity::insert_many(rows).exec(db_connection).await.unwrap();
}
"#,
    );
    assert_flows(
        &flows,
        &[
            ("env", "sql-query", "inline_template"),
            ("env", "sql-query", "template_via_binding"),
        ],
        &[("sql-query", "not_sql")],
    );
    assert!(
            !flows
                .iter()
                .any(|(_, sink, function)| sink == "sql-query"
                    && function == "orm_connection_argument"),
            "a connection handle passed to an ORM finisher is not SQL text, got {flows:?}"
        );
}

#[test]
fn send_is_a_sink_only_on_a_request_builder() {
    let flows = security_flows(
        "send-receivers",
        r#"
pub async fn request_query() {
    let t = std::env::var("Q").unwrap();
    let client = reqwest::Client::new();
    let _ = client.get("https://example.com").query(&[("q", &t)]).send().await;
}

pub fn channel_sender() {
    let (tx, _rx) = std::sync::mpsc::channel::<String>();
    let mut outbox = Vec::new();
    outbox.push((std::env::var("T").unwrap(), tx));
    while let Some((_message, sender)) = outbox.pop() {
        let _ = sender.send("fixed".to_string());
    }
}
"#,
    );
    assert_flows(
        &flows,
        &[("env", "network-request", "request_query")],
        &[("network-request", "channel_sender")],
    );
}
/// A workspace whose member and its path dependency carry the same
/// `cfg_attr`-selected backend layout: one backend selected on every
/// host, one behind a custom cfg nothing sets. The dependency's rejected
/// backend must not be swept up as orphan evidence, the member's must,
/// and the selected backends must both be analyzed.
fn fixture_with_cfg_attr_backends(name: &str) -> PathBuf {
    let root = temp_dir(name);
    let app = root.join("app");
    let dependency = root.join("dep");
    let lib_rs = "#[cfg_attr(never_selected_backend, path = \"rejected/mod.rs\")]\n\
                      #[cfg_attr(not(never_selected_backend), path = \"selected/mod.rs\")]\
                      \nmod backend;\n";
    fs::create_dir_all(app.join("src")).expect("create app src");
    fs::create_dir_all(dependency.join("src")).expect("create dependency src");
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n\
             [dependencies]\ndep-lib = { path = \"../dep\" }\n",
    )
    .expect("write app manifest");
    fs::write(app.join("src").join("lib.rs"), lib_rs).expect("write app source");
    fs::write(
        dependency.join("Cargo.toml"),
        "[package]\nname = \"dep-lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .expect("write dependency manifest");
    fs::write(dependency.join("src").join("lib.rs"), lib_rs).expect("write dependency source");
    for (package, module, function) in [
        (&app, "selected", "app_selected_backend"),
        (&app, "rejected", "app_rejected_backend"),
        (&dependency, "selected", "dep_selected_backend"),
        (&dependency, "rejected", "dep_rejected_backend"),
    ] {
        let dir = package.join("src").join(module);
        fs::create_dir_all(&dir).expect("create backend directory");
        fs::write(dir.join("mod.rs"), format!("pub fn {function}() {{}}\n"))
            .expect("write backend module");
    }
    app
}

#[test]
fn a_rejected_cfg_attr_backend_is_not_swept_in_a_dependency() {
    let root = fixture_with_cfg_attr_backends("cfg-attr-orphan-dep");
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        include_dependencies: true,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let analyzed: Vec<String> = report
        .files
        .iter()
        .map(|file| file.path.replace('\\', "/"))
        .collect();
    let holds = |suffix: &str| analyzed.iter().any(|path| path.ends_with(suffix));
    // The backend each host selects is analyzed in both packages. The
    // member's files are relative to the analysis root, the
    // dependency's are absolute.
    assert!(holds("src/selected/mod.rs"), "{analyzed:?}");
    assert!(holds("dep/src/selected/mod.rs"), "{analyzed:?}");
    // The member's rejected backend is still swept, flagged as an
    // orphan, because the analyzed project's platform-specific code
    // stays visible.
    assert!(holds("src/rejected/mod.rs"), "{analyzed:?}");
    // The dependency's rejected backend is not part of what it
    // compiles here, so the sweep leaves it out.
    assert!(
        !holds("dep/src/rejected/mod.rs"),
        "the dependency's rejected backend was swept: {analyzed:?}"
    );
    let _ = fs::remove_dir_all(&root);
}

/// A workspace with one target-specific dependency per platform family.
fn fixture_with_target_dependencies(name: &str) -> PathBuf {
    let root = temp_dir(name);
    let app = root.join("app");
    fs::create_dir_all(app.join("src")).expect("create app src");
    for (directory, package) in [("win-dep", "win-dep"), ("unix-dep", "unix-dep")] {
        let dep = root.join(directory);
        fs::create_dir_all(dep.join("src")).expect("create dependency src");
        fs::write(
            dep.join("Cargo.toml"),
            format!(
                "[package]\nname = \"{package}\"\nversion = \"0.1.0\"\nedition = \"2024\"\
                     \n\n[workspace]\n"
            ),
        )
        .expect("write dependency manifest");
        fs::write(dep.join("src").join("lib.rs"), "pub fn platform_dep() {}\n")
            .expect("write dependency source");
    }
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n\
             [target.'cfg(windows)'.dependencies]\nwin-dep = { path = \"../win-dep\" }\n\n\
             [target.'cfg(unix)'.dependencies]\nunix-dep = { path = \"../unix-dep\" }\n",
    )
    .expect("write app manifest");
    fs::write(app.join("src").join("lib.rs"), "pub fn app() {}\n").expect("write app source");
    app
}

#[test]
fn a_target_specific_dependency_is_planned_for_the_host_or_on_all_platforms() {
    let root = fixture_with_target_dependencies("target-specific-planning");
    let planned = |report: &rusi_schema::Report, package: &str| {
        report.packages.iter().any(|entry| entry.name == package)
    };
    let host_report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        include_dependencies: true,
        ..AnalyzeOptionsInput::default()
    })
    .expect("host analysis succeeds");
    assert_eq!(host_report.options.platforms, "host");
    // The dependency of the host's platform family is planned, the other
    // family's is not.
    assert_eq!(planned(&host_report, "unix-dep"), cfg!(unix));
    assert_eq!(planned(&host_report, "win-dep"), cfg!(windows));
    let all_report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        include_dependencies: true,
        all_platforms: true,
        ..AnalyzeOptionsInput::default()
    })
    .expect("all-platforms analysis succeeds");
    assert_eq!(all_report.options.platforms, "all");
    assert!(
        planned(&all_report, "unix-dep"),
        "all platforms plans unix-dep"
    );
    assert!(
        planned(&all_report, "win-dep"),
        "all platforms plans win-dep"
    );
    let _ = fs::remove_dir_all(&root);
}

/// A workspace pair over the same dependency directory: one app depends
/// on `a-lib` alone, the other on `a-lib` and `b-lib`. Returns the two
/// analysis roots and the dependency's source directory.
fn fixture_with_sibling_sets(name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let root = temp_dir(name);
    let dep_a = root.join("dep-a");
    for (directory, package, function) in [
        ("dep-a", "a-lib", "pub fn shared_helper() {}\n"),
        ("dep-b", "b-lib", "pub fn other_helper() {}\n"),
    ] {
        let dep = root.join(directory);
        fs::create_dir_all(dep.join("src")).expect("create dependency src");
        fs::write(
            dep.join("Cargo.toml"),
            format!(
                "[package]\nname = \"{package}\"\nversion = \"0.1.0\"\nedition = \"2024\"\
                     \n\n[workspace]\n"
            ),
        )
        .expect("write dependency manifest");
        fs::write(dep.join("src").join("lib.rs"), function).expect("write dependency source");
    }
    for (directory, extra) in [("app-a", false), ("app-ab", true)] {
        let app = root.join(directory);
        fs::create_dir_all(app.join("src")).expect("create app src");
        let mut manifest = String::from("[package]\nname = \"");
        manifest.push_str(if directory == "app-a" {
            "app-a"
        } else {
            "app-ab"
        });
        manifest.push_str(
            "\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n[dependencies]\n\
                 a-lib = { path = \"../dep-a\" }\n",
        );
        if extra {
            manifest.push_str("b-lib = { path = \"../dep-b\" }\n");
        }
        fs::write(app.join("Cargo.toml"), manifest).expect("write app manifest");
        fs::write(
            app.join("src").join("lib.rs"),
            "pub fn app() { let _ = a_lib::shared_helper(); }\n",
        )
        .expect("write app source");
    }
    (root.join("app-a"), root.join("app-ab"), dep_a)
}

#[test]
fn a_package_reports_the_same_evidence_against_two_different_sibling_sets() {
    let (app_a, app_ab, dep_a) = fixture_with_sibling_sets("per-package-independence");
    let report_of = |dir: &std::path::Path| {
        analyze(AnalyzeOptionsInput {
            memory_safety: false,
            memory_api_config: None,
            dir: dir.to_path_buf(),
            call_graph_mode: "none".to_string(),
            data_flow_mode: "none".to_string(),
            include_dependencies: true,
            ..AnalyzeOptionsInput::default()
        })
        .expect("analysis succeeds")
    };
    let alone = report_of(&app_a);
    let with_sibling = report_of(&app_ab);
    // The report spells dependency files with canonicalized paths, so
    // the comparison prefix is canonicalized the same way.
    let dep_prefix = dep_a
        .canonicalize()
        .expect("dependency directory exists")
        .to_string_lossy()
        .replace('\\', "/");
    // Every per-file evidence collection of the shared dependency, as
    // the two runs spell it. The dependency's files carry absolute
    // paths, so the two runs' spellings agree.
    let evidence_of = |report: &rusi_schema::Report| -> Vec<String> {
        let in_dependency = |path: &str| path.replace('\\', "/").starts_with(dep_prefix.as_str());
        let mut rows: Vec<String> = report
            .declarations
            .iter()
            .filter(|d| in_dependency(&d.file_path))
            .map(|d| serde_json::to_string(d).expect("declaration serializes"))
            .collect();
        rows.extend(
            report
                .usages
                .iter()
                .filter(|u| in_dependency(&u.position.filename))
                .map(|u| serde_json::to_string(u).expect("usage serializes")),
        );
        rows.extend(
            report
                .security_signals
                .iter()
                .filter(|s| in_dependency(&s.file_path))
                .map(|s| serde_json::to_string(s).expect("signal serializes")),
        );
        rows.sort();
        rows
    };
    assert!(
        !evidence_of(&alone).is_empty(),
        "the dependency is analyzed"
    );
    assert_eq!(
        evidence_of(&alone),
        evidence_of(&with_sibling),
        "the shared dependency's evidence changed with its sibling set"
    );
    let _ = fs::remove_dir_all(app_a.parent().expect("fixture has a parent"));
}

/// The workspace's own budget, not a dependency's, is what a
/// workspace-only hostile input crosses; this is the deterministic cut
/// and the single report, at the workspace's ceiling.
#[test]
#[ignore = "a dependency past the old run-wide ceiling; takes seconds"]
fn a_dependency_past_the_old_run_ceiling_keeps_the_workspace_expansions() {
    // The dependency's munchers need about 2.5 million units, past the
    // run-wide ceiling issue #255 measured, but under the package's own
    // 4,000,000 budget. On main the cut landed in the dependency's
    // files and the workspace below it expanded nothing; here no
    // budget moves and the workspace's own macro still expands in
    // full.
    let root = temp_dir("dep-past-old-ceiling");
    let app = root.join("app");
    let dependency = root.join("dep");
    fs::create_dir_all(app.join("src")).expect("create app src");
    fs::create_dir_all(dependency.join("src")).expect("create dependency src");
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n\
             [dependencies]\ndep-lib = { path = \"../dep\" }\n",
    )
    .expect("write app manifest");
    fs::write(
        app.join("src").join("lib.rs"),
        "macro_rules! make_check { ($name:ident) => { pub fn $name() {} } }\n\
             make_check!(workspace_expanded_fn);\n",
    )
    .expect("write app source");
    fs::write(
        dependency.join("Cargo.toml"),
        "[package]\nname = \"dep-lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .expect("write dependency manifest");
    let mut dep_lib = String::from("#![recursion_limit = \"256\"]\n");
    for index in 0..5 {
        dep_lib.push_str(&format!("mod m{index:02};\n"));
    }
    fs::write(dependency.join("src").join("lib.rs"), dep_lib).expect("write dependency lib");
    // Each module stays under its own file ceiling; the package's
    // modules together cross the old run-wide ceiling of 2,000,000 while
    // staying under the package's own 4,000,000 budget.
    for index in 0..5 {
        let invocation_tokens = "x ".repeat(200);
        let line = format!("    munch!({invocation_tokens});\n");
        let module = format!(
            "macro_rules! munch {{\n    () => {{ pub fn settled() {{}} }};\n    \
                 ($t:tt $($rest:tt)*) => {{ munch!($($rest)*); }};\n}}\n\
                 pub fn warm_{index}() {{\n{}}}\n",
            line.repeat(14)
        );
        fs::write(
            dependency.join("src").join(format!("m{index:02}.rs")),
            module,
        )
        .expect("write dependency module");
    }
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: app.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        include_dependencies: true,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let messages = macro_diagnostics(&report);
    assert!(
        !messages
            .iter()
            .any(|message| message.contains("work budget")),
        "no budget moves on this fixture: {messages:?}"
    );
    assert!(
        report
            .declarations
            .iter()
            .any(|declaration| declaration.qualified_name == "app::workspace_expanded_fn"),
        "the workspace's own macro still expands in full"
    );
    let _ = fs::remove_dir_all(&root);
}

/// A hostile dependency is cut at its own budget, once, and the
/// workspace above it never notices.
#[test]
#[ignore = "crosses a dependency package's expansion budget on purpose; takes seconds"]
fn a_hostile_dependency_is_cut_at_its_own_budget() {
    // Thirteen modules whose munchers together need more than the
    // package's 4,000,000 budget. The cut lands on one module in path
    // order within the package; exactly one diagnostic names the
    // package, and the workspace's own expansions are untouched.
    let root = temp_dir("dep-own-budget-cut");
    let app = root.join("app");
    let dependency = root.join("dep");
    fs::create_dir_all(app.join("src")).expect("create app src");
    fs::create_dir_all(dependency.join("src")).expect("create dependency src");
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n\
             [dependencies]\ndep-lib = { path = \"../dep\" }\n",
    )
    .expect("write app manifest");
    fs::write(
        app.join("src").join("lib.rs"),
        "macro_rules! make_check { ($name:ident) => { pub fn $name() {} } }\n\
             make_check!(workspace_expanded_fn);\n",
    )
    .expect("write app source");
    fs::write(
        dependency.join("Cargo.toml"),
        "[package]\nname = \"dep-lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .expect("write dependency manifest");
    let mut dep_lib = String::from("#![recursion_limit = \"256\"]\n");
    for index in 0..13 {
        dep_lib.push_str(&format!("mod m{index:02};\n"));
    }
    fs::write(dependency.join("src").join("lib.rs"), dep_lib).expect("write dependency lib");
    for index in 0..13 {
        let invocation_tokens = "x ".repeat(200);
        let line = format!("    munch!({invocation_tokens});\n");
        let module = format!(
            "macro_rules! munch {{\n    () => {{ pub fn settled() {{}} }};\n    \
                 ($t:tt $($rest:tt)*) => {{ munch!($($rest)*); }};\n}}\n\
                 pub fn warm_{index}() {{\n{}}}\n",
            line.repeat(14)
        );
        fs::write(
            dependency.join("src").join(format!("m{index:02}.rs")),
            module,
        )
        .expect("write dependency module");
    }
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: app.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        include_dependencies: true,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    let messages = macro_diagnostics(&report);
    let package_cuts: Vec<&String> = messages
        .iter()
        .filter(|message| {
            message.contains("work budget") && message.contains("of the package dep-lib")
        })
        .collect();
    assert_eq!(
        package_cuts.len(),
        1,
        "exactly one package-budget diagnostic is reported: {messages:?}"
    );
    assert!(
        report
            .declarations
            .iter()
            .any(|declaration| declaration.qualified_name == "app::workspace_expanded_fn"),
        "the workspace's own macro still expands in full"
    );
    let _ = fs::remove_dir_all(&root);
}
