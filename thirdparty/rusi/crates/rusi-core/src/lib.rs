use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use cargo_metadata::{Metadata, MetadataCommand, Package};
use indexmap::IndexMap;
use proc_macro2::{Span, TokenTree};
use quote::ToTokens;
use rusi_schema::fixpoint::{
    Dependents, IndexedTable, TrackedIndexReads, WaveWorklist, callee_first_order, join_map,
    join_set,
};
use rusi_schema::{
    AnalysisOptions, CallGraph, CallGraphEdge, CallGraphNode, CryptoComponent, CryptoEvidence,
    CryptoFinding, CryptoLibrary, CryptoMaterial, DataFlowEdge, DataFlowEvidence,
    DataFlowMethodSummary, DataFlowNode, DataFlowPattern, DataFlowPatternSet, DataFlowSlice,
    DataFlowStats, Declaration, Diagnostic, FileEvidence, GraphStats, ImportUsage, LibraryUsage,
    ModuleRef, PackageEvidence, Position, Report, RuntimeInfo, SecuritySignal, Stats, ToolInfo,
};
pub(crate) use rusi_schema::{relative_display_path, stable_id};

/// Internal hash maps use the fast non-cryptographic hasher; report ids are
/// still SHA-256 from `stable_id`.
pub(crate) type HashMap<K, V> = std::collections::HashMap<K, V, fast_hash::FastBuildHasher>;
pub(crate) type HashSet<T> = std::collections::HashSet<T, fast_hash::FastBuildHasher>;

use serde::{Deserialize, Serialize};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{
    Expr, ExprAsync, ExprBlock, ExprCall, ExprClosure, ExprField, ExprLit, ExprMacro,
    ExprMethodCall, ExprParen, ExprPath, ExprReference, ExprReturn, ExprTuple, FnArg, ImplItem,
    Item, ItemFn, ItemImpl, ItemMod, Lit, Pat, PatIdent, PatType, ReturnType, Signature, Stmt,
    Token, UseRename, UseTree,
};

mod api_discovery;
mod body_stage;
pub mod cache_dir;
mod cfg;
mod crate_purls;
mod crate_reach;
mod crypto_choice;
mod crypto_collect;
mod crypto_rules;
mod endpoint_auth;
mod import_resolution;
mod macro_expand;
mod memsafe_stable;
mod metadata_cache;
mod modeling;
mod module_tree;
pub mod multi;
mod nesting;
pub mod network;
mod package_cache;
mod package_key;
pub mod package_store;
pub mod read_only;
mod source_scan;
pub mod stats;
mod type_inference;
mod type_names;
mod typed_receivers;

use api_discovery::discover_api_endpoints;
use cfg::{CfgEvaluator, CfgExpr, CfgOptions};
use crypto_collect::{CryptoDetection, CryptoScope, resolve_pending_key_sizes};
use crypto_rules::classify_crypto_import_path;
use import_resolution::{ImportResolution, ItemTable, UseRecord, collect_use_records};
pub use macro_expand::SuffixStripWriter;
use memsafe_stable::{inventory_match, send_findings};
pub use modeling::{AnalysisScope, load_custom_pattern_set};
use modeling::{crypto_only_pattern_set, merge_pattern_sets, retain_crypto_focus};

const TOOL_NAME: &str = "rusi";
const TOOL_DESCRIPTION: &str = "Rust source analysis inspector";

pub const BACKEND_STABLE: &str = "stable";
pub const BACKEND_COMPILER: &str = "compiler";
pub const DATAFLOW_SECURITY: &str = "security";
pub const DATAFLOW_SECURITY_DEPS: &str = "security-deps";

/// Stable bootstrap configuration for the first `rusi` engine.
///
/// This implementation intentionally uses Cargo metadata plus parsed Rust
/// source so the schema/orchestrator and review workflow can move forward on
/// stable toolchains. A future compiler-backed HIR/MIR engine can plug into the
/// same orchestration layer and schema.
#[derive(Debug, Clone)]
pub struct AnalyzeOptionsInput {
    pub dir: PathBuf,
    pub backend: String,
    pub analysis_scope: AnalysisScope,
    pub call_graph_mode: String,
    pub data_flow_mode: String,
    pub custom_data_flow_patterns: Option<DataFlowPatternSet>,
    pub include_tests: bool,
    pub debug: bool,
    /// Maximum call-graph edges emitted for one ambiguous call site.
    ///
    /// An unresolved bare method name matches every same-named candidate in
    /// the workspace, and emitting the full cross product dominates both the
    /// report size and peak memory (on wasm-tools: 97% of 1.15M edges, 785 MB
    /// of a 790 MB report) without telling a consumer anything a candidate
    /// count would not. Over-approximated sites are truncated to this many
    /// edges, ordered so the most plausible targets survive, and the surviving
    /// edges carry the true `candidateCount` plus `candidatesTruncated`.
    ///
    /// `0` disables the cap and restores the full cross product. Exactly
    /// resolved sites (`static`, `trait-impl`, `receiver-typed`,
    /// `higher-order`, `external`) are never capped.
    pub max_call_candidates: usize,
    /// The same ceiling for the call sites inside dependency function bodies,
    /// which exist only under `security-deps`.
    ///
    /// Reachability follows every emitted edge, so a dependency-internal site
    /// that fans out to eight candidates pulls eight functions into the body
    /// stage, each of which fans out in turn. A smaller ceiling for those
    /// sites keeps the reached set to what a dependency's own calls most
    /// plausibly name. `0` disables it.
    pub max_dep_call_candidates: usize,
    /// Also analyze the resolved dependency crates, not just the workspace.
    ///
    /// Dependencies are analyzed at a lighter tier by default: their `lib`
    /// target only, and declarations/imports/impls/usage evidence without
    /// function bodies. That is enough to resolve a workspace call *into* a
    /// dependency, which is otherwise reported as merely external. Bodies,
    /// which taint needs to flow *through* a dependency, are collected only
    /// under the `security-deps` data-flow mode, and then only for the
    /// dependency functions the workspace can reach through the call graph:
    /// a dependency closure is typically an order of magnitude larger than the
    /// workspace (283 packages and 5,913 files against 28 and 375, on
    /// wasm-tools 1.247.0), and most of its functions are never called.
    pub include_dependencies: bool,
    /// Run without the dependency package cache: no reads, no writes, no
    /// sweep. Set by `--no-cache`, or by a non-empty `RUSI_NO_CACHE`.
    pub no_cache: bool,
    /// Plan every platform's packages in a `--deps` run, not only the host's.
    ///
    /// Cargo resolves one dependency graph per platform, and a lockfile
    /// usually carries packages the host build never compiles (windows-sys
    /// on macOS, say), which the analysis would otherwise read and expand
    /// for nothing. The default asks `cargo metadata` for the host's graph
    /// with `--filter-platform`; this flag keeps every locked platform.
    pub all_platforms: bool,
    /// Run the memory-safety fact passes and rules. On the compiler backend
    /// the findings land on the report's `memory_safety_findings`; on the
    /// stable backend the run records `unsafe impl Send`/`Sync` as
    /// RUSI-MS-SEND-001 findings at low confidence the same way, plus a
    /// low-confidence signal per call to an unsafe API in the inventory.
    /// Set by the `memory-safety` command.
    pub memory_safety: bool,
    /// The `--memory-api-config` file, parsed against the compiled-in
    /// inventory: entries add or replace by name.
    pub memory_api_config: Option<std::path::PathBuf>,
}

/// Default ceiling on edges emitted per ambiguous call site.
pub const DEFAULT_MAX_CALL_CANDIDATES: usize = 8;

/// Default ceiling on edges emitted per ambiguous call site inside a
/// dependency function body.
pub const DEFAULT_MAX_DEP_CALL_CANDIDATES: usize = 4;

impl Default for AnalyzeOptionsInput {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("."),
            backend: BACKEND_STABLE.to_string(),
            analysis_scope: AnalysisScope::Default,
            call_graph_mode: "static".to_string(),
            data_flow_mode: DATAFLOW_SECURITY.to_string(),
            custom_data_flow_patterns: None,
            include_tests: false,
            debug: false,
            max_call_candidates: crate::DEFAULT_MAX_CALL_CANDIDATES,
            max_dep_call_candidates: crate::DEFAULT_MAX_DEP_CALL_CANDIDATES,
            include_dependencies: false,
            no_cache: false,
            all_platforms: false,
            memory_safety: false,
            memory_api_config: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CompilerBackendPayload {
    pub diagnostics: Vec<Diagnostic>,
    pub files: Vec<FileEvidence>,
    pub imports: Vec<ImportUsage>,
    pub declarations: Vec<Declaration>,
    pub usages: Vec<LibraryUsage>,
    pub security_signals: Vec<SecuritySignal>,
    pub crypto: Option<CryptoEvidence>,
    pub call_graph: Option<CallGraph>,
    pub data_flow: Option<DataFlowEvidence>,
    /// The memory-safety findings of the compiler backend, in the shared
    /// contract. Empty when the run asked for none.
    pub memory_safety_findings: Vec<rusi_schema::memsafe::MemorySafetyFinding>,
    /// `rustc --version` of the toolchain the compiler backend resolved,
    /// which is not necessarily the `rustc` first on `PATH`. The report's
    /// runtime names this one when it is known.
    pub rustc_version: Option<String>,
    /// `cargo --version` of that same toolchain.
    pub cargo_version: Option<String>,
    /// The toolchain `--toolchain` named, whose cargo reads the project's
    /// metadata. `None` reads it with the default cargo.
    pub toolchain: Option<String>,
    /// Work counters the wrapper's data-flow passes measured, summed over the
    /// crate artifacts the driver merged. None for a payload with no counts.
    pub work_counts: Option<rusi_schema::WrapperWorkCounts>,
}

// Module declarations for the stable backend.
mod call_graph;
mod call_tables;
mod collector;
mod concrete;
mod dataflow;
mod discovery;
mod evidence;
mod fast_hash;
mod imports;
mod ir;
mod item_code;
mod item_model;
mod lowering;
mod patterns;
mod pipeline;
mod planning;
mod report;
mod resolution;
mod runtime;
mod summaries;

pub(crate) use call_graph::*;
pub(crate) use call_tables::*;
pub(crate) use collector::*;
pub(crate) use concrete::*;
pub(crate) use crate_purls::{CratePurls, NameStyle};
pub(crate) use crate_reach::{CrateEvidence, CrateLinks};
pub(crate) use dataflow::*;
pub(crate) use discovery::*;
pub(crate) use evidence::*;
pub(crate) use imports::*;
pub(crate) use ir::*;
pub(crate) use item_code::MacroCode;
pub(crate) use lowering::*;
pub use patterns::built_in_dataflow_patterns;
pub(crate) use pipeline::*;
pub(crate) use planning::*;
pub(crate) use report::*;
pub(crate) use resolution::*;
pub(crate) use runtime::*;
pub(crate) use summaries::*;

/// Serializes the tests that set or read process-wide state: environment
/// variables such as `RUSTFLAGS` and `RUSI_THREADS`, and the cargo metadata
/// cache keyed on them. Every module with such tests takes this one lock, so a
/// test in one module never sees a variable another module set.
#[cfg(test)]
pub(crate) fn process_state_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod call_target_tests;
#[cfg(test)]
mod crate_attribution_tests;
#[cfg(test)]
mod crypto_choice_tests;
#[cfg(test)]
mod crypto_rules_tests;
/// Which dependency crates a call matched by name alone reaches.
#[cfg(test)]
mod dependency_reach_tests;
#[cfg(test)]
mod determinism_tests;
#[cfg(test)]
mod dyn_dispatch_helper_tests;
/// The fixpoints of the stable backend: loop regions and the walk over them,
/// type bindings that settle over more than a few passes, and the summary
/// schedule over the call graph.
#[cfg(test)]
mod fixpoint_tests;
#[cfg(test)]
mod impl_form_matching_tests;
/// Which `use` declarations bind a call for the unsafe API inventory matcher:
/// the exact enclosing module and block, whatever the source order.
#[cfg(test)]
mod import_scope_tests;
#[cfg(test)]
mod item_code_tests;
#[cfg(test)]
mod package_purl_tests;
/// Tests for the taint passthrough catalogs.
///
/// A missing passthrough is invisible in normal use — the analysis simply
/// reports fewer findings — so the catalogs are asserted directly rather than
/// only through end-to-end fixtures.
#[cfg(test)]
mod passthrough_catalog_tests;
#[cfg(test)]
mod provided_flow_tests;
#[cfg(test)]
mod receiver_type_tests;
#[cfg(test)]
mod rust_1_101_tests;
#[cfg(test)]
mod taint_bound_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod typed_call_tests;
#[cfg(test)]
mod typed_limits_tests;

/// Analyze a Cargo workspace or package directory and emit a deterministic report.
pub fn analyze(options: AnalyzeOptionsInput) -> Result<Report> {
    analyze_with_optional_compiler(options, None)
}

/// Analyze a directory while allowing a compiler backend to contribute callgraph,
/// data-flow, and diagnostic information through a stable intermediate payload.
///
/// The analysis runs on its own thread with [`analysis_stack_size`] bytes of
/// stack, whatever thread calls this.
pub fn analyze_with_optional_compiler(
    options: AnalyzeOptionsInput,
    compiler_payload: Option<CompilerBackendPayload>,
) -> Result<Report> {
    on_analysis_stack(move || analyze_on_this_thread(options, compiler_payload))?
}

/// Hidden fuzzing entry point for the macro matcher and transcriber.
#[doc(hidden)]
pub fn fuzz_expand_macro(input: &str) {
    macro_expand::fuzz_expand_macro(input);
}

/// Stack size, in bytes, for every thread that parses or analyzes source.
///
/// `syn` parses, and rusi lowers and evaluates, expressions recursively, so
/// the stack decides how deeply nested an expression rusi can take. rustc runs
/// its compiler on 16 MiB (rust-lang/rust#160535), and rusi does the same, so
/// source that rustc accepts does not overflow rusi. The 2 MiB Rust gives a
/// spawned thread by default gave out on a 1,000-deep expression, and the main
/// thread's 8 MiB (1 MiB on Windows) was not much better. `RUST_MIN_STACK`
/// overrides the size, as it does for rustc.
pub fn analysis_stack_size() -> usize {
    // Code without optimizations needs several times the stack.
    const DEFAULT_STACK_SIZE: usize = if cfg!(debug_assertions) {
        96 * 1024 * 1024
    } else {
        16 * 1024 * 1024
    };
    std::env::var("RUST_MIN_STACK")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|size| *size > 0)
        .unwrap_or(DEFAULT_STACK_SIZE)
}

/// Runs `work` on a scoped thread with [`analysis_stack_size`] bytes of stack.
pub use runtime::with_worker_limit;

pub fn on_analysis_stack<T: Send>(work: impl FnOnce() -> T + Send) -> Result<T> {
    let inherited_limit = runtime::current_worker_limit();
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("rusi-analysis".to_string())
            .stack_size(analysis_stack_size())
            .spawn_scoped(scope, move || {
                let _limit_guard = runtime::WorkerLimitGuard::set(inherited_limit);
                work()
            })
            .context("failed to start the analysis thread")?;
        Ok(handle
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
    })
}

fn analyze_on_this_thread(
    options: AnalyzeOptionsInput,
    compiler_payload: Option<CompilerBackendPayload>,
) -> Result<Report> {
    let analysis_root = fs::canonicalize(&options.dir)
        .with_context(|| format!("failed to resolve {}", options.dir.display()))?;
    let pool = module_tree::DiscoveryPool::spawn(analysis_worker_count());
    let _pool_guard = set_current_pool(&pool);
    debug_log(
        options.debug,
        format_args!("pass=metadata root={}", analysis_root.display()),
    );
    // A --deps run plans the packages the host build uses: cargo resolves
    // one dependency graph per platform, and a lockfile usually carries
    // packages this host never compiles. Platform selection is cargo's own
    // logic, so the run asks it, through --filter-platform, rather than
    // re-walking the resolve graph against the cfg set. A cargo too old to
    // read the flag falls back to the unfiltered graph, which is the
    // --all-platforms behaviour, with a note in the debug log.
    let offline = network::is_offline(&analysis_root);
    if offline {
        network::require_toolchain(&analysis_root, None)?;
    }
    let toolchain = compiler_payload
        .as_ref()
        .and_then(|payload| payload.toolchain.clone());
    let platform_filter = (!options.all_platforms && options.include_dependencies)
        .then(|| host_triple(toolchain.as_deref(), offline))
        .flatten();
    // What the report says it planned: `host` only when cargo really
    // filtered the graph, so a run whose filter could not be applied (no
    // rustc to ask, or a cargo that rejects the flag) says `all`. A run
    // without --deps plans no dependency packages and follows the flag.
    let mut platforms_planned =
        if options.all_platforms || (platform_filter.is_none() && options.include_dependencies) {
            "all"
        } else {
            "host"
        };
    let metadata_no_deps = !options.include_dependencies
        && options.call_graph_mode == "none"
        && options.data_flow_mode == "none"
        && compiler_payload.is_none()
        && !options.memory_safety;
    let metadata_cache_enabled = !options.no_cache && !package_store::disabled_by_env();
    let request_no_deps =
        metadata_no_deps && metadata_cache::single_package_manifest(&analysis_root);
    let mut reduced_to = None;
    let mut metadata = match metadata_cache::load_metadata_cached(
        &analysis_root,
        platform_filter.as_deref(),
        toolchain.as_deref(),
        request_no_deps,
        metadata_cache_enabled,
    ) {
        Ok(metadata) => metadata,
        Err(error) if platform_filter.is_some() => {
            platforms_planned = "all";
            debug_log(
                options.debug,
                format_args!(
                    "pass=metadata platforms=all reason={error}; the installed cargo may not \
                     read --filter-platform"
                ),
            );
            metadata_cache::load_metadata_cached(
                &analysis_root,
                None,
                toolchain.as_deref(),
                false,
                metadata_cache_enabled,
            )?
        }
        Err(error) => {
            // Cargo wants the sources of the crates of every platform. Those of
            // the host are enough for a report.
            let host = (offline && network::is_missing_crate(&error))
                .then(|| host_triple(toolchain.as_deref(), offline))
                .flatten();
            let Some(host) = host else {
                return Err(error);
            };
            let Ok(metadata) = metadata_cache::load_metadata_cached(
                &analysis_root,
                Some(&host),
                toolchain.as_deref(),
                false,
                metadata_cache_enabled,
            ) else {
                return Err(error);
            };
            platforms_planned = "host";
            reduced_to = Some(host);
            metadata
        }
    };
    if request_no_deps
        && metadata_cache::metadata_requires_resolved(&metadata, options.include_tests)
    {
        metadata = metadata_cache::load_metadata_cached(
            &analysis_root,
            platform_filter.as_deref(),
            toolchain.as_deref(),
            false,
            metadata_cache_enabled,
        )?;
    }
    debug_log(options.debug, format_args!("pass=runtime-info"));
    let runtime_versions = collect_runtime_versions(compiler_payload.as_ref(), offline);
    let mut diagnostics = Vec::new();
    let mut missing_sources = metadata_cache::missing_sources(&metadata);
    if reduced_to.is_some() {
        missing_sources.extend(metadata_cache::left_out_sources(&metadata));
    }
    diagnostics.extend(report::missing_sources_diagnostic(
        &missing_sources,
        &metadata_cache::direct_dependencies(&metadata),
        reduced_to.as_deref(),
    ));
    // The unsafe API inventory the stable backend's call matching runs
    // against. A config file that does not parse is a usage error, and the
    // memory-safety command rejects one before the analysis starts; a run
    // that reaches this line with an unreadable file has nothing honest to
    // fall back to.
    let memory_apis = std::sync::Arc::new(match options.memory_api_config.as_ref() {
        Some(path) => rusi_schema::memsafe::MemoryApiInventory::with_config_file(path)
            .map_err(|error| anyhow::anyhow!("{error}"))?,
        None => rusi_schema::memsafe::MemoryApiInventory::builtin(),
    });

    // The debugging aid reads one variable once per run: every dependency
    // package's values then travel through the cache encoding at the points
    // a cache loader would substitute them, and the report comes out of the
    // decoded values alone.
    let debug_roundtrip = options.include_dependencies && debug_roundtrip_enabled();
    let want_keys = options.include_dependencies && package_key::debug_keys_enabled();
    // The package cache is a `--deps` feature: workspace packages are never
    // stored or loaded. A non-empty RUSI_NO_CACHE turns it off like
    // --no-cache does.
    let mut cache_run =
        if options.include_dependencies && !options.no_cache && !package_store::disabled_by_env() {
            match package_store::PackageStore::resolve() {
                package_store::StoreState::Enabled(store) => {
                    let (limits, warnings) = package_store::RetentionLimits::from_env();
                    for warning in &warnings {
                        debug_log(options.debug, format_args!("warning={warning}"));
                    }
                    Some(PackageCacheRun::new(store, limits, options.debug))
                }
                package_store::StoreState::Disabled { reason, warn } => {
                    if warn {
                        eprintln!("warning: {reason}");
                    }
                    debug_log(
                        options.debug,
                        format_args!("pass=package-cache status=disabled reason={reason}"),
                    );
                    None
                }
            }
        } else {
            None
        };
    debug_log(options.debug, format_args!("pass=workspace-discovery"));
    let PlanningOutcome {
        plans: mut package_plans,
        keys,
        mut loaded,
        api_facts_enabled,
    } = plan_packages(
        &metadata,
        &analysis_root,
        options.include_tests,
        options.include_dependencies,
        cache_run.as_mut(),
        want_keys,
        options.debug,
        &pool,
    )?;
    if debug_roundtrip {
        roundtrip_module_trees(&mut package_plans, options.debug)?;
    }
    if want_keys
        && let Some(keys) = keys.as_ref()
        && options.debug
    {
        for plan in &package_plans {
            if plan.package_ctx.workspace_member {
                continue;
            }
            let Some(key) = keys.get(&plan.package_ctx.package_id) else {
                continue;
            };
            debug_log(
                options.debug,
                format_args!(
                    "package={}@{} key={key}",
                    plan.package_ctx.package_name, plan.package_ctx.module_ref.version
                ),
            );
        }
    }
    let package_contexts: Vec<PackageContext> = package_plans
        .iter()
        .map(|plan| plan.package_ctx.clone())
        .collect();
    // Dependency bodies are lowered on demand, from the functions the workspace
    // reaches, when dependencies are analysed for taint.
    let on_demand_bodies =
        options.include_dependencies && options.data_flow_mode == DATAFLOW_SECURITY_DEPS;
    let workspace_packages: HashSet<String> = package_contexts
        .iter()
        .filter(|ctx| ctx.workspace_member)
        .map(|ctx| ctx.crate_name.clone())
        .collect();
    let mut report = Report {
        tool: ToolInfo {
            name: TOOL_NAME.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            description: TOOL_DESCRIPTION.to_string(),
        },
        runtime: RuntimeInfo {
            rustc_version: runtime_versions.rustc_version,
            cargo_version: runtime_versions.cargo_version,
            host: runtime_versions.host,
            network_mode: network::network_mode(offline).to_string(),
            working_directory: analysis_root.display().to_string(),
        },
        options: AnalysisOptions {
            directory: analysis_root.display().to_string(),
            backend: options.backend.clone(),
            analysis_scope: options.analysis_scope.as_str().to_string(),
            call_graph_mode: options.call_graph_mode.clone(),
            data_flow_mode: options.data_flow_mode.clone(),
            include_tests: options.include_tests,
            max_call_candidates: options.max_call_candidates,
            max_dep_call_candidates: on_demand_bodies.then_some(options.max_dep_call_candidates),
            platforms: platforms_planned.to_string(),
        },
        modules: package_contexts
            .iter()
            .map(|ctx| ctx.module_ref.clone())
            .collect(),
        ..Report::default()
    };

    // The compiler backend's call graph is used where there is one.
    let name_style = match &compiler_payload {
        Some(payload) if payload.call_graph.is_some() => NameStyle::Compiler,
        _ => NameStyle::Source,
    };

    let mut analysis_tasks = Vec::new();
    // The text discovery read for each file that may need it later. Files
    // with a retained syntax tree are analyzed from that tree, so no text is
    // kept for them.
    let mut kept_texts: Vec<Option<String>> = Vec::new();
    for (package_slot, plan) in package_plans.iter_mut().enumerate() {
        let package_ctx = &plan.package_ctx;
        debug_log(
            options.debug,
            format_args!("pass=file-discovery package={}", package_ctx.crate_name),
        );
        // Module discovery follows `mod` declarations from each Cargo target's
        // crate root, so every file carries the module path it actually
        // occupies rather than one derived from its location on disk.
        for note in &plan.module_tree.notes {
            diagnostics.push(Diagnostic {
                kind: "module-resolution".to_string(),
                message: note.message.clone(),
                package_path: Some(package_ctx.crate_name.clone()),
                file_path: note
                    .file_path
                    .as_ref()
                    .map(|path| relative_display_path(&analysis_root, path)),
                position: None,
            });
        }
        let files: Vec<PathBuf> = plan
            .module_tree
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect();
        report.packages.push(PackageEvidence {
            id: stable_id(
                "pkg",
                &[
                    &package_ctx.package_name,
                    &package_ctx.manifest_path.display().to_string(),
                ],
            ),
            name: package_ctx.package_name.clone(),
            package_path: package_ctx.crate_name.clone(),
            purl: String::new(),
            manifest_path: package_ctx.manifest_path.display().to_string(),
            module: package_ctx.module_ref.clone(),
            files: files
                .iter()
                .map(|path| relative_display_path(&analysis_root, path))
                .collect(),
        });

        // Workspace code always gets bodies. A dependency gets none in this
        // pass: under `security-deps`, where taint is meant to flow through
        // it, the body stage lowers the functions the workspace reaches.
        let collect_bodies = plan.package_ctx.workspace_member;
        let record_id_components = cache_run.is_some() && !plan.package_ctx.workspace_member;
        let shared_ctx = std::sync::Arc::new(package_ctx.clone());
        let shared_evaluator = std::sync::Arc::new(plan.evaluator.clone());
        for (index, file) in plan.module_tree.files.iter().enumerate() {
            let source = plan.module_tree.sources[index].take();
            let parse_id = plan.module_tree.parse_ids.get(index).copied().flatten();
            kept_texts.push(if parse_id.is_some() { None } else { source });
            analysis_tasks.push(FileAnalysisTask {
                package_ctx: shared_ctx.clone(),
                evaluator: shared_evaluator.clone(),
                path: file.path.clone(),
                module_path: file.module_path.clone(),
                crate_path: module_tree::crate_path(package_ctx, file),
                own_crate: module_tree::own_crate(file),
                collect_bodies,
                source_slot: kept_texts.len() - 1,
                parse_id,
                record_id_components,
                expansion_scope: if package_ctx.workspace_member {
                    macro_expand::ExpansionScope::Workspace
                } else {
                    macro_expand::ExpansionScope::Dependency { package_slot }
                },
                memory_apis: memory_apis.clone(),
            });
        }
    }
    let file_texts = FileTexts::new(kept_texts);
    let mut crate_purls = CratePurls::build(
        &metadata,
        &package_contexts,
        &package_plans
            .iter()
            .map(|plan| &plan.evaluator)
            .collect::<Vec<_>>(),
        &report
            .packages
            .iter()
            .map(|package| package.files.as_slice())
            .collect::<Vec<_>>(),
        name_style,
    );
    let mut cfg_disabled_files: HashSet<String> = package_plans
        .iter()
        .flat_map(|plan| &plan.module_tree.files)
        .filter(|file| file.cfg_disabled)
        .map(|file| file.path.clone())
        .chain(module_tree::files_no_code_names(
            package_plans
                .iter()
                .filter(|plan| plan.package_ctx.workspace_member)
                .map(|plan| &plan.module_tree),
        ))
        .map(|path| relative_display_path(&analysis_root, &path))
        .collect();
    let target_kinds: HashMap<String, String> = package_plans
        .iter()
        .flat_map(|plan| &plan.module_tree.files)
        .filter_map(|file| {
            let kind = file.reached_kind.clone()?;
            Some((relative_display_path(&analysis_root, &file.path), kind))
        })
        .collect();

    debug_log(
        options.debug,
        format_args!("pass=stable-file-analysis files={}", analysis_tasks.len()),
    );
    // The pre-pass items were collected during discovery, so what is left is
    // to build the scope table from them. This consumes the plans. The
    // per-file pass analyses with an unbounded ledger, so each file expands up
    // to its own file ceiling and records the work it needs; the analysis-wide
    // ceiling is applied from those sums in path order, and measuring stops at
    // the file that crosses it, because nothing past that file can keep an
    // expansion whatever its own work turns out to be.
    // What a stored entry carries beside its payload: every planned
    // package's identity and the roots its file paths were spelled with.
    let stored_roots: Vec<package_cache::PathRoot> = if cache_run.is_some() {
        package_plans
            .iter()
            .map(|plan| package_cache::PathRoot {
                name: plan.package_ctx.package_name.clone(),
                version: plan.package_ctx.module_ref.version.clone(),
                source: plan.package_ctx.source.clone(),
                root: plan.package_ctx.root_dir.to_string_lossy().into_owned(),
                display_root: relative_display_path(&analysis_root, &plan.package_ctx.root_dir),
            })
            .collect()
    } else {
        Vec::new()
    };
    let package_count = package_plans.len();
    let (mut macro_scope_table, dependency_trees) = stats::time_phase("macro_prepass", || {
        build_macro_table(&metadata, options.debug, package_plans)
    });
    macro_scope_table.make_measurement(package_count);
    let macro_table = std::sync::Arc::new(macro_scope_table);
    // The stored results of cache-loaded packages take their files' places
    // inside the pass, keyed the way the pass sorts: the file's report path.
    // A file a budget cuts is analyzed again from source by
    // the pass's repair, so the cut lands where a run without the cache puts
    // it whether a value was loaded or not.
    let mut precomputed: HashMap<String, AnalyzedFile> = HashMap::with_hasher(Default::default());
    let mut loaded_packages: HashSet<cargo_metadata::PackageId> =
        HashSet::with_hasher(Default::default());
    for (package_id, files) in loaded.drain() {
        loaded_packages.insert(package_id);
        for file in files {
            precomputed.insert(
                relative_display_path(&analysis_root, Path::new(&file.file.path)),
                file,
            );
        }
    }
    let (mut analyzed_files, expansion_decisions, world) = stats::time_phase("parse", || {
        analyze_files_in_path_order(
            &analysis_tasks,
            package_count,
            &analysis_root,
            &file_texts,
            &pool,
            &macro_table,
            &precomputed,
            &mut diagnostics,
            api_facts_enabled,
            &metadata,
        )
    });
    if debug_roundtrip {
        roundtrip_analyzed_files(&mut analyzed_files, &workspace_packages, options.debug)?;
    }
    // Store what the run produced, one entry per missed dependency package,
    // before anything rewrites the values: import resolution is the first
    // pass that does.
    if let Some(cache) = cache_run.as_mut() {
        // A value whose evidence was shaped by an expansion budget must not
        // enter the store: the cut file's recorded work is the work left
        // before the line, and the files after it record almost none, so
        // loading them would put a wrong number into another run's budget.
        // A package under its own budget keeps the expansions a run without
        // a budget would give it, and the result no longer depends on the
        // other packages of the run, so such packages are stored even when
        // other packages were cut. Two conditions refuse a package. Its own
        // budget was exhausted, which is the cut whose evidence sits in its
        // files. Or the run-wide guard crossed and its files sit at or after
        // the guard's cut, where every dependency expands nothing.
        let guard_cut_path = expansion_decisions
            .guard_cut
            .as_ref()
            .map(|cut| cut.path.as_str());
        let package_cut_paths: HashMap<&str, ()> = expansion_decisions
            .package_cuts
            .iter()
            .flatten()
            .map(|cut| (cut.path.as_str(), ()))
            .collect();
        // Analyzed files by report path, which is unique per file; two
        // versions of one crate share a crate name, so the crate cannot be
        // what groups a package's files.
        let analyzed_by_path: HashMap<&str, &AnalyzedFile> = analyzed_files
            .iter()
            .map(|analyzed| (analyzed.file.path.as_str(), analyzed))
            .collect();
        let roots_json = package_cache::encode_roots(&stored_roots)?;
        for tree in dependency_trees {
            let label = format!("package={}@{}", tree.package_name, tree.version);
            let key = keys
                .as_ref()
                .and_then(|keys| keys.get(&tree.package_id))
                .cloned();
            let Some(key) = key else {
                continue;
            };
            let report_paths: Vec<String> = tree
                .files
                .iter()
                .map(|file| relative_display_path(&analysis_root, &file.path))
                .collect();
            let own_budget_exhausted = report_paths
                .iter()
                .any(|path| package_cut_paths.contains_key(path.as_str()));
            let past_guard = guard_cut_path
                .is_some_and(|cut| report_paths.iter().any(|path| path.as_str() >= cut));
            if own_budget_exhausted || past_guard {
                cache.skipped += 1;
                let reason = if own_budget_exhausted {
                    "package-budget-exhausted"
                } else {
                    "run-guard"
                };
                debug_log(
                    cache.debug,
                    format_args!("{label} key={key} status=skipped reason={reason}"),
                );
                continue;
            }
            if loaded_packages.contains(&tree.package_id) {
                // A hit: the entry is already in the store and the run's
                // values came from it.
                continue;
            }
            let analyzed: Vec<&AnalyzedFile> = tree
                .files
                .iter()
                .filter_map(|file| {
                    analyzed_by_path
                        .get(relative_display_path(&analysis_root, &file.path).as_str())
                        .copied()
                })
                .collect();
            if analyzed.len() != tree.files.len() {
                // A file whose read or parse failed left no analyzed result
                // behind; the failure is a diagnostic of the run, and a
                // stored value without it would let the next run report
                // less. The package is analyzed from source every time.
                cache.skipped += 1;
                debug_log(
                    cache.debug,
                    format_args!("{label} key={key} status=skipped reason=parse-failure"),
                );
                continue;
            }
            let unit = package_cache::PackageAnalysis {
                files: tree.files,
                prepasses: tree.prepasses,
                notes: tree.notes,
                analyzed_files: analyzed.into_iter().cloned().collect(),
            };
            match package_cache::encode(&unit) {
                Ok(payload) => match cache.store.put(&key, &payload, &roots_json) {
                    Ok(bytes) => {
                        cache.wrote = true;
                        if bytes > 0 {
                            cache.bytes_written += bytes;
                        }
                        debug_log(
                            cache.debug,
                            format_args!(
                                "{label} key={key} status=miss stored={bytes} \
                                 payload_bytes={}",
                                payload.len()
                            ),
                        );
                    }
                    Err(error) => {
                        debug_log(
                            cache.debug,
                            format_args!("{label} key={key} status=miss store_failed={error}"),
                        );
                    }
                },
                Err(error) => {
                    debug_log(
                        cache.debug,
                        format_args!("{label} key={key} status=miss encode_failed={error}"),
                    );
                }
            }
        }
        let summary = format!(
            "pass=package-cache packages={} hits={} misses={} unreadable={} skipped={} \
             bytes_read={} bytes_written={}",
            cache.hits + cache.misses + cache.unreadable,
            cache.hits,
            cache.misses,
            cache.unreadable,
            cache.skipped,
            cache.bytes_read,
            cache.bytes_written
        );
        debug_log(cache.debug, format_args!("{summary}"));
    }
    // Macro resolution was the last reader of the scope table, except for the
    // body stage, which reads again the files that hold a reached dependency
    // function. Its definitions cover every analyzed crate, so everything else
    // lets them go here to keep them out of the report's memory for the rest
    // of the run.
    drop(macro_table);
    let body_stage_kept = on_demand_bodies.then_some((analysis_tasks, expansion_decisions));
    drop(file_texts);
    debug_log(options.debug, format_args!("pass=import-resolution"));
    let resolved_imports =
        stats::time_phase("import_resolution", || resolve_imports(&mut analyzed_files));
    // The files that declare a `static`, by the static's name, for the
    // dependencies only: the workspace's initializers were read with its
    // bodies.
    let mut static_files: HashMap<String, Vec<String>> = HashMap::with_hasher(Default::default());
    if on_demand_bodies {
        for analyzed in &analyzed_files {
            if workspace_packages.contains(&analyzed.file.package_path) {
                continue;
            }
            for name in &analyzed.static_names {
                static_files
                    .entry(name.clone())
                    .or_default()
                    .push(analyzed.file.path.clone());
            }
        }
    }
    // The dependency functions that store into a global, by the global's name.
    let mut global_writers: HashMap<String, Vec<String>> = HashMap::with_hasher(Default::default());
    if on_demand_bodies {
        for analyzed in &analyzed_files {
            if workspace_packages.contains(&analyzed.file.package_path) {
                continue;
            }
            for (function, name) in &analyzed.global_writes {
                global_writers
                    .entry(name.clone())
                    .or_default()
                    .push(function.clone());
            }
        }
    }
    let body_stage_inputs = body_stage_kept.map(|(tasks, decisions)| {
        (
            tasks,
            decisions,
            resolved_imports.resolutions,
            static_files,
            global_writers,
        )
    });
    for glob in resolved_imports.unexpanded_globs {
        diagnostics.push(Diagnostic {
            kind: "import-resolution".to_string(),
            message: format!(
                "glob import `{glob}` targets a module outside this workspace; names imported \
                 through it stay unresolved"
            ),
            package_path: None,
            file_path: None,
            position: None,
        });
    }

    for analyzed in &analyzed_files {
        for (alias, name) in &analyzed.crate_names.extern_crates {
            crate_purls.add_extern_crate(&analyzed.file.path, alias, name);
        }
    }
    typed_receivers::add_reached_crates(&analyzed_files, &world, &mut crate_purls);
    for analyzed in &mut analyzed_files {
        let usages = typed_receivers::macro_usages(
            &analyzed.crate_uses,
            &analyzed.file.package_path,
            &analyzed.file.path,
            &crate_purls,
        );
        analyzed.usages.extend(usages);
    }
    // With `--deps` a method of a dependency resolves to its own record.
    if options.call_graph_mode != "none"
        && !options.include_dependencies
        && name_style == NameStyle::Source
    {
        debug_log(options.debug, format_args!("pass=typed-receivers"));
        stats::time_phase("typed_receivers", || {
            typed_receivers::attribute_typed_receivers(&mut analyzed_files, &crate_purls, &world)
        });
    }
    diagnostics.extend(world.skipped_files());
    drop(world);

    // Everything that needs the whole set of analyzed files is derived first, so
    // the per-file evidence can then be *moved* into the report instead of
    // cloned. Cloning held two copies of every declaration, usage, signal, and
    // function record at once — on a large workspace, hundreds of megabytes.
    // The call graph and the data-flow pass are the only readers of these
    // indexes, so with both turned off they are not built at all and the
    // memory stays with the per-file results, which the merge loop below
    // releases as it goes.
    let analysis_needs_functions =
        options.call_graph_mode != "none" || options.data_flow_mode != "none";
    let trait_index = if analysis_needs_functions {
        build_trait_impl_index(&analyzed_files)
    } else {
        TraitImplIndex::default()
    };
    // Struct field types, workspace-wide: a receiver written `self.sink` needs
    // the declaring type's field table, which may live in another file.
    let mut field_types: HashMap<String, String> = HashMap::with_hasher(Default::default());
    let mut field_element_types: HashMap<String, String> = HashMap::with_hasher(Default::default());
    if analysis_needs_functions {
        for analyzed in &analyzed_files {
            for (key, value) in &analyzed.field_types {
                field_types.insert(key.clone(), value.clone());
            }
            for (key, value) in &analyzed.field_element_types {
                field_element_types.insert(key.clone(), value.clone());
            }
        }
    }

    // In compiler mode the compiler backend has expanded every macro of the
    // files it analysed, so the stable backend's own blind spots there are
    // not blind spots of the report: its notes about them would contradict
    // the compiler evidence merged in below, and are left out for those
    // files. A file the compiler run did not reach, for example one whose
    // crate failed to compile, keeps its notes.
    let compiler_covered_files: Option<HashSet<&str>> = compiler_payload.as_ref().map(|payload| {
        payload
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<HashSet<_>>()
    });
    let file_is_compiler_covered = |file_path: &str| -> bool {
        compiler_covered_files
            .as_ref()
            .is_some_and(|covered| covered.contains(file_path))
    };

    // What the compiler analyzed is part of a build, whatever the stable
    // backend could read from the manifests.
    cfg_disabled_files.retain(|file| !file_is_compiler_covered(file));

    // Report the macro bodies that could not be recovered as Rust, aggregated by
    // macro path: a consumer can then see exactly which blind spots this scan
    // has, instead of the evidence simply being absent.
    let mut unanalyzed_macros: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for analyzed in &analyzed_files {
        if file_is_compiler_covered(&analyzed.file.path) {
            continue;
        }
        for macro_path in &analyzed.unanalyzed_macros {
            unanalyzed_macros
                .entry(macro_path.clone())
                .or_default()
                .insert(analyzed.file.path.clone());
        }
    }
    for (macro_path, files) in unanalyzed_macros {
        let sample: Vec<&str> = files.iter().take(3).map(String::as_str).collect();
        diagnostics.push(Diagnostic {
            kind: "macro".to_string(),
            message: format!(
                "{macro_path} bodies were not analyzed in {} file(s) (for example {}); calls \
                 inside them are not in the call graph",
                files.len(),
                sample.join(", ")
            ),
            package_path: None,
            file_path: None,
            position: None,
        });
    }

    for analyzed in &analyzed_files {
        if file_is_compiler_covered(&analyzed.file.path) {
            continue;
        }
        diagnostics.extend(analyzed.macro_diagnostics.iter().cloned());
    }
    let hygiene_renamed = analyzed_files
        .iter()
        .any(|analyzed| analyzed.hygiene_renamed);

    // Type names declared in the analyzed code, so a method missing from one of
    // them can be read as leaving the analyzed code rather than as unknown.
    let local_types: HashSet<String> = if analysis_needs_functions {
        analyzed_files
            .iter()
            .flat_map(|analyzed| analyzed.declarations.iter())
            .filter(|declaration| {
                matches!(
                    declaration.kind.as_str(),
                    "struct" | "enum" | "union" | "trait" | "type"
                )
            })
            .map(|declaration| declaration.name.clone())
            .collect()
    } else {
        HashSet::with_hasher(Default::default())
    };

    let type_scopes: HashMap<String, TypeScope> = if analysis_needs_functions {
        analyzed_files
            .iter()
            .filter_map(|analyzed| {
                TypeScope::of_file(&analyzed.use_records, &analyzed.module_path)
                    .map(|scope| (analyzed.file.path.clone(), scope))
            })
            .collect()
    } else {
        HashMap::with_hasher(Default::default())
    };

    // With dependencies analyzed, a call matched by name alone reaches into
    // one only when the reached code can hold a value of that crate.
    let crate_links = (options.include_dependencies && analysis_needs_functions).then(|| {
        CrateLinks::build(
            &metadata,
            &package_contexts,
            &analyzed_files,
            on_demand_bodies,
        )
    });

    let mut all_functions = Vec::new();
    let mut static_initializers = Vec::new();
    let mut unsafe_impl_facts = Vec::new();
    let mut memory_api_signals = Vec::new();
    let mut function_count = 0usize;
    // The report arrays are filled by appends from every file. Sizing them
    // once to the exact total keeps each Vec from doubling its way up, which
    // at the top of a dependency closure means a transient copy of the
    // largest collection.
    let mut total_files = 0usize;
    let mut total_imports = 0usize;
    let mut total_declarations = 0usize;
    let mut total_usages = 0usize;
    let mut total_signals = 0usize;
    let mut total_static_initializers = 0usize;
    for analyzed in &analyzed_files {
        total_files += 1;
        total_imports += analyzed.imports.len();
        total_declarations += analyzed.declarations.len();
        total_usages += analyzed.usages.len();
        total_signals += analyzed.security_signals.len();
        function_count += analyzed.functions.len();
        total_static_initializers += analyzed.static_initializers.len();
    }
    report.files.reserve_exact(total_files);
    report.imports.reserve_exact(total_imports);
    report.declarations.reserve_exact(total_declarations);
    report.usages.reserve_exact(total_usages);
    report.security_signals.reserve_exact(total_signals);
    if analysis_needs_functions {
        all_functions.reserve_exact(function_count);
        static_initializers.reserve_exact(total_static_initializers);
    }
    resolve_pending_key_sizes(&mut analyzed_files);
    let mut api_facts = Vec::with_capacity(analyzed_files.len());
    for mut analyzed in analyzed_files {
        api_facts.push((analyzed.file.path.clone(), analyzed.api_facts));
        merge_crypto_evidence(&mut report.crypto, analyzed.file.crypto.clone());
        report.files.push(analyzed.file);
        report.imports.append(&mut analyzed.imports);
        report.declarations.append(&mut analyzed.declarations);
        report.usages.append(&mut analyzed.usages);
        report
            .security_signals
            .append(&mut analyzed.security_signals);
        // Nothing outside the call graph and the data-flow pass reads function
        // records, so with both turned off they are dropped here instead of
        // held until the end of the analysis.
        if analysis_needs_functions {
            all_functions.append(&mut analyzed.functions);
            static_initializers.append(&mut analyzed.static_initializers);
        }
        unsafe_impl_facts.append(&mut analyzed.unsafe_impl_facts);
        memory_api_signals.append(&mut analyzed.memory_api_signals);
    }

    stats::work()
        .functions
        .fetch_add(function_count as u64, std::sync::atomic::Ordering::Relaxed);
    let mut on_demand_call_graph = None;
    if let Some((tasks, decisions, import_resolutions, static_files, global_writers)) =
        body_stage_inputs
    {
        debug_log(
            options.debug,
            format_args!("pass=body-stage functions={}", all_functions.len()),
        );
        let outcome = stats::time_phase("body_stage", || {
            body_stage::run(
                &body_stage::BodyStageInput {
                    tasks: &tasks,
                    analysis_root: &analysis_root,
                    decisions: &decisions,
                    import_resolutions: &import_resolutions,
                    trait_index: &trait_index,
                    field_types: &field_types,
                    field_element_types: &field_element_types,
                    local_types: &local_types,
                    type_scopes: &type_scopes,
                    workspace_packages: &workspace_packages,
                    crate_links: crate_links.as_ref(),
                    static_files: &static_files,
                    global_writers: &global_writers,
                    max_call_candidates: options.max_call_candidates,
                    max_dep_call_candidates: options.max_dep_call_candidates,
                    with_call_graph: options.call_graph_mode != "none",
                    debug: options.debug,
                },
                std::mem::take(&mut all_functions),
                std::mem::take(&mut static_initializers),
            )
        });
        all_functions = outcome.functions;
        static_initializers = outcome.static_initializers;
        on_demand_call_graph = outcome.call_graph;
        stats::record_body_stage(serde_json::json!({
            "rounds": outcome.summary.rounds,
            "dependency_functions": outcome.summary.dependency_functions,
            "reached_functions": outcome.summary.reached_functions,
            "files_lowered": outcome.summary.files_lowered,
            "distinct_files_lowered": outcome.summary.distinct_files_lowered,
            "unmatched_functions": outcome.summary.unmatched_functions,
            "extra_functions": outcome.summary.extra_functions,
        }));
    }
    let fallback_call_graph = if on_demand_call_graph.is_some() {
        on_demand_call_graph
    } else if options.call_graph_mode != "none" {
        debug_log(
            options.debug,
            format_args!("pass=stable-callgraph functions={}", all_functions.len()),
        );
        Some(stats::time_phase("call_graph", || {
            build_call_graph(
                &all_functions,
                &trait_index,
                &field_types,
                &field_element_types,
                &local_types,
                &type_scopes,
                options.max_call_candidates,
                crate_links.as_ref().map(CrateEvidence::of_workspace),
            )
        }))
    } else {
        None
    };
    // The pattern set and the passthrough discovery feed only the data-flow
    // pass, so with data flow turned off neither runs.
    let dataflow_patterns = if options.data_flow_mode != "none" {
        let mut dataflow_patterns = built_in_dataflow_patterns();
        if options.analysis_scope == AnalysisScope::Cryptos {
            dataflow_patterns = crypto_only_pattern_set(dataflow_patterns);
        }
        if let Some(custom_patterns) = options.custom_data_flow_patterns.clone() {
            merge_pattern_sets(&mut dataflow_patterns, custom_patterns);
        }
        let auto_passthroughs = stats::time_phase("auto_passthroughs", || {
            discover_auto_passthroughs(&all_functions, on_demand_bodies)
        });
        if !auto_passthroughs.is_empty() {
            merge_pattern_sets(
                &mut dataflow_patterns,
                DataFlowPatternSet {
                    sources: Vec::new(),
                    sinks: Vec::new(),
                    passthroughs: auto_passthroughs,
                },
            );
        }
        dataflow_patterns
    } else {
        DataFlowPatternSet {
            sources: Vec::new(),
            sinks: Vec::new(),
            passthroughs: Vec::new(),
        }
    };
    let fallback_data_flow = if options.data_flow_mode != "none" {
        debug_log(
            options.debug,
            format_args!("pass=stable-dataflow functions={}", all_functions.len()),
        );
        Some(build_data_flow(
            &options.data_flow_mode,
            // The call graph and the passthrough discovery are done with the
            // records; the data-flow pass takes them over and keeps the ones
            // with a body.
            std::mem::take(&mut all_functions),
            if on_demand_bodies {
                BodilessRecords::Declared
            } else {
                BodilessRecords::Ignored
            },
            &static_initializers,
            dataflow_patterns,
            &field_types,
            &field_element_types,
            &trait_index,
            options.max_call_candidates,
        ))
    } else {
        None
    };

    // The call graph and the data-flow pass were the last readers of the
    // per-function evidence and the indexes derived from it. Everything that
    // follows (report normalization, hygiene stripping, serialization) only
    // touches the report, so the analysis inputs are released here rather
    // than held until the end of the run.
    drop(all_functions);
    drop(static_initializers);
    drop(trait_index);
    drop(field_types);
    drop(field_element_types);
    drop(local_types);

    if let Some(payload) = compiler_payload {
        if let Some(counts) = payload.work_counts {
            stats::record_compiler_counts(counts);
        }
        debug_log(options.debug, format_args!("pass=compiler-payload-merge"));
        merge_file_evidence(&mut report.files, payload.files);
        extend_unique_imports(&mut report.imports, payload.imports);
        merge_compiler_declarations(&mut report.declarations, payload.declarations);
        drop_stable_macro_calls_the_compiler_recorded(&mut report.usages, &payload.usages);
        extend_unique_usages(&mut report.usages, payload.usages);
        drop_stable_signals_the_compiler_raised(
            &mut report.security_signals,
            &payload.security_signals,
        );
        extend_unique_security_signals(&mut report.security_signals, payload.security_signals);
        report.memory_safety_findings = payload.memory_safety_findings;
        merge_crypto_evidence(&mut report.crypto, payload.crypto);
        report.call_graph = if options.call_graph_mode != "none" {
            payload.call_graph.or(fallback_call_graph)
        } else {
            None
        };
        report.data_flow = if options.data_flow_mode != "none" {
            merge_data_flow_evidence(payload.data_flow, fallback_data_flow)
        } else {
            None
        };
        diagnostics.extend(payload.diagnostics);
    } else {
        report.call_graph = fallback_call_graph;
        report.data_flow = fallback_data_flow;
    }

    // The memory-safety mode's stable-backend additions: the SEND rule's
    // findings from the collected `unsafe impl` facts, and the unsafe API
    // call inventory as low-confidence signals. The compiler payload's
    // findings are the stronger arm, so a stable finding only fills a site
    // the payload has nothing on.
    if options.memory_safety {
        let registry = rusi_schema::memsafe::MemorySafetyRuleRegistry::builtin();
        memsafe_stable::merge_send_findings(
            &mut report.memory_safety_findings,
            send_findings(&unsafe_impl_facts, &registry),
        );
        extend_unique_security_signals(&mut report.security_signals, memory_api_signals);
    }

    report.diagnostics = diagnostics;
    if let Some(call_graph) = &report.call_graph {
        stats::work().call_graph_edges.fetch_add(
            call_graph.edges.len() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    if options.analysis_scope == AnalysisScope::Cryptos {
        retain_crypto_focus(&mut report);
    }
    // API endpoints are discovered for all scopes. Running this in the
    // cryptos scope as well lets downstream consumers correlate which
    // crypto operations participate in which API endpoint flow (e.g.
    // "this /auth/login endpoint touches sha2::Sha256::digest and
    // jsonwebtoken::EncodingKey::from_secret").
    stats::time_phase("export", || {
        debug_log(options.debug, format_args!("pass=api-discovery"));
        let framework_purls = build_framework_purls(&metadata);
        report.api_endpoints = stats::time_phase("export_api_discovery", || {
            discover_api_endpoints(
                &package_contexts,
                &analysis_root,
                &api_facts,
                &report.imports,
                &framework_purls,
            )
        });
        debug_log(options.debug, format_args!("pass=normalize-report"));
        stats::time_phase("export_normalize", || {
            normalize_report(&mut report, &crate_purls, name_style);
            mark_cfg_disabled(&mut report, &cfg_disabled_files);
            for file in &mut report.files {
                file.target_kind = target_kinds.get(&file.path).cloned();
            }
        });
        debug_log(options.debug, format_args!("pass=canonical-names"));
        stats::time_phase("export_canonical_names", || report.fill_canonical_names());
        debug_log(options.debug, format_args!("pass=stats"));
        report.stats = stats::time_phase("export_stats", || compute_stats(&report));
        report.stats.missing_source_count = missing_sources.len();
    });
    debug_log(options.debug, format_args!("pass=done"));
    // A run that wrote entries tidies the directory behind itself: at most
    // once a day, since the sweep walks every entry. Nothing here can fail
    // the run; a sweep that cannot delete a file skips it.
    if let Some(cache) = cache_run.as_mut()
        && cache.wrote
        && cache.store.sweep_is_due()
    {
        let report_sweep = cache.store.sweep(&cache.limits, false);
        debug_log(
            options.debug,
            format_args!(
                "pass=package-cache-sweep removed_idle={} removed_oversize={} \
                 removed_temp={} kept={} bytes_after={}",
                report_sweep.removed_idle,
                report_sweep.removed_oversize,
                report_sweep.removed_temp,
                report_sweep.kept,
                report_sweep.bytes_after
            ),
        );
    }
    // Renamed identifiers keep their suffix in the report struct. The writers
    // the run hands to a consumer strip the suffixes from the serialized
    // bytes, so the report document itself still shows the names the source
    // wrote (see `run_analysis_command` and the export writers).
    report.hygiene_renamed |= hygiene_renamed;
    Ok(report)
}
