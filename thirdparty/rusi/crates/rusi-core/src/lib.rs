use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
mod cfg;
mod endpoint_auth;
mod import_resolution;
mod macro_expand;
mod modeling;
mod module_tree;
pub mod multi;
pub mod stats;

use api_discovery::discover_api_endpoints;
use cfg::{CfgEvaluator, CfgExpr, CfgOptions};
use import_resolution::{ImportResolution, ItemTable, UseRecord, collect_use_records};
pub use modeling::{AnalysisScope, load_custom_pattern_set};
use modeling::{crypto_only_pattern_set, merge_pattern_sets, retain_crypto_focus};

const SCHEMA_VERSION: &str = "https://appthreat.github.io/rusi/schema/report-0.1";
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
    /// Also analyze the resolved dependency crates, not just the workspace.
    ///
    /// Dependencies are analyzed at a lighter tier by default: their `lib`
    /// target only, and declarations/imports/impls/usage evidence without
    /// function bodies. That is enough to resolve a workspace call *into* a
    /// dependency, which is otherwise reported as merely external. Bodies —
    /// needed for taint to flow *through* a dependency — are collected only
    /// under the `security-deps` data-flow mode, because a dependency closure is
    /// typically an order of magnitude larger than the workspace (283 packages
    /// and 5,913 files against 28 and 375, on wasm-tools 1.247.0).
    pub include_dependencies: bool,
}

/// Default ceiling on edges emitted per ambiguous call site.
pub const DEFAULT_MAX_CALL_CANDIDATES: usize = 8;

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
            include_dependencies: false,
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
    /// `rustc --version` of the toolchain the compiler backend resolved,
    /// which is not necessarily the `rustc` first on `PATH`. The report's
    /// runtime names this one when it is known.
    pub rustc_version: Option<String>,
    /// `cargo --version` of that same toolchain.
    pub cargo_version: Option<String>,
    /// Work counters the wrapper's data-flow passes measured, summed over the
    /// crate artifacts the driver merged. None for a payload with no counts.
    pub work_counts: Option<rusi_schema::WrapperWorkCounts>,
}

#[derive(Debug, Clone, Default)]
struct RuntimeVersions {
    rustc_version: String,
    cargo_version: String,
    host: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PackageContext {
    pub(crate) package_name: String,
    pub(crate) crate_name: String,
    pub(crate) manifest_path: PathBuf,
    pub(crate) root_dir: PathBuf,
    pub(crate) src_dir: PathBuf,
    pub(crate) module_ref: ModuleRef,
    /// False for a resolved dependency: it gets the lighter analysis tier.
    pub(crate) workspace_member: bool,
}

#[derive(Debug, Clone)]
struct FileContext {
    package_name: String,
    /// Owning package's crate name. Used for grouping and purl resolution, so
    /// it stays the package identity even for files that belong to a
    /// non-library target.
    package_path: String,
    /// Crate name of the Cargo target that owns this file, and therefore the
    /// root of every qualified name in it.
    ///
    /// Each `bin`/`example`/`test` target is its own crate, so `src/bin/a.rs`
    /// and `src/bin/b.rs` must not share a qualified-name root: they both
    /// define a crate-root `main`, and a shared root would give the two the
    /// same declaration id.
    crate_path: String,
    relative_file_path: String,
    module_path: Vec<String>,
}

#[derive(Debug, Clone)]
struct SimplifiedCall {
    callee_text: String,
    position: Position,
    /// Receiver expression text for method calls (e.g. `store`, `x.field`).
    /// Populated for `ExprMethodCall` so the resolver can apply
    /// receiver-type inference (P1.2) and trait-impl filtering (P1.3).
    receiver_text: Option<String>,
    /// The receiver as a simplified expression, so its type can be inferred
    /// structurally. The text form cannot express a call result, which is what
    /// a method chain's receiver usually is (`builder().build().run()`).
    receiver_expr: Option<SimpleExpr>,
    /// Bare method name for method calls (last segment only, no qualifier).
    /// None for free-function `ExprCall`. Used by the trait/method resolver.
    method_name: Option<String>,
    /// True when this edge links a caller to an inline closure body that
    /// was passed as an argument to a higher-order combinator
    /// (`map`/`for_each`/`spawn`/...). The resolver labels these
    /// `HigherOrder` so consumers can filter combinator-driven edges.
    is_higher_order: bool,
    /// True for a dependency macro invocation, whose edge carries the
    /// `macro` call type and the crate's purl.
    is_macro_call: bool,
    /// The parts of a fully qualified call, which name the trait and its
    /// generic arguments the call dispatches on: `<T as Trait<A>>::m(..)`
    /// carries the self type, `Trait::<A>::m(..)` only the trait. Both are
    /// kept as written; import resolution qualifies them afterwards. `None`
    /// for every other call shape.
    qualified_trait_call: Option<QualifiedTraitCall>,
    /// Present when the call site was produced by a macro expansion.
    expanded_from: Option<rusi_schema::ExpandedFrom>,
}

/// The parts of a fully qualified call, as written at the call site.
#[derive(Debug, Clone)]
struct QualifiedTraitCall {
    /// The self type (`Product` of `<Product as ToJson<ApiCtx>>::to_json`),
    /// when the call writes one.
    self_type: Option<String>,
    /// The trait with its generic arguments (`ToJson<ApiCtx>`).
    trait_with_args: String,
    /// The method being called (`to_json`).
    method: String,
}

/// A `static` item's initializer, kept apart from function bodies because it
/// runs in none of them: `static TOKEN: LazyLock<String> = LazyLock::new(||
/// env::var(..))` seeds `TOKEN` the way a `TOKEN.set(..)` call would.
#[derive(Debug, Clone)]
struct StaticInitializer {
    name: String,
    value: SimpleExpr,
    position: Position,
    package_path: String,
}

#[derive(Debug, Clone)]
struct FunctionRecord {
    declaration: Declaration,
    package_path: String,
    file_path: String,
    params: Vec<String>,
    param_types: Vec<String>,
    /// The function's (or, for a trait-impl method, the impl block's) own
    /// generic type parameters. A trait argument spelled with one of them
    /// (`<Uuid as ToJson<Ctx>>` inside `impl<Ctx> ..`) is not a concrete
    /// type, which is what makes the resolver fall back to every local impl
    /// instead of dropping the call.
    generic_params: Vec<String>,
    /// The trait bounds on those parameters, as written with their generic
    /// arguments (`T` bound by `ToJson<X>`), from the parameter list and the
    /// `where` clause. A method call on a value of a bounded parameter's type
    /// dispatches to the impls of these traits.
    generic_bounds: Vec<(String, Vec<String>)>,
    param_source_categories: BTreeMap<usize, String>,
    return_type: String,
    operations: Vec<Operation>,
    direct_calls: Vec<SimplifiedCall>,
    receiver_type: Option<String>,
    /// Transmitter/receiver variable pairs declared by `let (tx, rx) =
    /// channel()`-style tuple bindings in this function. Used by the
    /// concrete pass to unify per-channel taint slots across the two
    /// endpoints (P4.2) so an unrelated channel doesn't inherit another
    /// channel's taint via a shared global slot.
    channel_pairs: Vec<(String, String)>,
    /// The operation ranges of this function's `for`, `while` and `loop`
    /// bodies. The data-flow passes run each one to a fixpoint (see
    /// [`run_operations`]); everything else reads the operations in order.
    loop_regions: Vec<LoopRegion>,
    /// Types written explicitly on `let` bindings, which outrank anything
    /// inferred.
    declared_types: BTreeMap<String, String>,
    /// The type text as written for each annotated `let` binding. Reduced
    /// tokens cannot tell `dyn Store` from `impl Store`; the written text can.
    declared_type_texts: BTreeMap<String, String>,
    /// Element type of each binding whose written type is a container.
    declared_element_types: BTreeMap<String, String>,
    /// `(loop variable, iterable receiver path)` pairs from this function's
    /// `for` loops.
    loop_iterables: Vec<(String, String)>,
    /// Whether this record's body was analyzed.
    ///
    /// False for a dependency at the lighter tier. Data flow must skip such a
    /// record entirely: an empty operation list is indistinguishable from "this
    /// function does nothing", so summarizing it would conclude that taint stops
    /// there and silently drop real flows through it.
    has_body: bool,
    /// Present when the whole function was produced by a macro expansion;
    /// stamped onto the record's data-flow nodes.
    expanded_from: Option<rusi_schema::ExpandedFrom>,
}

#[derive(Debug, Clone)]
enum Operation {
    Assign {
        target: String,
        value: SimpleExpr,
    },
    AssignField {
        target: String,
        field: String,
        value: SimpleExpr,
    },
    /// `*target = value` — a write through a dereference, the shape an
    /// out-parameter fills (`fn load(v: &mut String) { *v = .. }`).
    AssignDeref {
        target: String,
        value: SimpleExpr,
    },
    Expr(SimpleExpr),
    Return(SimpleExpr),
}

/// The operations `start..end` of a function, recorded while walking one
/// loop: the loop header's own operations (a `for` pattern's binding, a
/// `while` condition) and its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LoopRegion {
    start: usize,
    end: usize,
}

/// A loop region with the loops nested in it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LoopNode {
    /// The loop's position among all the loops of its function, outer
    /// before inner and in operation order.
    index: usize,
    start: usize,
    end: usize,
    children: Vec<LoopNode>,
}

/// Arranges a function's loop regions into their nesting forest, outermost
/// first and in operation order, numbering the loops as it goes. Regions
/// come from nested syntax, so they nest; one that would straddle its
/// parent's end is clipped to it.
fn loop_forest(regions: &[LoopRegion]) -> Vec<LoopNode> {
    fn attach(node: LoopNode, stack: &mut [LoopNode], roots: &mut Vec<LoopNode>) {
        match stack.last_mut() {
            Some(parent) => parent.children.push(node),
            None => roots.push(node),
        }
    }
    let mut sorted: Vec<LoopRegion> = regions
        .iter()
        .copied()
        .filter(|region| region.start < region.end)
        .collect();
    sorted.sort_by_key(|region| (region.start, std::cmp::Reverse(region.end)));
    sorted.dedup();
    let mut roots = Vec::new();
    let mut stack: Vec<LoopNode> = Vec::new();
    for (index, region) in sorted.into_iter().enumerate() {
        while stack.last().is_some_and(|top| region.start >= top.end) {
            let done = stack.pop().expect("checked non-empty");
            attach(done, &mut stack, &mut roots);
        }
        let end = stack
            .last()
            .map_or(region.end, |parent| region.end.min(parent.end));
        stack.push(LoopNode {
            index,
            start: region.start,
            end,
            children: Vec::new(),
        });
    }
    while let Some(done) = stack.pop() {
        attach(done, &mut stack, &mut roots);
    }
    roots
}

/// A positional view over the keyed summaries the concrete pass reads, for
/// the rare contextual re-summary: [`summarize_in_context`] addresses rows
/// by position, and the concrete pass holds the keyed map the fixpoint
/// returned.
struct KeyedRows<'a> {
    functions: &'a [FunctionRecord],
    map: &'a BTreeMap<String, FunctionSummary>,
}

impl IndexedTable<FunctionSummary> for KeyedRows<'_> {
    fn lookup_index(&self, index: usize) -> Option<&FunctionSummary> {
        let id = &self.functions.get(index)?.declaration.id;
        self.map.get(id)
    }
}

/// The cost of one whole-state copy, as the number of entries it carries.
/// The `--stats-json` counters use it so a clone of a large environment
/// counts by its size rather than counting as one unit.
///
/// The loop settling also asks a state to forget the keys written during a
/// trip, so the trip's join folds only the writes back into the head, and to
/// count every key as written when the state is replaced wholesale. A state
/// that cannot track writes per key joins in full every trip.
pub(crate) trait StateSize {
    fn state_size(&self) -> usize;

    fn clear_dirty(&mut self) {}

    fn mark_all_dirty(&mut self) {}
}

impl<K, V> StateSize for HashMap<K, V> {
    fn state_size(&self) -> usize {
        self.len()
    }
}

impl<T> StateSize for BTreeSet<T> {
    fn state_size(&self) -> usize {
        self.len()
    }
}

/// The per-function environment one pass evaluates over: the value keyed
/// under each name, plus the field paths recorded for the base variables
/// (`x.f = v` inserts `x.f`).
///
/// A whole-variable read (`x`) must see the taint of every `x.f` access
/// path, and reads run on every evaluation of every operation of every
/// fixpoint trip, so the type keeps an index from base name to its field
/// keys and a read visits only that base's entries. Scanning the whole
/// environment instead made a function with many locals cost the product of
/// its reads and its environment size.
#[derive(Debug, Clone)]
struct FunctionEnv<V> {
    /// `BTreeMap` rather than `HashMap`: the loop-head joins visit every body
    /// entry, and a key the head does not hold yet is inserted in the order
    /// the body hands it over. That order decides where the key lands in the
    /// base's field-key list, a later whole-variable read joins the field
    /// entries in list order, and the witness bound keeps the first witness
    /// of each origin, so a HashMap here let the surviving witness, and with
    /// it the emitted edges, change from run to run. Sorted iteration makes
    /// the insertion order, and everything built on it, a function of the
    /// states alone.
    values: BTreeMap<String, V>,
    /// Base name -> the dotted keys recorded under it, in insertion order.
    field_keys: BTreeMap<String, Vec<String>>,
    /// Total entries `field_keys` holds, so the stats counter can price a
    /// whole-state clone by the entries it copies.
    field_key_count: usize,
    /// Keys whose value may have changed since the dirty list was last
    /// cleared: every insert, and every join that grew an existing entry. A
    /// loop trip's join folds the trip's changes into the head through this
    /// list instead of visiting every entry of the body state, so anything
    /// that changes a value without recording its key here loses taint at
    /// the enclosing loop's head.
    dirty_keys: Vec<String>,
}

impl<V> FunctionEnv<V> {
    fn new() -> Self {
        Self {
            values: BTreeMap::new(),
            field_keys: BTreeMap::new(),
            field_key_count: 0,
            dirty_keys: Vec::new(),
        }
    }

    /// The value stored under `key`, whatever it names.
    fn get(&self, key: &str) -> Option<&V> {
        self.values.get(key)
    }

    /// Inserts `value` under `key`. A dotted key is a field path of its base
    /// (the part before the first dot) and joins that base's index.
    fn insert(&mut self, key: String, value: V) {
        if let Some((base, _)) = key.split_once('.') {
            let keys = self.field_keys.entry(base.to_string()).or_default();
            if !keys.contains(&key) {
                keys.push(key.clone());
                self.field_key_count += 1;
            }
        }
        self.values.insert(key.clone(), value);
        self.dirty_keys.push(key);
    }

    /// Forgets the keys written so far. The loop settling clears this after
    /// cloning a trip's starting state, so the trip's join folds only what
    /// the trip itself wrote back into the head.
    fn clear_dirty(&mut self) {
        self.dirty_keys.clear();
    }

    /// Records that the value under `key` changed in place.
    fn mark_dirty(&mut self, key: &str) {
        self.dirty_keys.push(key.to_string());
    }

    /// Records every key as changed, for a state that replaced the one the
    /// current trip started from.
    fn mark_all_dirty(&mut self) {
        self.dirty_keys = self.values.keys().cloned().collect();
    }

    /// The entry `key` maps to, inserting the default when absent, so a
    /// dotted key's index entry is created with it. A caller that changes an
    /// entry that already existed must also call [`Self::mark_dirty`].
    fn get_or_insert_default(&mut self, key: &str) -> &mut V
    where
        V: Default,
    {
        if !self.values.contains_key(key) {
            self.insert(key.to_string(), V::default());
        }
        self.values
            .get_mut(key)
            .expect("the entry was just ensured")
    }

    /// The whole value of `base` followed by the values of its field paths:
    /// everything a whole-variable read of `base` sees.
    fn read_with_fields(&self, base: &str) -> impl Iterator<Item = &V> + '_ {
        let whole = self.values.get(base);
        let fields = self
            .field_keys
            .get(base)
            .into_iter()
            .flatten()
            .filter_map(move |key| self.values.get(key));
        whole.into_iter().chain(fields)
    }

    /// How many entries a whole-variable read of `base` visits, for the
    /// `--stats-json` counter.
    fn read_cost(&self, base: &str) -> u64 {
        let fields = self
            .field_keys
            .get(base)
            .map(|keys| keys.len())
            .unwrap_or(0);
        usize::from(self.values.contains_key(base)) as u64 + fields as u64
    }

    /// Every entry, for the loop-head joins and the stats counters.
    fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.values.iter()
    }

    /// Entries the environment holds in total: its values plus the entries
    /// of its field index.
    fn entry_count(&self) -> usize {
        self.values.len() + self.field_key_count
    }
}

impl<V: Default> StateSize for FunctionEnv<V> {
    fn state_size(&self) -> usize {
        self.entry_count()
    }

    fn clear_dirty(&mut self) {
        FunctionEnv::clear_dirty(self);
    }

    fn mark_all_dirty(&mut self) {
        FunctionEnv::mark_all_dirty(self);
    }
}

impl FunctionEnv<BTreeSet<AbstractOrigin>> {
    /// Unions `origins` into the set under `key`, creating it when absent.
    fn extend_origins(&mut self, key: &str, origins: impl IntoIterator<Item = AbstractOrigin>) {
        let origins: BTreeSet<_> = origins.into_iter().collect();
        if origins.is_empty() {
            return;
        }
        match self.values.get_mut(key) {
            Some(existing) => {
                existing.extend(origins);
                self.dirty_keys.push(key.to_string());
            }
            None => self.insert(key.to_string(), origins),
        }
    }
}

/// Runs `visit` over `operations` in order, iterating every loop to a
/// fixpoint, and then once more over the fixpoint to emit what it finds.
///
/// A loop is walked from the state at its head; `join_dirty` then folds the
/// keys the walk wrote back into the head and reports whether that added
/// anything, and if it did the loop is walked again from the grown head.
/// Once a walk adds nothing, the head is also the state after the loop: a
/// loop may run any number of times, so what holds after it is what holds at
/// its head.
///
/// `visit` is told whether its walk emits. The walks that bring a loop to its
/// fixpoint do not; once it settles, the body is walked one last time from
/// the settled head, and that walk emits if the code around the loop does.
/// Every operation is therefore visited exactly once with `emit` set, and in
/// the state the fixpoint holds there, so what a pass reports does not depend
/// on how many trips the fixpoint took or on what an early trip saw.
///
/// A loop also keeps its settled head between entries. When an enclosing
/// loop walks its body again, an inner loop resumes from the head it settled
/// on the last time, joined with the new entry state, and if that entry adds
/// nothing it is not walked again at all. The enclosing loop's head only
/// grows, so the inner loop's entry does too, and its fixpoint for the new
/// entry is at least the old one; resuming reaches the same fixpoint as
/// starting over. It does not repeat the climb, so nested loops cost the sum
/// of their fixpoints rather than their product.
///
/// There is no trip limit, and none is needed. Each walk of a loop either
/// grows its head, finds the head settled, or emits. The head only grows,
/// over a function's finite names and origins; a settling walk happens once
/// for the first entry and once for each later entry that grew the head; and
/// the emitting walk happens once. A loop whose head can hold `F`
/// name–origin pairs is therefore walked at most `F + 2` times, however
/// deeply it is nested.
fn run_operations<S: Clone + StateSize>(
    operations: &[Operation],
    loops: &[LoopNode],
    state: &mut S,
    visit: &mut dyn FnMut(&Operation, &mut S, bool),
    join: fn(&mut S, &S) -> bool,
    join_dirty: fn(&mut S, &S) -> bool,
    pass: stats::AnalysisPass,
) {
    fn count(loops: &[LoopNode]) -> usize {
        loops.iter().map(|node| 1 + count(&node.children)).sum()
    }
    OperationWalk {
        operations,
        visit,
        join,
        join_dirty,
        pass,
        settled: (0..count(loops)).map(|_| None).collect(),
    }
    .run(0, operations.len(), loops, state, true);
}

struct OperationWalk<'o, 'v, S> {
    operations: &'o [Operation],
    visit: &'v mut dyn FnMut(&Operation, &mut S, bool),
    /// Joins two arbitrary states: the loop entry into the stored head.
    join: fn(&mut S, &S) -> bool,
    /// Joins a trip's body into the head through the keys the trip wrote,
    /// since everything else in the body is the head's own value unchanged.
    join_dirty: fn(&mut S, &S) -> bool,
    /// Which pass this walk belongs to, so its loop walks and state clones
    /// land in that pass's `--stats-json` counters.
    pass: stats::AnalysisPass,
    /// Each loop's settled head, by [`LoopNode::index`], once it has one.
    settled: Vec<Option<S>>,
}

impl<S: Clone + StateSize> OperationWalk<'_, '_, S> {
    fn run(&mut self, start: usize, end: usize, loops: &[LoopNode], state: &mut S, emit: bool) {
        let mut next = start;
        for node in loops {
            for operation in &self.operations[next..node.start] {
                (self.visit)(operation, state, emit);
            }
            self.run_loop(node, state, emit);
            next = node.end;
        }
        for operation in &self.operations[next..end] {
            (self.visit)(operation, state, emit);
        }
    }

    /// Takes `state` from `node`'s entry to its settled head, which is what
    /// holds after the loop, and walks the body once more to emit if `emit`.
    fn run_loop(&mut self, node: &LoopNode, state: &mut S, emit: bool) {
        // Only a settled head is stored, so an entry that adds nothing to it
        // leaves it settled.
        let mut settled = false;
        if let Some(mut head) = self.settled[node.index].take() {
            settled = !(self.join)(&mut head, state);
            *state = head;
            // `state` may be an enclosing loop's trip body, whose join folds
            // only the keys recorded as changed. The stored head can differ
            // from that trip's starting state on any key, so every key counts
            // as changed from here on.
            state.mark_all_dirty();
        }
        while !settled {
            stats::record_loop_walks(self.pass, 1);
            stats::record_state_entries_cloned(self.pass, state.state_size() as u64);
            let mut body = state.clone();
            body.clear_dirty();
            self.run(node.start, node.end, &node.children, &mut body, false);
            settled = !(self.join_dirty)(state, &body);
        }
        stats::record_state_entries_cloned(self.pass, state.state_size() as u64);
        // The settled head is both what the next entry resumes from and what
        // holds after the loop, so the store keeps one copy of it while the
        // emitting walk writes over `state`; the head comes back from the
        // store afterwards, and no second copy is made for the walk.
        self.settled[node.index] = Some(state.clone());
        if emit {
            stats::record_loop_walks(self.pass, 1);
            self.run(node.start, node.end, &node.children, state, true);
            *state = self.settled[node.index]
                .take()
                .expect("the settled head was just stored");
        }
    }
}

#[derive(Debug, Clone)]
enum SimpleExpr {
    Var(String),
    Call {
        callee: String,
        args: Vec<SimpleExpr>,
        position: Position,
    },
    Compose(Vec<SimpleExpr>),
    /// A literal. `text` carries the token text for string literals and is
    /// empty otherwise; the forwarded-header rules read it to tell
    /// `headers().get("X-Forwarded-For")` from a `headers().get(name)` whose
    /// name the analysis cannot see.
    Literal {
        text: String,
    },
    Field {
        base: Box<SimpleExpr>,
        // Field name is consulted for access-path-aware reads/writes (P3.5).
        field: String,
    },
    MethodCall {
        receiver: Box<SimpleExpr>,
        method: String,
        args: Vec<SimpleExpr>,
        position: Position,
    },
    /// `&x` / `&mut x`. Preserved (rather than silently unwrapped) so the
    /// out-parameter propagation heuristic (P4.1) can fire only for true
    /// mutable references, instead of unioning every call's taint onto
    /// every Var argument.
    Reference {
        expr: Box<SimpleExpr>,
        mutable: bool,
    },
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FunctionSummary {
    returns_source_categories: BTreeSet<String>,
    param_to_return: BTreeSet<usize>,
    param_to_sink: BTreeMap<String, BTreeSet<usize>>,
    param_to_field_sink: BTreeMap<(usize, String), BTreeSet<String>>,
    field_to_return: BTreeSet<String>,
    /// Parameter indexes the callee writes through a dereference with taint
    /// from a source (`fn load(v: &mut String) { *v = env::var(..) }`): the
    /// caller's variable at that position carries the source afterwards.
    param_written_sources: BTreeMap<usize, BTreeSet<String>>,
    /// Same, for taint copied from another parameter into the written one.
    param_written_params: BTreeMap<usize, BTreeSet<usize>>,
    /// Fields of a parameter the callee writes, keyed `(parameter index,
    /// field)`: `self.path = env::var(..)` in a `&mut self` method taints the
    /// caller's `receiver.path`, and `self.items.push(v)` its `receiver.items`.
    param_field_written_sources: BTreeMap<(usize, String), BTreeSet<String>>,
    /// Same, for taint copied from a parameter into the written field.
    param_field_written_params: BTreeMap<(usize, String), BTreeSet<usize>>,
    /// Whether parameter 0 is a `self` receiver, whose caller-side binding is
    /// the method call's receiver rather than a `&mut` argument.
    self_receiver: bool,
    /// A receiver-typed sink pattern matched this function by callee name but
    /// could not fire because the receiver's type was not known here: the
    /// receiver is a type parameter or an unresolvable chain. A caller that
    /// knows the concrete type can have the callee re-summarized in that
    /// context (see the context-sensitive summaries note in
    /// docs/ANALYSIS_ARCHITECTURE.md).
    receiver_type_pending: bool,
}

impl FunctionSummary {
    /// Unions `other` into this summary and reports whether anything was
    /// added. The summary fixpoint only ever joins, so a summary grows until
    /// nothing new is learned, over parameter indexes, category names and
    /// field names that are all finite, and the iteration ends by itself.
    fn join(&mut self, other: Self) -> bool {
        let mut changed = false;
        changed |= join_set(
            &mut self.returns_source_categories,
            other.returns_source_categories,
        );
        changed |= join_set(&mut self.param_to_return, other.param_to_return);
        changed |= join_map(&mut self.param_to_sink, other.param_to_sink);
        changed |= join_map(&mut self.param_to_field_sink, other.param_to_field_sink);
        changed |= join_set(&mut self.field_to_return, other.field_to_return);
        changed |= join_map(&mut self.param_written_sources, other.param_written_sources);
        changed |= join_map(&mut self.param_written_params, other.param_written_params);
        changed |= join_map(
            &mut self.param_field_written_sources,
            other.param_field_written_sources,
        );
        changed |= join_map(
            &mut self.param_field_written_params,
            other.param_field_written_params,
        );
        if other.self_receiver && !self.self_receiver {
            self.self_receiver = true;
            changed = true;
        }
        if other.receiver_type_pending && !self.receiver_type_pending {
            self.receiver_type_pending = true;
            changed = true;
        }
        changed
    }
}

#[derive(Debug, Clone)]
struct TaintStep {
    node: DataFlowNode,
    edge: Option<DataFlowEdge>,
}

#[derive(Debug, Clone)]
struct TaintPath {
    origin_key: String,
    category: String,
    steps: Vec<TaintStep>,
}

#[derive(Debug, Clone, Default)]
struct ConcreteTaint {
    paths: Vec<TaintPath>,
}

/// How many witnesses a value keeps beyond the first one of each origin.
///
/// Interprocedural propagation unions argument taint at every call, copy, and
/// channel hop, so the number of source→value paths grows combinatorially with
/// branching. Because every [`TaintStep`] carries a fully cloned
/// [`DataFlowNode`], an unbounded path set was the dominant whole-program OOM
/// contributor (RC-1). One witness is enough to prove a flow, so every origin
/// keeps its first witness whatever its length and however many origins a
/// value carries; only the alternative routes of an origin that already has
/// one are bounded, by this count and by [`MAX_ALTERNATE_WITNESS_STEPS`].
const MAX_TAINT_PATHS: usize = 32;

/// Longest alternative witness kept for an origin that already has one.
/// Pathologically deep alternatives (long passthrough/assignment cascades)
/// cost memory without proving anything new.
const MAX_ALTERNATE_WITNESS_STEPS: usize = 64;

impl ConcreteTaint {
    /// Bound the in-flight path set (RC-1): deduplicate witnesses that share
    /// an origin and node sequence, keep the first witness of every origin,
    /// and bound the alternative witnesses. Cheap no-op for the common
    /// single-path case. No origin is ever dropped, so a flow that reaches a
    /// value is never lost here.
    fn bounded(mut self) -> Self {
        if self.paths.len() <= 1 {
            return self;
        }
        let mut seen = HashSet::with_capacity(self.paths.len());
        let mut origins: HashSet<String> = HashSet::with_capacity(self.paths.len());
        let mut kept = Vec::with_capacity(self.paths.len().min(MAX_TAINT_PATHS));
        for path in self.paths.drain(..) {
            let mut signature = String::with_capacity(path.origin_key.len() + path.steps.len() * 8);
            signature.push_str(&path.origin_key);
            for step in &path.steps {
                signature.push('\u{1}');
                signature.push_str(&step.node.id);
            }
            if !seen.insert(signature) {
                continue;
            }
            let first_of_its_origin = origins.insert(path.origin_key.clone());
            if first_of_its_origin
                || (kept.len() < MAX_TAINT_PATHS && path.steps.len() <= MAX_ALTERNATE_WITNESS_STEPS)
            {
                kept.push(path);
            }
        }
        self.paths = kept;
        self
    }
}

#[derive(Debug, Clone, Default)]
struct TraitImplIndex {
    // Built for future trait-to-impl resolution; method_to_impls is the index
    // currently consumed by call resolution.
    #[allow(dead_code)]
    trait_to_impl_methods: HashMap<String, Vec<String>>,
    method_to_impls: HashMap<String, Vec<String>>,
    /// Methods from blanket impls, by bare name. These are the only local
    /// methods that can apply to a receiver whose type has no local impl.
    blanket_method_to_impls: HashMap<String, Vec<String>>,
    /// Local traits that are clearly not object safe, by bare name, with the
    /// reasons. A trait object of such a trait cannot exist in a program that
    /// compiles, so a receiver reducing to one of these names is either
    /// non-compiling source or a misparse.
    non_object_safe: HashMap<String, Vec<String>>,
    /// The impl behind each impl method, by declaration id. A fully
    /// qualified call names the trait and its generic arguments, and a trait
    /// object names them on its written type, so disambiguating the impls of
    /// one method needs the impl's own facts.
    method_impls: HashMap<String, ImplMethodFacts>,
}

/// The impl facts of one trait-impl method: which trait the impl implements,
/// with the generic arguments as written and which of them are still the
/// impl's own generic parameters, and the self type as written and as
/// qualified to its crate.
#[derive(Debug, Clone)]
struct ImplMethodFacts {
    trait_name: String,
    trait_args: Vec<String>,
    /// The impl's own generic type parameters: a trait argument that
    /// mentions one may be instantiated at whatever type the caller writes.
    impl_generic_params: Vec<String>,
    impl_type: String,
    impl_type_qualified: String,
}

/// Method names that mark a *crate-defined* method as a passthrough.
///
/// This list does not itself model the standard library — the built-in pattern
/// pack in [`built_in_dataflow_patterns`] does that. It is the allowlist that
/// [`discover_auto_passthroughs`] consults when the analyzed crate defines a
/// method of its own with one of these names and a `self` receiver: such a
/// method is following the standard library's naming convention, and by that
/// convention it returns its receiver's data.
///
/// Matching is on the final path segment only, because the stable (syn-only)
/// backend has no type resolution and so cannot tell `String::as_str` from a
/// user-defined `as_str`. Treating a same-named user method as a passthrough
/// is the safe direction of error for taint tracking; omitting a real one is
/// not, because taint then stops dead at the call and every downstream sink
/// goes unreported. That asymmetry is why the list is deliberately generous.
///
/// Methods returning *indices* into the receiver rather than its data — such
/// as `substr_range` and `subslice_range` — are deliberately absent: an offset
/// is not the tainted content.
///
/// Entries are grouped by the kind of operation they name.
const KNOWN_PASSTHROUGH_NAMES: &[&str] = &[
    // Conversions and borrows.
    "as_ref",
    "as_mut",
    "as_str",
    "as_bytes",
    "as_encoded_bytes",
    "as_os_str",
    "as_path",
    "as_slice",
    "as_mut_slice",
    "as_deref",
    "as_deref_mut",
    "to_str",
    "to_string",
    "to_owned",
    "to_os_string",
    "to_string_lossy",
    "to_path_buf",
    "to_vec",
    "into_owned",
    "into_inner",
    "into_string",
    "into_bytes",
    "into_vec",
    "into_boxed_str",
    "into_boxed_slice",
    "clone",
    "clone_from",
    "try_into",
    "deref",
    "deref_mut",
    "borrow",
    "borrow_mut",
    "leak",
    // Container and option/result access.
    "read",
    "write",
    "get_mut",
    "get",
    "get_or_insert",
    "get_or_insert_with",
    "iter",
    "iter_mut",
    "into_iter",
    "keys",
    "values",
    "values_mut",
    "first",
    "last",
    "unwrap_or_default",
    // Predicates and searches (the needle argument flows to the result).
    "is_empty",
    "is_none",
    "is_some",
    "is_ok",
    "is_err",
    "contains",
    "starts_with",
    "ends_with",
    "find",
    "rfind",
    // Slicing and splitting.
    "split",
    "split_at",
    "split_whitespace",
    "split_once",
    "rsplit_once",
    "split_terminator",
    "splitn",
    "rsplitn",
    "strip_prefix",
    "strip_suffix",
    "strip_circumfix",
    // Trimming.
    "trim",
    "trim_start",
    "trim_end",
    "trim_matches",
    "trim_start_matches",
    "trim_end_matches",
    "trim_ascii",
    "trim_ascii_start",
    "trim_ascii_end",
    // Case folding, escaping, and other in-place text transforms.
    "to_lowercase",
    "to_uppercase",
    "to_ascii_lowercase",
    "to_ascii_uppercase",
    "escape_debug",
    "escape_default",
    "escape_unicode",
    "chars",
    "bytes",
    "lines",
    "replace",
    "replacen",
    "repeat",
];

fn discover_auto_passthroughs(functions: &[FunctionRecord]) -> Vec<DataFlowPattern> {
    // Same reason data flow skips them: a body-less record cannot be read as
    // "does not pass its argument through".
    let functions: Vec<&FunctionRecord> = functions
        .iter()
        .filter(|function| function.has_body)
        .collect();
    let mut method_counts: HashMap<String, usize> = HashMap::new();
    let mut proven_passthrough: HashSet<String> = HashSet::new();

    let known_passthrough_names: HashSet<&str> = KNOWN_PASSTHROUGH_NAMES
        .iter()
        .copied()
        .collect::<HashSet<_>>();

    for function in &functions {
        if let Some(receiver_type) = &function.receiver_type {
            let has_self_receiver = receiver_type.contains("Self")
                || receiver_type.contains("&Self")
                || receiver_type.contains("&mut Self")
                || !receiver_type.is_empty();
            if has_self_receiver {
                let name = function.declaration.name.clone();
                let fqn = function.declaration.qualified_name.clone();
                if known_passthrough_names.contains(name.as_str()) {
                    proven_passthrough.insert(name.clone());
                    proven_passthrough.insert(fqn);
                }
            }
        }
    }

    for function in &functions {
        for operation in &function.operations {
            let callee = match operation {
                Operation::Expr(SimpleExpr::Call { callee, .. })
                | Operation::Return(SimpleExpr::Call { callee, .. }) => Some(callee.as_str()),
                Operation::Expr(SimpleExpr::MethodCall { method, .. })
                | Operation::Return(SimpleExpr::MethodCall { method, .. }) => Some(method.as_str()),
                _ => None,
            };
            if let Some(callee) = callee {
                let last_seg = last_segment(callee);
                *method_counts.entry(last_seg.to_string()).or_default() += 1;
            }
        }
    }

    for function in &functions {
        // P4.5: drop the unsound "return type contains `Self` => passthrough"
        // rule. A method returning Self is not automatically a passthrough —
        // it may discard its arguments entirely (e.g. `fn reset(&mut self) ->
        // Self`). Only methods whose *abstract summary actually shows
        // param→return flow* (computed below) AND whose name is in the
        // curated allowlist count as proven passthroughs.
        //
        // We also explicitly exclude any method whose name matches a
        // built-in sanitizer pattern: a method that is BOTH a sanitizer
        // (clears taint) AND a passthrough (propagates taint) would be
        // self-contradictory and historically laundered taint past the
        // sanitize step.
        let _ = function.return_type.contains("Self"); // intentionally dropped
    }

    let mut patterns = Vec::new();
    for (method_name, count) in &method_counts {
        if proven_passthrough.contains(method_name)
            && *count >= 1
            && !is_sanitizer_call(method_name)
        {
            let short_name = last_segment(method_name);
            patterns.push(DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: short_name.to_string(),
                category: "auto-discovered-passthrough".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            });
            if short_name != *method_name {
                patterns.push(DataFlowPattern {
                    target: "passthrough".to_string(),
                    pattern: method_name.clone(),
                    category: "auto-discovered-passthrough".to_string(),
                    relevant_arguments: vec![],
                    receiver_type: None,
                });
            }
        }
    }
    patterns
}

/// Parsed evidence collected from a single Rust source file.
///
/// The bootstrap engine extracts structural facts here first and then reuses
/// them for callgraph construction and data-flow slicing.
#[derive(Debug, Clone)]
struct AnalyzedFile {
    file: FileEvidence,
    declarations: Vec<Declaration>,
    usages: Vec<LibraryUsage>,
    imports: Vec<ImportUsage>,
    security_signals: Vec<SecuritySignal>,
    functions: Vec<FunctionRecord>,
    trait_impl_records: Vec<TraitImplRecord>,
    trait_def_records: Vec<TraitDefRecord>,
    /// Module path this file occupies, resolved by following `mod`
    /// declarations from the crate root.
    module_path: Vec<String>,
    /// Crate name of the owning Cargo target: the root of this file's
    /// qualified names, and the unit import resolution groups by.
    crate_path: String,
    /// Every `use` in the file, consumed by package-wide import resolution.
    use_records: Vec<UseRecord>,
    /// Struct field types, for typing `self.field`-shaped receivers.
    field_types: HashMap<String, String>,
    /// Element type of each container-typed struct field, for typing indexed
    /// and iterated receivers (`self.handlers[i]`).
    field_element_types: HashMap<String, String>,
    /// Macro paths in this file whose bodies could not be recovered as Rust.
    unanalyzed_macros: BTreeSet<String>,
    /// Per-invocation macro findings (no rule matched, budget reached) that
    /// name the exact site, unlike the aggregated `unanalyzed_macros`.
    macro_diagnostics: Vec<Diagnostic>,
    /// Whether any expansion in the file renamed a binding, so the report
    /// holds renaming suffixes that must be removed before it is returned.
    hygiene_renamed: bool,
    /// Expansion work the file spent, tokens produced plus a tenth of the
    /// matcher steps, capped by the per-file ceiling. The analysis-wide
    /// ceiling is applied after the pass, in path order, from these sums.
    macro_expansion_work: usize,
    static_initializers: Vec<StaticInitializer>,
}

#[derive(Debug, Clone)]
struct SourcePatternMatch {
    category: String,
}

#[derive(Debug, Clone)]
struct SinkPatternMatch {
    category: String,
    relevant_arguments: Vec<usize>,
}

#[derive(Debug, Clone)]
struct StableCryptoRule {
    kind: &'static str,
    algorithm: &'static str,
    provider: &'static str,
    operation: &'static str,
    symbol: &'static str,
    finding: Option<(&'static str, &'static str, &'static str)>,
}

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
    const DEFAULT_STACK_SIZE: usize = 16 * 1024 * 1024;
    std::env::var("RUST_MIN_STACK")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|size| *size > 0)
        .unwrap_or(DEFAULT_STACK_SIZE)
}

/// Runs `work` on a scoped thread with [`analysis_stack_size`] bytes of stack.
pub fn on_analysis_stack<T: Send>(work: impl FnOnce() -> T + Send) -> Result<T> {
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("rusi-analysis".to_string())
            .stack_size(analysis_stack_size())
            .spawn_scoped(scope, work)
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
    debug_log(
        options.debug,
        format_args!("pass=metadata root={}", analysis_root.display()),
    );
    let metadata = load_metadata(&analysis_root)?;
    debug_log(options.debug, format_args!("pass=runtime-info"));
    let runtime_versions = collect_runtime_versions(compiler_payload.as_ref());
    let mut diagnostics = Vec::new();

    debug_log(options.debug, format_args!("pass=workspace-discovery"));
    let mut package_plans = plan_packages(
        &metadata,
        &analysis_root,
        options.include_tests,
        options.include_dependencies,
    )?;
    let package_contexts: Vec<PackageContext> = package_plans
        .iter()
        .map(|plan| plan.package_ctx.clone())
        .collect();
    let mut report = Report {
        schema_version: SCHEMA_VERSION.to_string(),
        tool: ToolInfo {
            name: TOOL_NAME.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            description: TOOL_DESCRIPTION.to_string(),
        },
        runtime: RuntimeInfo {
            rustc_version: runtime_versions.rustc_version,
            cargo_version: runtime_versions.cargo_version,
            host: runtime_versions.host,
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
        },
        modules: package_contexts
            .iter()
            .map(|ctx| ctx.module_ref.clone())
            .collect(),
        ..Report::default()
    };

    let mut analysis_tasks = Vec::new();
    // The text discovery read for each file, handed to the analysis pass so
    // no file is read from disk twice.
    let mut kept_texts: Vec<Option<String>> = Vec::new();
    for plan in &mut package_plans {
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

        // Workspace code always gets bodies. A dependency gets them only in
        // `security-deps` mode, where taint is meant to flow through it.
        let collect_bodies =
            plan.package_ctx.workspace_member || options.data_flow_mode == DATAFLOW_SECURITY_DEPS;
        let shared_ctx = std::sync::Arc::new(package_ctx.clone());
        let shared_evaluator = std::sync::Arc::new(plan.evaluator.clone());
        for (index, file) in plan.module_tree.files.iter().enumerate() {
            kept_texts.push(plan.module_tree.sources[index].take());
            analysis_tasks.push(FileAnalysisTask {
                package_ctx: shared_ctx.clone(),
                evaluator: shared_evaluator.clone(),
                path: file.path.clone(),
                module_path: file.module_path.clone(),
                crate_path: module_tree::crate_path(package_ctx, file),
                collect_bodies,
                source_slot: kept_texts.len() - 1,
            });
        }
    }
    let file_texts = FileTexts::new(kept_texts);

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
    let mut macro_scope_table = stats::time_phase("macro_prepass", || {
        build_macro_table(&metadata, options.debug, package_plans)
    });
    macro_scope_table.replace_ledger(macro_expand::WorkLedger::unbounded());
    let macro_table = std::sync::Arc::new(macro_scope_table);
    let mut analyzed_files = stats::time_phase("parse", || {
        analyze_files_in_path_order(
            &analysis_tasks,
            &analysis_root,
            &file_texts,
            &macro_table,
            &mut diagnostics,
        )
    });
    // Macro resolution was the last reader of the scope table. Its
    // definitions cover every analyzed crate, so letting it go here keeps
    // them out of the report's memory for the rest of the run.
    drop(macro_table);
    // The task list and the kept texts served the analysis pass alone.
    drop(analysis_tasks);
    drop(file_texts);
    debug_log(options.debug, format_args!("pass=import-resolution"));
    let unresolved_globs =
        stats::time_phase("import_resolution", || resolve_imports(&mut analyzed_files));
    for glob in unresolved_globs {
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
    let mut field_types: HashMap<String, String> = HashMap::new();
    let mut field_element_types: HashMap<String, String> = HashMap::new();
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
        HashSet::new()
    };

    let mut all_functions = Vec::new();
    let mut static_initializers = Vec::new();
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
    for mut analyzed in analyzed_files {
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
    }

    stats::work()
        .functions
        .fetch_add(function_count as u64, std::sync::atomic::Ordering::Relaxed);
    let fallback_call_graph = if options.call_graph_mode != "none" {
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
                options.max_call_candidates,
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
            discover_auto_passthroughs(&all_functions)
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
                &report.imports,
                &framework_purls,
            )
        });
        debug_log(options.debug, format_args!("pass=normalize-report"));
        stats::time_phase("export_normalize", || normalize_report(&mut report));
        debug_log(options.debug, format_args!("pass=canonical-names"));
        stats::time_phase("export_canonical_names", || report.fill_canonical_names());
        debug_log(options.debug, format_args!("pass=stats"));
        report.stats = stats::time_phase("export_stats", || compute_stats(&report));
    });
    debug_log(options.debug, format_args!("pass=done"));
    if hygiene_renamed {
        report = strip_hygiene_suffixes(report)?;
    }
    Ok(report)
}

/// Removes the suffixes macro hygiene gave to bindings written in a
/// transcriber, so no report field shows a name the source did not write.
/// The suffix only ever follows identifier characters, so removing it from
/// the serialized text keeps the JSON valid.
/// Removes the suffixes macro hygiene gave to bindings written in a
/// transcriber, so the report shows the names the source wrote.
///
/// The report goes through its JSON form, which keeps the strip complete
/// whatever the schema carries: every string the report holds passes the
/// textual removal. The report is dropped before the stripped document is
/// parsed back, so the report and its replacement never sit in memory
/// together; on a dependency closure that difference is measured in
/// hundreds of megabytes at the run's peak.
fn strip_hygiene_suffixes(report: Report) -> Result<Report> {
    let text = serde_json::to_string(&report)?;
    drop(report);
    let stripped = macro_expand::strip_suffixes_in_place(text);
    Ok(serde_json::from_str(&stripped)?)
}

fn debug_log(enabled: bool, args: std::fmt::Arguments<'_>) {
    if enabled {
        eprintln!("rusi debug: {args}");
    }
}

fn merge_file_evidence(target: &mut Vec<FileEvidence>, incoming: Vec<FileEvidence>) {
    for file in incoming {
        if let Some(existing) = target.iter_mut().find(|entry| entry.path == file.path) {
            extend_unique_imports(&mut existing.imports, file.imports);
            merge_compiler_declarations(&mut existing.declarations, file.declarations);
            drop_stable_macro_calls_the_compiler_recorded(&mut existing.usages, &file.usages);
            extend_unique_usages(&mut existing.usages, file.usages);
            drop_stable_signals_the_compiler_raised(
                &mut existing.security_signals,
                &file.security_signals,
            );
            extend_unique_security_signals(&mut existing.security_signals, file.security_signals);
            merge_crypto_evidence(&mut existing.crypto, file.crypto);
        } else {
            target.push(file);
        }
    }
}

fn merge_crypto_evidence(target: &mut Option<CryptoEvidence>, incoming: Option<CryptoEvidence>) {
    let Some(mut incoming) = incoming else {
        return;
    };
    let existing = target.get_or_insert_with(CryptoEvidence::default);
    extend_unique_crypto_libraries(
        &mut existing.libraries,
        std::mem::take(&mut incoming.libraries),
    );
    extend_unique_crypto_components(
        &mut existing.components,
        std::mem::take(&mut incoming.components),
    );
    extend_unique_crypto_materials(
        &mut existing.materials,
        std::mem::take(&mut incoming.materials),
    );
    extend_unique_crypto_findings(
        &mut existing.findings,
        std::mem::take(&mut incoming.findings),
    );
    for (key, value) in incoming.properties {
        existing.properties.entry(key).or_insert(value);
    }
}

fn extend_unique_crypto_libraries(target: &mut Vec<CryptoLibrary>, incoming: Vec<CryptoLibrary>) {
    for library in incoming {
        if !target.iter().any(|existing| existing.id == library.id) {
            target.push(library);
        }
    }
}

fn extend_unique_crypto_components(
    target: &mut Vec<CryptoComponent>,
    incoming: Vec<CryptoComponent>,
) {
    for component in incoming {
        if !target.iter().any(|existing| existing.id == component.id) {
            target.push(component);
        }
    }
}

fn extend_unique_crypto_materials(target: &mut Vec<CryptoMaterial>, incoming: Vec<CryptoMaterial>) {
    for material in incoming {
        if !target.iter().any(|existing| existing.id == material.id) {
            target.push(material);
        }
    }
}

fn extend_unique_crypto_findings(target: &mut Vec<CryptoFinding>, incoming: Vec<CryptoFinding>) {
    for finding in incoming {
        if !target.iter().any(|existing| existing.id == finding.id) {
            target.push(finding);
        }
    }
}

fn extend_unique_imports(target: &mut Vec<ImportUsage>, incoming: Vec<ImportUsage>) {
    for import_usage in incoming {
        let exists = target.iter().any(|existing| {
            existing.path == import_usage.path
                && existing.alias == import_usage.alias
                && existing.package_path == import_usage.package_path
                && existing.position == import_usage.position
        });
        if !exists {
            target.push(import_usage);
        }
    }
}

/// Adds the compiler backend's declarations to the stable backend's, one
/// per item.
///
/// Both backends name an item alike, so a compiler declaration with the
/// package, file, canonical name and line of a stable one is the same item,
/// and it takes that one's place: in compiler mode the report carries the
/// compiler's call graph, whose nodes are named by the compiler's ids, and the
/// compiler knows the item's resolved signature. The stable declaration's cfg
/// gate carries over, since the compiler only sees code that survived cfg
/// expansion. Items only one backend saw are kept as they are.
fn merge_compiler_declarations(target: &mut Vec<Declaration>, incoming: Vec<Declaration>) {
    fn same_item(left: &Declaration, right: &Declaration) -> bool {
        left.package_path == right.package_path
            && left.file_path == right.file_path
            && left.canonical_name == right.canonical_name
            && left.position.line == right.position.line
    }
    let stable = target.len();
    let mut replaced = vec![false; stable];
    for mut declaration in incoming {
        if target.iter().any(|existing| existing.id == declaration.id) {
            continue;
        }
        let twin =
            (0..stable).find(|&index| !replaced[index] && same_item(&target[index], &declaration));
        match twin {
            Some(index) => {
                if declaration.cfg_gate.is_none() {
                    declaration.cfg_gate = target[index].cfg_gate.take();
                }
                replaced[index] = true;
                target[index] = declaration;
            }
            None => target.push(declaration),
        }
    }
}

/// The compiler backend records every dependency macro invocation it walked
/// through as a `macro-call` usage at the call site the stable backend
/// recorded it from. The two backends id evidence by different schemes, so
/// the stable entry of an invocation the compiler also recorded is removed
/// before the compiler's, which carries the expansion's origin, is added.
fn drop_stable_macro_calls_the_compiler_recorded(
    target: &mut Vec<LibraryUsage>,
    compiler: &[LibraryUsage],
) {
    let site = |usage: &LibraryUsage| {
        (
            usage.name.clone(),
            usage.position.filename.clone(),
            usage.position.line,
            usage.position.column,
        )
    };
    let recorded: HashSet<_> = compiler
        .iter()
        .filter(|usage| usage.kind == "macro-call")
        .map(site)
        .collect();
    if recorded.is_empty() {
        return;
    }
    target.retain(|usage| !(usage.kind == "macro-call" && recorded.contains(&site(usage))));
}

/// The same unsafe block at one position arrives once from each backend
/// under different ids. The compiler's entry is the richer one, carrying the
/// expansion origin, so the stable entry of a signal the compiler also raised
/// is removed before the compiler's is added. Signals only one backend raised
/// are kept.
fn drop_stable_signals_the_compiler_raised(
    target: &mut Vec<SecuritySignal>,
    compiler: &[SecuritySignal],
) {
    let site = |signal: &SecuritySignal| {
        (
            signal.category.clone(),
            signal.description.clone(),
            signal.file_path.clone(),
            signal.position.line,
            signal.position.column,
        )
    };
    let raised: HashSet<_> = compiler.iter().map(site).collect();
    if raised.is_empty() {
        return;
    }
    target.retain(|signal| !raised.contains(&site(signal)));
}

fn extend_unique_usages(target: &mut Vec<LibraryUsage>, incoming: Vec<LibraryUsage>) {
    for usage in incoming {
        if !target.iter().any(|existing| existing.id == usage.id) {
            target.push(usage);
        }
    }
}

fn extend_unique_security_signals(target: &mut Vec<SecuritySignal>, incoming: Vec<SecuritySignal>) {
    for signal in incoming {
        if !target.iter().any(|existing| existing.id == signal.id) {
            target.push(signal);
        }
    }
}

fn merge_data_flow_evidence(
    primary: Option<DataFlowEvidence>,
    fallback: Option<DataFlowEvidence>,
) -> Option<DataFlowEvidence> {
    match (primary, fallback) {
        (None, None) => None,
        (Some(flow), None) | (None, Some(flow)) => Some(flow),
        (Some(mut primary), Some(mut fallback)) => {
            merge_pattern_sets(
                &mut primary.patterns,
                std::mem::take(&mut fallback.patterns),
            );
            for node in std::mem::take(&mut fallback.nodes) {
                if !primary.nodes.iter().any(|entry| entry.id == node.id) {
                    primary.nodes.push(node);
                }
            }
            for edge in std::mem::take(&mut fallback.edges) {
                if !primary.edges.iter().any(|entry| entry.id == edge.id) {
                    primary.edges.push(edge);
                }
            }
            for slice in std::mem::take(&mut fallback.slices) {
                if !primary.slices.iter().any(|entry| entry.id == slice.id) {
                    primary.slices.push(slice);
                }
            }
            for summary in std::mem::take(&mut fallback.summaries) {
                if !primary
                    .summaries
                    .iter()
                    .any(|entry| entry.function_id == summary.function_id)
                {
                    primary.summaries.push(summary);
                }
            }
            for diagnostic in fallback.diagnostics {
                if !primary.diagnostics.iter().any(|entry| entry == &diagnostic) {
                    primary.diagnostics.push(diagnostic);
                }
            }
            Some(primary)
        }
    }
}

fn load_metadata(dir: &Path) -> Result<Metadata> {
    let mut command = MetadataCommand::new();
    command.current_dir(dir);
    command.exec().context("cargo metadata failed")
}

/// Build a map of HTTP framework crate name → purl, looking up resolved
/// versions from cargo metadata. Used by the api-discovery pass so each
/// emitted `ApiEndpoint` can identify the dependency crate that actually
/// owns the routing (axum, actix-web, rocket) rather than the user's
/// own package. When a supported framework is referenced in source but
/// not present in the resolved dependency graph (test fixtures, etc.)
/// the entry falls back to an unversioned `pkg:cargo/<name>` purl so the
/// field is never blank.
fn build_framework_purls(metadata: &Metadata) -> BTreeMap<String, String> {
    const SUPPORTED_FRAMEWORK_CRATES: &[&str] = &["axum", "actix-web", "rocket"];
    let mut purls = BTreeMap::new();
    for crate_name in SUPPORTED_FRAMEWORK_CRATES {
        purls.insert(crate_name.to_string(), format!("pkg:cargo/{}", crate_name));
    }
    for package in &metadata.packages {
        let name = package.name.as_str();
        if SUPPORTED_FRAMEWORK_CRATES.contains(&name) {
            purls.insert(
                name.to_string(),
                format!("pkg:cargo/{}@{}", name, package.version),
            );
        }
    }
    purls
}

/// Versions for the report's runtime: those of the toolchain the compiler
/// backend resolved where it says, otherwise of the `rustc` and `cargo` on
/// `PATH`.
fn collect_runtime_versions(compiler_payload: Option<&CompilerBackendPayload>) -> RuntimeVersions {
    let rustc_version = compiler_payload
        .and_then(|payload| payload.rustc_version.clone())
        .unwrap_or_else(|| capture_command_output("rustc", &["--version"]));
    let cargo_version = compiler_payload
        .and_then(|payload| payload.cargo_version.clone())
        .unwrap_or_else(|| capture_command_output("cargo", &["--version"]));
    let host = std::env::consts::ARCH.to_string() + "-" + std::env::consts::OS;
    RuntimeVersions {
        rustc_version,
        cargo_version,
        host,
    }
}

fn capture_command_output(binary: &str, args: &[&str]) -> String {
    Command::new(binary)
        .args(args)
        .output()
        .ok()
        .and_then(|output| {
            if output.status.success() {
                String::from_utf8(output.stdout).ok()
            } else {
                None
            }
        })
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn parallel_map_collect<T, U, F>(items: &[T], func: F) -> Vec<U>
where
    T: Sync,
    U: Send,
    F: Fn(&T) -> U + Sync,
{
    let workers = analysis_worker_count().min(items.len().max(1));
    if workers <= 1 || items.len() <= 1 {
        return items.iter().map(&func).collect();
    }

    let chunk_size = items.len().div_ceil(workers);
    let mut flattened = Vec::with_capacity(items.len());
    let stack_size = analysis_stack_size();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in items.chunks(chunk_size) {
            let func_ref = &func;
            handles.push(
                std::thread::Builder::new()
                    .name("rusi-worker".to_string())
                    .stack_size(stack_size)
                    .spawn_scoped(scope, move || {
                        chunk.iter().map(func_ref).collect::<Vec<U>>()
                    })
                    .expect("failed to spawn an analysis worker"),
            );
        }
        for handle in handles {
            flattened.extend(handle.join().expect("parallel worker panicked"));
        }
    });
    flattened
}

/// Maps `func` over a prefix of `items` on the analysis workers.
///
/// Workers claim items in order and stop claiming once `stop` says so, so
/// the claimed items are always a prefix and every one of them finishes.
/// The result has one slot per item; the items never claimed stay `None`.
/// Claiming one item at a time also balances files of very different sizes
/// better than fixed chunks.
fn parallel_map_prefix_until<T, U, F, S>(items: &[T], func: F, stop: S) -> Vec<Option<U>>
where
    T: Sync,
    U: Send,
    F: Fn(&T) -> U + Sync,
    S: Fn() -> bool + Sync,
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let claim_and_run = || {
        let mut done = Vec::new();
        while !stop() {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                break;
            };
            done.push((index, func(item)));
        }
        done
    };
    let workers = analysis_worker_count().min(items.len().max(1));
    let mut slots: Vec<Option<U>> = (0..items.len()).map(|_| None).collect();
    let mut place = |done: Vec<(usize, U)>| {
        for (index, result) in done {
            slots[index] = Some(result);
        }
    };
    if workers <= 1 {
        place(claim_and_run());
        return slots;
    }
    let stack_size = analysis_stack_size();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                std::thread::Builder::new()
                    .name("rusi-worker".to_string())
                    .stack_size(stack_size)
                    .spawn_scoped(scope, claim_and_run)
                    .expect("failed to spawn an analysis worker")
            })
            .collect();
        for handle in handles {
            place(handle.join().expect("parallel worker panicked"));
        }
    });
    slots
}

/// How many worker threads the parallel passes run on. `RUSI_THREADS`
/// overrides the machine's parallelism, the way `RUST_MIN_STACK` overrides
/// the stack size.
pub(crate) fn analysis_worker_count() -> usize {
    std::env::var("RUSI_THREADS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|count| count.get())
                .unwrap_or(1)
        })
        .max(1)
}

/// One workspace package plus everything discovery resolved for it: the active
/// cfg environment and the module tree reached from its crate roots.
struct PackageAnalysisPlan {
    package_ctx: PackageContext,
    evaluator: CfgEvaluator,
    module_tree: module_tree::ModuleTree,
}

/// One file to analyze, with its resolved module path and the cfg environment
/// of the package that owns it.
///
/// The package context and the cfg environment are shared through `Arc`
/// rather than cloned per file: a dependency closure analyzes thousands of
/// files of the same packages, and a cloned evaluator carries the whole
/// resolved cfg set (host atoms plus the package's features) on every one
/// of them.
struct FileAnalysisTask {
    package_ctx: std::sync::Arc<PackageContext>,
    evaluator: std::sync::Arc<CfgEvaluator>,
    path: PathBuf,
    module_path: Vec<String>,
    crate_path: String,
    collect_bodies: bool,
    /// Position of the file's text in [`FileTexts`], where discovery left it.
    source_slot: usize,
}

/// The text of every file to analyze, in task order, read once by discovery
/// and taken by the analysis pass so no file is read from disk twice.
struct FileTexts {
    texts: std::sync::Mutex<Vec<Option<String>>>,
}

impl FileTexts {
    fn new(texts: Vec<Option<String>>) -> Self {
        Self {
            texts: std::sync::Mutex::new(texts),
        }
    }

    /// The text of the file at `slot`, removing it so the memory goes back
    /// once that file is analyzed. `None` when discovery could not read the
    /// file, which sends the caller back to disk, or when the text was
    /// already taken.
    fn take(&self, slot: usize) -> Option<String> {
        if let Ok(mut texts) = self.texts.lock() {
            return texts.get_mut(slot).and_then(Option::take);
        }
        None
    }
}

/// Resolves cfg options and the module tree for every package to analyze.
///
/// The target atoms are shared across packages (one host, one `rustc`), while
/// the feature set is per package, taken from the resolved dependency graph.
///
/// With `include_dependencies`, the resolved dependency packages are planned
/// too, but only their library targets: a dependency's binaries, tests, and
/// examples are not part of the artifact being analyzed.
fn plan_packages(
    metadata: &Metadata,
    analysis_root: &Path,
    include_tests: bool,
    include_dependencies: bool,
) -> Result<Vec<PackageAnalysisPlan>> {
    let host_cfg = CfgOptions::from_host();
    let workspace_members: HashSet<&cargo_metadata::PackageId> =
        metadata.workspace_members.iter().collect();
    let packages: Vec<(&Package, bool)> = if include_dependencies {
        metadata
            .packages
            .iter()
            .map(|package| (package, workspace_members.contains(&package.id)))
            .collect()
    } else {
        metadata
            .workspace_packages()
            .into_iter()
            .map(|package| (package, true))
            .collect()
    };
    // The edition a package's macro patterns are read under, keyed the same
    // way the analysis looks packages up: by name. `pat` accepts a top-level
    // or-pattern from edition 2021 on.
    let edition_2021: HashMap<&str, bool> = metadata
        .packages
        .iter()
        .map(|package| {
            (
                package.name.as_str(),
                !matches!(package.edition.as_str(), "2015" | "2018"),
            )
        })
        .collect();
    // Discovery reads and parses every module file once, both to walk the
    // `mod` tree and to collect the macro pre-pass items from the same parse.
    // The per-file work runs on one shared pool so the walk of a package with
    // a single huge crate does not serialize the phase behind it.
    let pool = module_tree::DiscoveryPool::spawn(analysis_worker_count());
    let planned = stats::time_phase("module_tree_macro_prepass", || {
        parallel_map_collect(&packages, |(package, workspace_member)| {
            let package_ctx = package_context(package, *workspace_member)?;
            let mut cfg_options = host_cfg.clone();
            cfg_options.insert_package_features(metadata, package);
            let evaluator = CfgEvaluator::new(cfg_options, include_tests);
            // A dependency contributes only its library; test targets of a
            // dependency are never built here either.
            let roots = module_tree::crate_roots(
                package,
                include_tests && *workspace_member,
                !*workspace_member,
            );
            let module_tree = module_tree::discover_with_pool(
                &package_ctx,
                &roots,
                &evaluator,
                include_tests,
                analysis_root,
                edition_2021
                    .get(package.name.as_str())
                    .copied()
                    .unwrap_or(true),
                &pool,
            )?;
            Ok(PackageAnalysisPlan {
                package_ctx,
                evaluator,
                module_tree,
            })
        })
    });
    let mut plans = planned.into_iter().collect::<Result<Vec<_>>>()?;
    drop(pool);
    plans.sort_by(|left, right| {
        left.package_ctx
            .package_name
            .cmp(&right.package_ctx.package_name)
    });
    Ok(plans)
}

/// Resolves imports per package and rewrites call targets through the resulting
/// alias table, so calls made through glob imports, renamed imports, and
/// `pub use` facades name the module that actually declares the callee.
fn resolve_imports(analyzed_files: &mut [AnalyzedFile]) -> Vec<String> {
    let mut declarations_by_package: HashMap<String, Vec<Declaration>> = HashMap::new();
    let mut use_records_by_package: HashMap<String, Vec<UseRecord>> = HashMap::new();
    for analyzed in analyzed_files.iter() {
        // Grouped per crate, not per package: each Cargo target is its own
        // crate, so a `bin`'s `crate::` paths must not resolve against the
        // library's item table.
        let crate_path = analyzed.crate_path.clone();
        declarations_by_package
            .entry(crate_path.clone())
            .or_default()
            .extend(analyzed.declarations.iter().cloned());
        use_records_by_package
            .entry(crate_path)
            .or_default()
            .extend(analyzed.use_records.iter().cloned());
    }

    let mut resolutions: HashMap<String, ImportResolution> = HashMap::new();
    let mut unexpanded_globs = BTreeSet::new();
    for (package_path, declarations) in &declarations_by_package {
        let items = ItemTable::from_declarations(declarations);
        let records = use_records_by_package
            .get(package_path)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let resolution = ImportResolution::build(package_path, &items, records);
        for glob in resolution.unexpanded_globs() {
            unexpanded_globs.insert(glob.to_string());
        }
        resolutions.insert(package_path.clone(), resolution);
    }

    for analyzed in analyzed_files.iter_mut() {
        let Some(resolution) = resolutions.get(&analyzed.crate_path) else {
            continue;
        };
        let module_path = analyzed.module_path.clone();
        for initializer in &mut analyzed.static_initializers {
            rewrite_expr_paths(&mut initializer.value, resolution, &module_path);
        }
        for function in &mut analyzed.functions {
            for call in &mut function.direct_calls {
                if let Some(resolved) = resolution.resolve_path(&module_path, &call.callee_text) {
                    call.callee_text = resolved;
                }
                if let Some(parts) = &mut call.qualified_trait_call {
                    // A trait argument that names a local type keeps its
                    // spelling (`ApiCtx`), so only the leading path of each
                    // part is resolved.
                    if let Some(self_type) = &mut parts.self_type {
                        rewrite_type_head(self_type, resolution, &module_path);
                    }
                    rewrite_type_head(&mut parts.trait_with_args, resolution, &module_path);
                }
                if let Some(receiver_expr) = &mut call.receiver_expr {
                    rewrite_expr_paths(receiver_expr, resolution, &module_path);
                }
            }
            for operation in &mut function.operations {
                rewrite_operation_paths(operation, resolution, &module_path);
            }
            // Extractor types are usually imported (`use axum::extract::Query;`
            // then `q: Query<..>`), and the HTTP source table names them by
            // their full path, so a parameter's type is matched again with its
            // leading path resolved through the file's imports.
            for (index, ty) in function.param_types.iter().enumerate() {
                if function.param_source_categories.contains_key(&index) {
                    continue;
                }
                if let Some(resolved) = resolved_type_text(resolution, &module_path, ty)
                    && let Some(category) = infer_param_source_categories(&[resolved]).remove(&0)
                {
                    function.param_source_categories.insert(index, category);
                }
            }
        }
    }

    unexpanded_globs.into_iter().collect()
}

/// A type's text with its leading path resolved through the imports in scope:
/// `Query<HashMap<..>>` under `use axum::extract::Query` reads
/// `axum::extract::Query<HashMap<..>>`. None when nothing resolves.
fn resolved_type_text(
    resolution: &ImportResolution,
    module_path: &[String],
    ty: &str,
) -> Option<String> {
    let normalized = ty.replace(' ', "");
    let unreferenced = normalized
        .trim_start_matches('&')
        .trim_start_matches("mut")
        .to_string();
    let head_end = unreferenced.find('<').unwrap_or(unreferenced.len());
    let head = &unreferenced[..head_end];
    if head.is_empty() {
        return None;
    }
    let resolved = resolution.resolve_path(module_path, head)?;
    (resolved != head).then(|| format!("{resolved}{}", &unreferenced[head_end..]))
}

/// Rewrites the leading path of a type text through the imports in scope:
/// `ToJson<ApiCtx>` under `use tojson::ToJson` reads
/// `context_impl_tojson::ToJson<ApiCtx>`. Nothing is rewritten when the head
/// resolves to nothing; the generic arguments are carried along untouched.
fn rewrite_type_head(
    type_text: &mut String,
    resolution: &ImportResolution,
    module_path: &[String],
) {
    let head_end = type_text.find('<').unwrap_or(type_text.len());
    let (head, rest) = type_text.split_at(head_end);
    let Some(resolved) = resolution.resolve_path(module_path, head) else {
        return;
    };
    *type_text = format!("{resolved}{rest}");
}

fn rewrite_operation_paths(
    operation: &mut Operation,
    resolution: &ImportResolution,
    module_path: &[String],
) {
    match operation {
        Operation::Assign { value, .. }
        | Operation::AssignField { value, .. }
        | Operation::AssignDeref { value, .. }
        | Operation::Expr(value)
        | Operation::Return(value) => rewrite_expr_paths(value, resolution, module_path),
    }
}

fn rewrite_expr_paths(
    expr: &mut SimpleExpr,
    resolution: &ImportResolution,
    module_path: &[String],
) {
    match expr {
        SimpleExpr::Call { callee, args, .. } => {
            if let Some(resolved) = resolution.resolve_path(module_path, callee) {
                *callee = resolved;
            }
            for arg in args {
                rewrite_expr_paths(arg, resolution, module_path);
            }
        }
        SimpleExpr::MethodCall { receiver, args, .. } => {
            rewrite_expr_paths(receiver, resolution, module_path);
            for arg in args {
                rewrite_expr_paths(arg, resolution, module_path);
            }
        }
        SimpleExpr::Compose(parts) => {
            for part in parts {
                rewrite_expr_paths(part, resolution, module_path);
            }
        }
        SimpleExpr::Field { base, .. } => rewrite_expr_paths(base, resolution, module_path),
        SimpleExpr::Reference { expr, .. } => rewrite_expr_paths(expr, resolution, module_path),
        SimpleExpr::Var(_) | SimpleExpr::Literal { .. } | SimpleExpr::Unknown => {}
    }
}

#[allow(dead_code)]
fn workspace_package_contexts(metadata: &Metadata) -> Result<Vec<PackageContext>> {
    let mut packages = Vec::new();
    for package in metadata.workspace_packages() {
        packages.push(package_context(package, true)?);
    }
    packages.sort_by(|left, right| left.package_name.cmp(&right.package_name));
    Ok(packages)
}

fn package_context(package: &Package, workspace_member: bool) -> Result<PackageContext> {
    let manifest_path =
        fs::canonicalize(package.manifest_path.as_std_path()).with_context(|| {
            format!(
                "failed to resolve package manifest {}",
                package.manifest_path.as_std_path().display()
            )
        })?;
    let root_dir = manifest_path
        .parent()
        .map(Path::to_path_buf)
        .context("package manifest has no parent directory")?;
    let src_dir = root_dir.join("src");
    Ok(PackageContext {
        package_name: package.name.to_string(),
        crate_name: package.name.replace('-', "_"),
        manifest_path: manifest_path.clone(),
        root_dir,
        src_dir,
        module_ref: ModuleRef {
            name: package.name.to_string(),
            version: package.version.to_string(),
            manifest_path: manifest_path.display().to_string(),
            workspace_member,
        },
        workspace_member,
    })
}

pub(crate) fn discover_rust_files(
    package_ctx: &PackageContext,
    include_tests: bool,
) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut visited_dirs = HashSet::new();
    let allowed_root = canonical_path(&package_ctx.root_dir);
    if package_ctx.src_dir.exists() {
        walk_rust_files(
            &package_ctx.src_dir,
            &allowed_root,
            &mut visited_dirs,
            &mut files,
        )?;
    }
    if include_tests {
        let tests_dir = package_ctx.root_dir.join("tests");
        if tests_dir.exists() {
            walk_rust_files(&tests_dir, &allowed_root, &mut visited_dirs, &mut files)?;
        }
    }
    files.sort();
    Ok(files)
}

fn walk_rust_files(
    dir: &Path,
    allowed_root: &Path,
    visited_dirs: &mut HashSet<PathBuf>,
    files: &mut Vec<PathBuf>,
) -> Result<()> {
    let metadata = fs::symlink_metadata(dir)
        .with_context(|| format!("failed to inspect {}", dir.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(());
    }
    let canonical_dir =
        fs::canonicalize(dir).with_context(|| format!("failed to resolve {}", dir.display()))?;
    if !canonical_dir.starts_with(allowed_root) || !visited_dirs.insert(canonical_dir.clone()) {
        return Ok(());
    }
    for entry in fs::read_dir(&canonical_dir)
        .with_context(|| format!("failed to read {}", canonical_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            walk_rust_files(&path, allowed_root, visited_dirs, files)?;
        } else if metadata.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            let canonical_file = fs::canonicalize(&path)
                .with_context(|| format!("failed to resolve {}", path.display()))?;
            if canonical_file.starts_with(allowed_root) {
                files.push(canonical_file);
            }
        }
    }
    Ok(())
}

fn canonical_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Builds the scope table the file analysis resolves macro invocations
/// against, from the pre-pass items discovery collected while it parsed each
/// file. The definitions it needs (rules, scoping, `use` records) are
/// complete before any file is analyzed, because a macro defined in one file
/// is in scope in another. Consumes the plans, taking their pre-passes.
fn build_macro_table(
    metadata: &Metadata,
    debug: bool,
    plans: Vec<PackageAnalysisPlan>,
) -> macro_expand::MacroScopeTable {
    let files: usize = plans.iter().map(|plan| plan.module_tree.files.len()).sum();
    debug_log(debug, format_args!("pass=macro-prepass files={files}"));
    let mut by_crate: HashMap<String, Vec<macro_expand::MacroFilePrepass>> = HashMap::new();
    let mut module_keys: HashMap<String, BTreeSet<String>> = HashMap::new();
    for plan in plans {
        let PackageAnalysisPlan {
            package_ctx,
            module_tree,
            ..
        } = plan;
        for (file, prepass) in module_tree.files.into_iter().zip(module_tree.prepasses) {
            let crate_path = module_tree::crate_path(&package_ctx, &file);
            let mut key = crate_path.clone();
            for segment in &file.module_path {
                key.push_str("::");
                key.push_str(segment);
            }
            module_keys
                .entry(crate_path.clone())
                .or_default()
                .insert(key);
            by_crate.entry(crate_path).or_default().push(prepass);
        }
    }
    let entries: Vec<macro_expand::CratePrepass> = by_crate
        .into_iter()
        .map(|(crate_path, prepasses)| {
            let module_keys = module_keys.remove(&crate_path).unwrap_or_default();
            macro_expand::CratePrepass {
                crate_path,
                prepasses,
                module_keys,
            }
        })
        .collect();
    // Every package in the resolved graph answers by crate name; the
    // analyzed crates are checked first at resolution time, so including
    // their names here costs nothing.
    let dependency_crates: HashSet<String> = metadata
        .packages
        .iter()
        .map(|package| package.name.replace('-', "_"))
        .collect();
    macro_expand::MacroScopeTable::build(entries, dependency_crates)
}

/// Runs the per-file analysis pass and applies the analysis-wide expansion
/// ceiling in path order.
///
/// The workers claim files in path order under an unbounded ledger, so a
/// file's recorded expansion work is what its own file ceiling allows, and
/// they stop claiming once the ledger, which every claimed file charges as it
/// expands, passes [`macro_expand::MAX_ANALYSIS_EXPANSION_WORK`]. The claimed
/// files always form a prefix in path order and their recorded work adds up
/// to the ledger's total, so the file whose running total in path order
/// crosses the ceiling is among them. Everything from that file on is analysed again
/// in a repair pass: the cut file with whatever work is left before the line,
/// its ledger reporting the crossing once at the invocation that crosses it,
/// and the files after it without expansion. Which invocations keep their
/// expansions is therefore a function of the input alone, not of the order
/// the workers finish in.
///
/// A run that stays under the ceiling expands exactly what it would with no
/// analysis-wide ceiling and analyses each file once. A run that crosses it
/// re-analyses the cut file and the files claimed past it, and the work
/// spent past the ceiling is at most one file ceiling per worker, the files
/// in flight when the total crossed it.
fn analyze_files_in_path_order(
    analysis_tasks: &[FileAnalysisTask],
    analysis_root: &Path,
    file_texts: &FileTexts,
    macro_table: &std::sync::Arc<macro_expand::MacroScopeTable>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<AnalyzedFile> {
    let mut tasks: Vec<(String, &FileAnalysisTask)> = analysis_tasks
        .iter()
        .map(|task| (relative_display_path(analysis_root, &task.path), task))
        .collect();
    tasks.sort_by(|left, right| left.0.cmp(&right.0));
    let analyze = |path: &str,
                   task: &FileAnalysisTask,
                   table: &std::sync::Arc<macro_expand::MacroScopeTable>| {
        analyze_file(task, analysis_root, file_texts, table).map_err(|error| {
            // Boxed so the per-file result stays small: a parse failure is
            // the rare path, while every successfully analyzed file would
            // otherwise carry the unused Diagnostic's footprint.
            Box::new(Diagnostic {
                kind: "parse".to_string(),
                message: error.to_string(),
                package_path: Some(task.package_ctx.crate_name.clone()),
                file_path: Some(path.to_string()),
                position: None,
            })
        })
    };
    let work_of = |result: &Result<AnalyzedFile, Box<Diagnostic>>| {
        result
            .as_ref()
            .map(|file| file.macro_expansion_work)
            .unwrap_or(0)
    };
    // The ledger counts the work of files still in flight, so claiming stops
    // as soon as the files already claimed are known to cross the ceiling.
    let mut slots = parallel_map_prefix_until(
        &tasks,
        |(path, task)| analyze(path, task, macro_table),
        || macro_table.ledger().spent() > macro_expand::MAX_ANALYSIS_EXPANSION_WORK,
    );
    let mut cumulative = 0usize;
    let mut cut = None;
    for (index, slot) in slots.iter().enumerate() {
        let Some(result) = slot else {
            break;
        };
        let work = work_of(result);
        if cumulative.saturating_add(work) > macro_expand::MAX_ANALYSIS_EXPANSION_WORK {
            cut = Some((index, cumulative));
            break;
        }
        cumulative += work;
    }
    if let Some((cut_index, before_cut)) = cut {
        let mut cut_table = (**macro_table).clone();
        cut_table.replace_ledger(macro_expand::WorkLedger::pre_charged(before_cut));
        let mut closed_table = (**macro_table).clone();
        closed_table.replace_ledger(macro_expand::WorkLedger::closed());
        let cut_table = std::sync::Arc::new(cut_table);
        let closed_table = std::sync::Arc::new(closed_table);
        // The texts discovery kept were taken by the first pass where it ran,
        // so the repair re-reads the files it re-analyses.
        let repaired = stats::time_phase("expansion_repair", || {
            parallel_map_prefix_until(
                &tasks[cut_index..],
                |(path, task)| {
                    let table = if std::ptr::eq(*task, tasks[cut_index].1) {
                        &cut_table
                    } else {
                        &closed_table
                    };
                    analyze(path, task, table)
                },
                || false,
            )
        });
        for (offset, result) in repaired.into_iter().enumerate() {
            slots[cut_index + offset] = result;
        }
    }
    let mut parsed = Vec::with_capacity(slots.len());
    for result in slots.into_iter().flatten() {
        match result {
            Ok(file) => parsed.push(file),
            Err(diagnostic) => diagnostics.push(*diagnostic),
        }
    }
    parsed.sort_by(|left, right| left.file.path.cmp(&right.file.path));
    parsed
}

/// Analyzes one file from the text discovery read, parsing it here so the
/// file is parsed at most twice: once during discovery, once below.
fn analyze_file(
    task: &FileAnalysisTask,
    root: &Path,
    texts: &FileTexts,
    macro_table: &std::sync::Arc<macro_expand::MacroScopeTable>,
) -> Result<AnalyzedFile> {
    let FileAnalysisTask {
        package_ctx,
        evaluator,
        path: file_path,
        module_path,
        crate_path,
        collect_bodies,
        source_slot,
    } = task;
    EXPANDED_VALUES.with(|values| values.borrow_mut().clear());
    EXPANSION_SEQUENCE.with(|sequence| sequence.set(0));
    // Discovery read the file once and left the text here; only a file it
    // could not read is read again, so the failure is reported as before.
    let source = match texts.take(*source_slot) {
        Some(source) => source,
        None => {
            stats::FileWorkPhase::Analysis.count_read();
            fs::read_to_string(file_path)
                .with_context(|| format!("failed to read {}", file_path.display()))?
        }
    };
    let syntax = syn::parse_file(&source)
        .with_context(|| format!("failed to parse {}", file_path.display()))?;
    stats::FileWorkPhase::Analysis.count_parsed();
    let relative_file_path = relative_display_path(root, file_path);
    let file_ctx = FileContext {
        package_name: package_ctx.package_name.clone(),
        package_path: package_ctx.crate_name.clone(),
        crate_path: crate_path.to_string(),
        relative_file_path: relative_file_path.clone(),
        module_path: module_path.clone(),
    };

    let mut collector = SourceCollector::new(
        file_ctx.clone(),
        evaluator.clone(),
        *collect_bodies,
        macro_table.clone(),
    );
    // The task's cfg environment is shared across the package's files, so the
    // collector holds a handle rather than a copy.
    collector.visit_file(&syntax);

    // The per-file `imports`/`declarations`/`usages`/`security_signals` are
    // deliberately left empty: the canonical copies are the flattened top-level
    // report collections (each item carries its `file_path`), and the report
    // finalizer clears these anyway. Populating them held a second copy of all
    // per-file evidence for the whole run. The compiler backend still fills them
    // on its own path, which merges into the same top-level arrays.
    let file = FileEvidence {
        path: relative_file_path,
        package_name: file_ctx.package_name.clone(),
        package_path: file_ctx.package_path.clone(),
        purl: String::new(),
        imports: Vec::new(),
        declarations: Vec::new(),
        usages: Vec::new(),
        security_signals: Vec::new(),
        crypto: optional_crypto_evidence(&collector.crypto),
    };

    Ok(AnalyzedFile {
        file,
        declarations: collector.declarations,
        usages: collector.usages,
        imports: collector.imports,
        security_signals: collector.security_signals,
        functions: collector.functions,
        trait_impl_records: collector.trait_impl_records,
        trait_def_records: collector.trait_def_records,
        module_path: module_path.to_vec(),
        crate_path: crate_path.to_string(),
        use_records: collector.use_records,
        field_types: collector.field_types,
        field_element_types: collector.field_element_types,
        unanalyzed_macros: collector.unanalyzed_macros,
        macro_diagnostics: collector.macro_diagnostics,
        hygiene_renamed: collector.hygiene_renamed,
        macro_expansion_work: collector.file_work,
        static_initializers: collector.static_initializers,
    })
}

pub(crate) fn module_path_for_file(package_ctx: &PackageContext, file_path: &Path) -> Vec<String> {
    let relative = file_path
        .strip_prefix(&package_ctx.root_dir)
        .unwrap_or(file_path)
        .to_string_lossy()
        .replace('\\', "/");
    let mut segments = Vec::new();
    for segment in relative.split('/') {
        if segment == "src" || segment.is_empty() {
            continue;
        }
        if let Some(stem) = segment.strip_suffix(".rs") {
            if stem == "lib" || stem == "main" || stem == "mod" {
                continue;
            }
            segments.push(stem.to_string());
        } else {
            segments.push(segment.to_string());
        }
    }
    segments
}

struct SourceCollector {
    file_ctx: FileContext,
    imports: Vec<ImportUsage>,
    declarations: Vec<Declaration>,
    usages: Vec<LibraryUsage>,
    security_signals: Vec<SecuritySignal>,
    crypto: CryptoEvidence,
    functions: Vec<FunctionRecord>,
    current_function: Option<FunctionFrame>,
    trait_impl_records: Vec<TraitImplRecord>,
    trait_def_records: Vec<TraitDefRecord>,
    /// `"<TypeToken>::<field>" -> <TypeToken of the field>`, so a receiver
    /// written `self.sink` can be typed once `self`'s type is known.
    field_types: HashMap<String, String>,
    /// Element type of each container-typed struct field, keyed like
    /// [`SourceCollector::field_types`].
    field_element_types: HashMap<String, String>,
    /// Type names declared in this file (`struct`/`enum`/`union`/`trait`/
    /// `type`), keyed by module path and name (see [`module_item_key`]),
    /// which is how an impl's self type is told apart from an imported one.
    local_type_names: HashSet<String>,
    /// Macro invocations whose token stream could not be recovered as Rust, so
    /// the gap is reported instead of silently swallowed.
    unanalyzed_macros: BTreeSet<String>,
    macro_diagnostics: Vec<Diagnostic>,
    hygiene_renamed: bool,
    static_initializers: Vec<StaticInitializer>,
    /// Whether to record function bodies (operations and direct calls).
    ///
    /// Off for a dependency at the lighter tier: its declarations, imports,
    /// impls, and usage evidence are cheap and useful, while its bodies are the
    /// bulk of the memory and are only needed for taint to flow *through* the
    /// dependency.
    collect_bodies: bool,
    /// Every `use` in the file, kept for package-wide import resolution.
    use_records: Vec<UseRecord>,
    evaluator: std::sync::Arc<CfgEvaluator>,
    /// Trait being implemented by the enclosing `impl` block, if any. Part of a
    /// method's identity: `impl Section for T` and `impl ComponentSection for T`
    /// can both define `fn id(&self) -> u8`, identical in name and signature.
    current_impl_trait: Option<String>,
    /// The `#[cfg(...)]` gates of the enclosing items, innermost last. Only
    /// enabled items are visited, so this describes evidence that is real but
    /// conditional.
    cfg_gates: Vec<String>,
    /// Workspace macro definitions and their scoping, collected by the
    /// pre-pass before this collector runs.
    macro_table: std::sync::Arc<macro_expand::MacroScopeTable>,
    /// One frame per macro expansion being visited, innermost last.
    expansion_stack: Vec<ExpansionFrame>,
    /// Source of the per-invocation suffix that keeps transcriber-literal
    /// bindings apart across two invocations of the same macro.
    expansion_counter: usize,
    /// Tokens produced so far by the outermost expansion being visited and
    /// everything nested in it, against `MAX_EXPANSION_TOKENS`.
    expansion_tokens: usize,
    /// Expansion work (tokens produced plus a tenth of the matcher steps)
    /// spent in this file.
    file_work: usize,
    /// Expansions made ahead of the walk, to give an expression-position
    /// invocation a value; the walk takes them instead of expanding again.
    expansion_cache: HashMap<(usize, usize, usize, u64), (macro_expand::Expansion, usize)>,
}

/// An expansion being visited: what to stamp on the evidence it produces.
#[derive(Debug, Clone)]
struct ExpansionFrame {
    expanded_from: rusi_schema::ExpandedFrom,
    /// The invocation site, which stays the position of everything the
    /// expansion produces (transcribed tokens carry no real positions).
    position: Position,
    /// The raw start of the outermost hand-written invocation, which macro
    /// paths inside the expansion resolve against.
    site: macro_expand::Pos,
    /// Per-file sequence number of this expansion. Transcribed tokens get
    /// their line and column from the transcriber text, so two invocations
    /// of one macro repeat them; this number keeps their evidence ids and
    /// closure names apart.
    sequence: usize,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct TraitImplRecord {
    trait_name: String,
    impl_type: String,
    method_ids: Vec<String>,
    method_names: Vec<String>,
    /// True for a blanket impl (`impl<T: Read> MyExt for T`), where the self
    /// type is one of the impl's own generic parameters.
    ///
    /// Such a method applies to *any* receiver type, including types from
    /// other crates, so it cannot be matched by comparing the receiver's type
    /// against the impl's self type.
    is_blanket: bool,
    /// The trait's generic arguments as written (`ApiCtx` of
    /// `ToJson<ApiCtx>`), whitespace-normalized. Two impls of one trait for
    /// one type under different context arguments are different impls, so
    /// the arguments are part of what tells them apart.
    trait_args: Vec<String>,
    /// The impl's own generic type parameters.
    impl_generic_params: Vec<String>,
    /// The self type qualified to the crate that owns it (`fakeuuid::Uuid`),
    /// which is what a qualified call or a receiver type is matched against.
    impl_type_qualified: String,
}

/// A trait *definition*, kept only for what object safety says about dispatch.
///
/// A trait that is not object safe cannot appear behind `dyn` in a program
/// that compiles: a `-> Self` return has a size the caller could not know, a
/// generic method would need infinitely many vtable entries, and by-value
/// `self` cannot be dispatched through a pointer. So when a receiver reduces
/// to such a trait's name, dispatching to the trait's impls would assert calls
/// the program cannot make.
///
/// The reader is a syntactic approximation of rustc's dyn-compatibility rules,
/// and it is deliberately biased to under-report: a missed violation costs a
/// few over-approximating edges, while a false one *deletes* real edges and
/// tells a reviewer their code is wrong. `Self::Assoc` returns and types whose
/// names merely contain `Self` are the two shapes that bias exists for — see
/// [`returns_self_type`].
#[derive(Debug, Clone)]
struct TraitDefRecord {
    name: String,
    /// Why the trait is *clearly* not object safe, one entry per violating
    /// method. Empty for an object-safe trait. Deliberately conservative:
    /// only unambiguous violations are reported, and a `where Self: Sized`
    /// bound excuses its method (such methods are simply excluded from the
    /// vtable).
    non_object_safety_reasons: Vec<String>,
}

/// Reads a trait definition and reports why it is clearly not object safe.
///
/// A method is exempt when it carries `where Self: Sized`; rustc excludes such
/// methods from the vtable, so they say nothing about object safety. Lifetime
/// generics are fine; only type and const parameters are violations.
fn non_object_safety_reasons(trait_item: &syn::ItemTrait) -> Vec<String> {
    let mut reasons = Vec::new();
    if supertrait_requires_sized(trait_item) {
        reasons.push("the trait declares `Self: Sized`".to_string());
    }
    for item in &trait_item.items {
        let syn::TraitItem::Fn(method) = item else {
            continue;
        };
        let name = method.sig.ident.to_string();
        if where_clause_requires_sized(&method.sig.generics.where_clause) {
            continue;
        }
        if method.sig.generics.params.iter().any(|param| {
            matches!(
                param,
                syn::GenericParam::Type(_) | syn::GenericParam::Const(_)
            )
        }) {
            reasons.push(format!(
                "method `{name}` has generic type or const parameters"
            ));
        }
        if receiver_takes_self_by_value(&method.sig) {
            reasons.push(format!("method `{name}` takes `self` by value"));
        }
        if let syn::ReturnType::Type(_, output) = &method.sig.output
            && returns_self_type(&output.to_token_stream().to_string())
        {
            reasons.push(format!("method `{name}` returns `Self`"));
        }
    }
    reasons
}

/// Whether a return type as written names `Self` *as a type*.
///
/// Two shapes must not read as `Self`, and a substring test gets both wrong:
///
/// - `Self::Item`. An associated-item path is not the `Self` type, and a
///   method returning one stays dispatchable — `Iterator::next` returns
///   `Option<Self::Item>` and `dyn Iterator<Item = u32>` is the canonical
///   trait object. Reading this as a violation gates a legal trait out of
///   dispatch.
/// - A type whose *name* merely contains `Self`, such as `MySelfish`.
///
/// So the test is token-wise: a `Self` token that is not followed by `::`.
/// `-> Self`, `-> Box<Self>` and `-> Vec<Self>` are all violations, because
/// each needs the concrete size the caller does not have.
fn returns_self_type(output_tokens: &str) -> bool {
    let tokens: Vec<&str> = output_tokens.split_whitespace().collect();
    tokens
        .iter()
        .enumerate()
        .any(|(index, token)| *token == "Self" && tokens.get(index + 1).copied() != Some("::"))
}

fn supertrait_requires_sized(trait_item: &syn::ItemTrait) -> bool {
    trait_item.supertraits.iter().any(|bound| {
        matches!(bound, syn::TypeParamBound::Trait(path_bound)
            if path_bound.path.get_ident().map(|ident| ident == "Sized").unwrap_or(false))
    })
}

fn where_clause_requires_sized(where_clause: &Option<syn::WhereClause>) -> bool {
    where_clause
        .as_ref()
        .map(|clause| {
            clause.predicates.iter().any(|predicate| {
                let syn::WherePredicate::Type(predicate_type) = predicate else {
                    return false;
                };
                predicate_type.bounded_ty.to_token_stream().to_string() == "Self"
                    && predicate_type.bounds.iter().any(|bound| {
                        matches!(bound, syn::TypeParamBound::Trait(path_bound)
                            if path_bound.path.get_ident().map(|ident| ident == "Sized").unwrap_or(false))
                    })
            })
        })
        .unwrap_or(false)
}

fn receiver_takes_self_by_value(sig: &syn::Signature) -> bool {
    match sig.inputs.first() {
        Some(syn::FnArg::Receiver(receiver)) => matches!(receiver.kind, syn::ReceiverKind::Value),
        // `self: Self` written as a typed argument.
        Some(syn::FnArg::Typed(argument)) => {
            argument.pat.to_token_stream().to_string() == "self"
                && argument.ty.to_token_stream().to_string() == "Self"
        }
        _ => false,
    }
}

/// True when the token-stream text of a type uses `dyn`: the type (or the
/// object one of its wrappers peels down to) is a trait object.
///
/// `Box<dyn Error + Send>` renders as `Box < dyn Error + Send >`, so a
/// whitespace-delimited `dyn` token is the test. An `impl Trait` parameter
/// reduces to the same trait name under [`bare_type_token`] but dispatches
/// statically, so it must not read as a trait object — and it does not: its
/// text has no `dyn`.
fn type_text_is_trait_object(type_text: &str) -> bool {
    type_text.split_whitespace().any(|token| token == "dyn")
}

/// Function parameters and annotated `let` bindings whose written type is a
/// trait object, by binding name.
///
/// This is the dyn-ness evidence the resolver cannot recover later: bindings
/// store reduced type tokens, and `dyn Store` and `impl Store` reduce to the
/// same `Store`, while only the former dispatches through a vtable.
fn trait_object_binding_names(function: &FunctionRecord) -> HashSet<String> {
    trait_object_binding_types(function).into_keys().collect()
}

/// Each binding whose written type is a trait object, with the type as
/// written (`j: &dyn ToJson<ApiCtx>` binds `j` to `&dyn ToJson<ApiCtx>`).
/// The written arguments are what disambiguates the impls of the trait: the
/// reduced token alone has already lost them.
fn trait_object_binding_types(function: &FunctionRecord) -> HashMap<String, String> {
    let mut texts = HashMap::new();
    for (name, type_text) in function
        .params
        .iter()
        .zip(function.param_types.iter())
        .filter(|(_, type_text)| type_text_is_trait_object(type_text))
    {
        if !name.is_empty() {
            texts.insert(name.clone(), type_text.clone());
        }
    }
    for (name, type_text) in &function.declared_type_texts {
        if type_text_is_trait_object(type_text) {
            texts.insert(name.clone(), type_text.clone());
        }
    }
    texts
}

/// The principal trait a written trait-object type names, with its generic
/// arguments as written: `&dyn ToJson<ApiCtx>` gives `ToJson` and
/// `[ApiCtx]`.
fn written_trait_object_type(type_text: &str) -> Option<(String, Vec<String>)> {
    let unref = type_text.trim_start_matches('&').trim();
    let body = unref.strip_prefix("dyn ")?.trim_start();
    let head_end = body.find('<').unwrap_or(body.len());
    let trait_name = last_segment(body[..head_end].trim());
    if trait_name.is_empty() {
        return None;
    }
    let arguments = if head_end < body.len() {
        trait_argument_texts(body)
    } else {
        Vec::new()
    };
    Some((trait_name.to_string(), arguments))
}

#[derive(Debug, Clone)]
struct FunctionFrame {
    declaration_id: String,
    operations: Vec<Operation>,
    direct_calls: Vec<SimplifiedCall>,
    // Carried on the frame for future use; the emitted record derives these
    // separately, so they are not read back off the frame yet.
    #[allow(dead_code)]
    receiver_type: Option<String>,
    /// Loop regions closed so far in this frame.
    loop_regions: Vec<LoopRegion>,
    /// Where each loop still being walked started, innermost last.
    open_loops: Vec<usize>,
    /// Channel transmitter/receiver pairs declared inside this frame.
    /// Populated by visit_stmt when it sees `let (tx, rx) = ... channel()`.
    channel_pairs: Vec<(String, String)>,
    /// Types written explicitly on `let` bindings in this frame.
    declared_types: BTreeMap<String, String>,
    /// The type text as written for each annotated `let` binding, alongside
    /// [`FunctionFrame::declared_types`]' reduced tokens. `dyn Store` and
    /// `impl Store` reduce to the same token; only the written text says which
    /// one it was.
    declared_type_texts: BTreeMap<String, String>,
    /// Element type of each binding whose written type is a container
    /// (`Vec<Box<dyn Store>>` → `Store`), from the same annotations.
    declared_element_types: BTreeMap<String, String>,
    /// `(loop variable, iterable receiver path)` pairs from `for` loops in this
    /// frame, so the loop variable can be typed as the iterable's element.
    loop_iterables: Vec<(String, String)>,
    /// Whether body detail is kept. A dependency at the lighter tier is still
    /// walked — its imports, usages, crypto, and signals are cheap and useful,
    /// but the per-statement trees, which are the bulk of the memory, are not
    /// retained.
    collect_bodies: bool,
    /// Closures bound to a local of this frame (`let f = |u| ..`), in binding
    /// order. Calls through the binding are rewritten to the closure's own
    /// record when the frame finishes (see [`FunctionFrame::apply_bound_closures`]).
    bound_closures: Vec<BoundClosure>,
}

/// A closure bound to a local, and where in its frame the binding took effect.
#[derive(Debug, Clone)]
struct BoundClosure {
    /// The local the closure is bound to, which is what call sites name.
    binding: String,
    /// The closure record's qualified name, which the call graph and the
    /// summaries resolve.
    callee: String,
    /// Variables the closure body reads from its enclosing function. They are
    /// appended to the closure's parameters and to every call through the
    /// binding, so a captured value's taint rides the ordinary argument path.
    captures: Vec<String>,
    /// Index of the first frame operation recorded after the binding: earlier
    /// operations name whatever the identifier meant before it.
    first_operation: usize,
    /// Same, for the frame's call records.
    first_call: usize,
}

impl FunctionFrame {
    /// Rewrites calls through a closure binding to the closure record itself.
    ///
    /// Scoped to this frame and to the operations after the binding: a local
    /// name is not a crate-wide symbol, so resolving `f(x)` through a global
    /// alias would bind every same-named call in the crate to this closure.
    fn apply_bound_closures(&mut self) {
        if self.bound_closures.is_empty() {
            return;
        }
        let bound = std::mem::take(&mut self.bound_closures);
        for (index, operation) in self.operations.iter_mut().enumerate() {
            rewrite_bound_closure_operation(operation, &|name| {
                bound_closure_in_effect(&bound, name, index, |closure| closure.first_operation)
                    .cloned()
            });
        }
        for (index, call) in self.direct_calls.iter_mut().enumerate() {
            if call.receiver_text.is_none()
                && let Some(closure) =
                    bound_closure_in_effect(&bound, &call.callee_text, index, |closure| {
                        closure.first_call
                    })
            {
                call.callee_text = closure.callee.clone();
            }
        }
        self.bound_closures = bound;
    }

    fn record_operation(&mut self, operation: Operation) {
        if self.collect_bodies {
            self.operations.push(operation);
        }
    }

    fn open_loop(&mut self) {
        if self.collect_bodies {
            self.open_loops.push(self.operations.len());
        }
    }

    fn close_loop(&mut self) {
        if let Some(start) = self.open_loops.pop() {
            let end = self.operations.len();
            if end > start {
                self.loop_regions.push(LoopRegion { start, end });
            }
        }
    }

    fn record_call(&mut self, call: SimplifiedCall) {
        if self.collect_bodies {
            self.direct_calls.push(call);
        }
    }

    fn record_channel_pair(&mut self, pair: (String, String)) {
        if self.collect_bodies {
            self.channel_pairs.push(pair);
        }
    }
}

impl SourceCollector {
    /// Emits the trusted-proxy-config signal when an expression's text uses
    /// axum-client-ip's `ClientIpSource`: the enum the crate's README passes
    /// into `Router::layer` to choose which header the `ClientIp` extractor
    /// reads. The variant names the header family, and `ConnectInfo` is the
    /// socket address rather than a header, so it turns the signal off rather
    /// than naming one. The signal records that the application resolves the
    /// client IP from a header the client could have sent; whether the proxy
    /// in front actually passes such headers through is a deployment fact a
    /// source scan cannot see.
    fn trusted_proxy_signal_for_receiver(&mut self, receiver_text: &str, span: Span) {
        let normalized = receiver_text.replace(' ', "");
        // The name must start a path segment, so an application type such as
        // `MyClientIpSource` is not taken for the crate's enum.
        let Some(position) = normalized
            .match_indices("ClientIpSource")
            .find_map(|(at, _)| (at == 0 || normalized[..at].ends_with("::")).then_some(at))
        else {
            return;
        };
        let variant = normalized[position + "ClientIpSource".len()..]
            .split("::")
            .find(|segment| !segment.is_empty())
            .unwrap_or("")
            .trim_matches(|c: char| !c.is_ascii_alphanumeric())
            .to_string();
        if variant.is_empty() || variant == "ConnectInfo" {
            return;
        }
        let headers = match variant.as_str() {
            "RightmostForwarded" | "Forwarded" => "forwarded",
            "RightmostXForwardedFor" | "XForwardedFor" | "XRealIp" => "x-forwarded",
            _ => "",
        };
        let mut properties = IndexMap::new();
        properties.insert("framework".to_string(), "axum-client-ip".to_string());
        if !headers.is_empty() {
            properties.insert("headers".to_string(), headers.to_string());
        }
        self.security_signals.push(SecuritySignal {
            id: stable_id(
                "signal",
                &[
                    &self.file_ctx.relative_file_path,
                    "trusted-proxy-config",
                    &self.evidence_span_key(span),
                ],
            ),
            category: "trusted-proxy-config".to_string(),
            severity: "low".to_string(),
            confidence: "high".to_string(),
            description: format!(
                "client IP resolved from a forwarded header via ClientIpSource::{variant}"
            ),
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            file_path: self.file_ctx.relative_file_path.clone(),
            position: self.evidence_position(span),
            cfg_gate: self.current_cfg_gate(),
            properties,
            expanded_from: self.current_expanded_from(),
        });
    }

    /// Starts a loop region in the current function's frame.
    fn open_loop(&mut self) {
        if let Some(frame) = self.current_function.as_mut() {
            frame.open_loop();
        }
    }

    /// Ends the innermost open loop region in the current function's frame.
    fn close_loop(&mut self) {
        if let Some(frame) = self.current_function.as_mut() {
            frame.close_loop();
        }
    }

    /// Everything a `for` loop records, walked inside its loop region.
    fn visit_for_loop_parts<'ast>(&mut self, node: &'ast syn::ExprForLoop)
    where
        Self: Visit<'ast>,
    {
        // Record (loop variable, iterable) so typing can bind the variable to
        // the iterable's element type: `for s in &shapes` over a
        // `Vec<Box<dyn Store>>` makes `s` a `Store` receiver. Only the last
        // binding-level variable is kept for tuple patterns — a map yields its
        // values, which are the dispatching half.
        if let Some(frame) = self.current_function.as_mut() {
            // Every loop variable is bound from the iterable each iteration;
            // recording the assignment carries the iterable's taint to it
            // (`for a in env::args()` yields a tainted `a`, a call iterable
            // included, and `for (k, v) in env::vars()` taints both halves).
            let iterable_value = simple_expr(&node.expr);
            let dispatching = loop_pattern_ident(&node.pat);
            for name in pattern_bindings(&node.pat) {
                // Only the dispatching name keeps the plain record typing
                // reads; the others carry the data alone.
                let value = if dispatching.as_ref() == Some(&name) {
                    iterable_value.clone()
                } else {
                    destructured_value(iterable_value.clone())
                };
                frame.record_operation(Operation::Assign {
                    target: name,
                    value,
                });
            }
            // Typing binds only the dispatching half: a map/tuple pattern's
            // last name, the values.
            if let Some(var) = dispatching
                && let Some(iterable) = for_loop_iterable_path(&node.expr)
            {
                frame.loop_iterables.push((var, iterable));
            }
        }
        syn::visit::visit_expr_for_loop(self, node);
    }

    fn new(
        file_ctx: FileContext,
        evaluator: std::sync::Arc<CfgEvaluator>,
        collect_bodies: bool,
        macro_table: std::sync::Arc<macro_expand::MacroScopeTable>,
    ) -> Self {
        Self {
            file_ctx,
            collect_bodies,
            use_records: Vec::new(),
            evaluator,
            current_impl_trait: None,
            cfg_gates: Vec::new(),
            imports: Vec::new(),
            declarations: Vec::new(),
            usages: Vec::new(),
            security_signals: Vec::new(),
            crypto: CryptoEvidence::default(),
            functions: Vec::new(),
            current_function: None,
            trait_impl_records: Vec::new(),
            trait_def_records: Vec::new(),
            field_types: HashMap::new(),
            field_element_types: HashMap::new(),
            local_type_names: HashSet::new(),
            unanalyzed_macros: BTreeSet::new(),
            macro_diagnostics: Vec::new(),
            hygiene_renamed: false,
            static_initializers: Vec::new(),
            macro_table,
            expansion_stack: Vec::new(),
            expansion_counter: 0,
            expansion_tokens: 0,
            file_work: 0,
            expansion_cache: HashMap::new(),
        }
    }

    /// Moves the evidence of a function that an expansion produced to the
    /// invocation site. The tokens of an expansion carry positions from the
    /// transcriber text, which every invocation of one macro repeats and which
    /// lie in no real file, so no operation or call keeps them.
    fn stamp_expansion(&self, frame: &mut FunctionFrame) {
        let Some(expansion) = self.current_expansion() else {
            return;
        };
        for call in &mut frame.direct_calls {
            call.position = expansion.position.clone();
            if call.expanded_from.is_none() {
                call.expanded_from = Some(expansion.expanded_from.clone());
            }
        }
        for operation in &mut frame.operations {
            override_operation_position(operation, &expansion.position);
        }
    }

    /// The innermost expansion being visited, if any.
    fn current_expansion(&self) -> Option<&ExpansionFrame> {
        self.expansion_stack.last()
    }

    /// What `expanded_from` evidence from this position carries. Absent for
    /// hand-written code.
    fn current_expanded_from(&self) -> Option<rusi_schema::ExpandedFrom> {
        self.current_expansion()
            .map(|frame| frame.expanded_from.clone())
    }

    /// The position evidence from this position carries: the innermost
    /// expansion's invocation site, or the token's own span.
    fn evidence_position(&self, span: Span) -> Position {
        match self.current_expansion() {
            Some(frame) => frame.position.clone(),
            None => position_from_span(&self.file_ctx.relative_file_path, span),
        }
    }

    /// The identity key for evidence at this position. Inside an expansion
    /// it combines the invocation site, the expansion's sequence number and
    /// the token's own span, so two calls of one name inside one expansion,
    /// and the same transcriber token in two invocations, stay distinct.
    fn evidence_span_key(&self, span: Span) -> String {
        match self.current_expansion() {
            Some(frame) => format!(
                "{}:{}#{}:{}",
                frame.position.line,
                frame.position.column,
                frame.sequence,
                span_key(span)
            ),
            None => span_key(span),
        }
    }

    /// An impl's self type qualified to the crate and module that own it,
    /// which is how rustc names the impl: a type this module imports (`Uuid`
    /// under `use fakeuuid::Uuid`) is `fakeuuid::Uuid`, a type declared in
    /// this module is `app::model::Err`, a `crate::`, `self::` or `super::`
    /// path is made absolute, and anything else (a primitive, a prelude
    /// type) stays as written. Generic arguments are carried along untouched.
    fn qualified_self_type(&self, self_type: &str) -> String {
        let head_end = self_type.find('<').unwrap_or(self_type.len());
        let (head, rest) = self_type.split_at(head_end);
        let module_path = &self.file_ctx.module_path;
        let crate_path = &self.file_ctx.crate_path;
        if head.contains("::") {
            return format!(
                "{}{}",
                absolute_item_path(head, module_path, crate_path),
                rest
            );
        }
        for record in self.use_records.iter().rev() {
            let binding = record.alias.as_deref().unwrap_or_else(|| {
                record
                    .path
                    .rsplit("::")
                    .next()
                    .unwrap_or(record.path.as_str())
            });
            if binding == head && &record.module_path == module_path {
                return format!(
                    "{}{}",
                    absolute_item_path(&record.path, &record.module_path, crate_path),
                    rest
                );
            }
        }
        if self
            .local_type_names
            .contains(&module_item_key(module_path, head))
        {
            return format!("{}{}", self.module_qualified(head), rest);
        }
        self_type.to_string()
    }

    /// `name` qualified with this file's crate and current module path.
    fn module_qualified(&self, name: &str) -> String {
        let mut segments = vec![self.file_ctx.crate_path.clone()];
        segments.extend(self.file_ctx.module_path.iter().cloned());
        segments.push(name.to_string());
        segments.join("::")
    }

    /// Records the type names an item list declares, under the current
    /// module path, before any of the items is visited, so an impl written
    /// above its type's declaration still finds it.
    fn record_local_type_names(&mut self, items: &[Item]) {
        for item in items {
            let ident = match item {
                Item::Struct(item) => &item.ident,
                Item::Enum(item) => &item.ident,
                Item::Union(item) => &item.ident,
                Item::Trait(item) => &item.ident,
                Item::Type(item) => &item.ident,
                _ => continue,
            };
            self.local_type_names.insert(module_item_key(
                &self.file_ctx.module_path,
                &ident.to_string(),
            ));
        }
    }

    /// The symbol name of a closure, unique within the module even when the
    /// closure comes from a transcriber that several invocations share.
    fn closure_name(&self, span: Span) -> String {
        let name = closure_symbol_name(span);
        match self.current_expansion() {
            Some(frame) => format!(
                "{name}_in_{}_{}_{}",
                frame.position.line, frame.position.column, frame.sequence
            ),
            None => name,
        }
    }

    fn push_declaration(
        &mut self,
        name: &str,
        kind: &str,
        signature: String,
        receiver: Option<String>,
        span: Span,
    ) -> Declaration {
        let qualified_name = qualify_name(&self.file_ctx, receiver.as_deref(), name);
        self.push_named_declaration(name, kind, signature, receiver, span, qualified_name)
    }

    /// Pushes a declaration whose qualified name is already decided, which
    /// is how a trait impl's methods are named after the impl block
    /// (`app::<impl ToJson<ApiCtx> for uuid::Uuid>::to_json`), rustc's
    /// spelling, so the two backends join on the name.
    fn push_named_declaration(
        &mut self,
        name: &str,
        kind: &str,
        signature: String,
        receiver: Option<String>,
        span: Span,
        qualified_name: String,
    ) -> Declaration {
        let declaration = Declaration {
            // The signature is part of the identity: two trait impls for the
            // same type produce the same qualified name (`impl From<A> for
            // String` and `impl From<B> for String` are both `String::from`),
            // and without it they collapse onto one id.
            id: stable_id(
                "decl",
                &[
                    &self.file_ctx.package_path,
                    &qualified_name,
                    // The signature and the implemented trait complete the
                    // identity: two trait impls for one type can share both the
                    // qualified name (`impl From<A>/<B> for String` are both
                    // `String::from`) and, for a trait with a fixed method
                    // shape, the signature too.
                    &signature,
                    self.current_impl_trait.as_deref().unwrap_or_default(),
                ],
            ),
            name: name.to_string(),
            canonical_name: rusi_schema::canonical_name(&qualified_name),
            qualified_name,
            kind: kind.to_string(),
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            file_path: self.file_ctx.relative_file_path.clone(),
            signature,
            receiver,
            position: self.evidence_position(span),
            cfg_gate: self.current_cfg_gate(),
            expanded_from: self.current_expanded_from(),
        };
        self.declarations.push(declaration.clone());
        declaration
    }

    /// Recovers the Rust inside a macro invocation and visits it.
    ///
    /// A workspace `macro_rules!` invocation whose path the pre-pass table
    /// resolves is expanded first: rules are matched in order, the first
    /// match is transcribed, and the result is parsed and walked, so
    /// declarations, calls, and flows inside the macro come out as if
    /// written by hand, stamped with `expanded_from` and positioned at the
    /// invocation site. A dependency macro invocation becomes a
    /// `macro-call` usage and a `macro` call-graph edge; a `serde_json::json!`
    /// body additionally has its value expressions walked, because a
    /// tainted value reaching one must keep its flow.
    ///
    /// Everything else keeps the conservative recovery this method has always
    /// had, which is what makes the calls inside `write!`, `println!`,
    /// `assert!`, `vec![]`, and `lazy_static!` visible at all:
    ///
    /// * `macro_rules!` definitions are skipped, and now emit a `macro`
    ///   declaration instead. A definition body is a matcher and a
    ///   transcriber, not code that runs at that location.
    /// * Anything that does not parse is recorded in `unanalyzed_macros`
    ///   rather than guessed at, so the blind spot is reported.
    fn visit_macro_body(&mut self, mac: &syn::Macro) {
        let path = path_to_string(&mac.path);
        // A `macro_rules!` body is a template, not code in this position;
        // item-position definitions were declared by `visit_item_macro`.
        if path == "macro_rules" {
            return;
        }
        // A `write!`/`writeln!` in statement position, or under a chained
        // method (`write!(f, ..).unwrap()`), reaches the sink matcher only
        // if the macro itself is recorded as an operation — the statement
        // visitor's `simple_expr` never sees it in those positions. The
        // arguments are still visited below for nested usages.
        if let Some(expr) = write_macro_simple_expr(&path, &mac.tokens, mac.path.span())
            && let Some(frame) = self.current_function.as_mut()
        {
            frame.record_operation(Operation::Expr(expr));
        }
        let tokens = mac.tokens.clone();
        // Resolution comes before the empty-body check: `m!()` can expand to
        // items, and a dependency macro called with no arguments is still a
        // call into that crate.
        let site = self.invocation_site(mac);
        let mut explained = false;
        match self.macro_table.resolve_invocation(
            &self.file_ctx.crate_path,
            &self.file_ctx.module_path,
            &self.file_ctx.relative_file_path,
            site,
            &path,
            &self.use_records,
        ) {
            macro_expand::InvocationTarget::Workspace { reference } => {
                if let Some(definition) = self.macro_table.definition(&reference).cloned() {
                    if self.expand_workspace_macro(mac, &definition, &reference) {
                        return;
                    }
                    // Refused: the reason is a diagnostic, or was already
                    // given for an earlier invocation under the same limit.
                    explained = true;
                }
            }
            macro_expand::InvocationTarget::Dependency { path, .. } => {
                self.record_dependency_macro_call(&path, mac);
                if path == "serde_json::json" && self.visit_json_macro_body(&tokens) {
                    return;
                }
            }
            macro_expand::InvocationTarget::Ambiguous { candidates } => {
                self.record_ambiguous_macro_call(mac, &path, &candidates);
            }
            macro_expand::InvocationTarget::Std | macro_expand::InvocationTarget::Unresolved => {}
        }
        // An expansion that was refused has said why (once per cause). The
        // generic "bodies were not analyzed" note for the same invocation
        // would repeat it, and contradict it for a cause such as a limit, so
        // it is left out.
        if tokens.is_empty() {
            return;
        }

        // Comma-separated expressions: the shape of `write!`, `println!`,
        // `assert_eq!`, and most argument-taking macros.
        if let Ok(arguments) =
            Punctuated::<Expr, Token![,]>::parse_terminated.parse2(tokens.clone())
        {
            for argument in &arguments {
                syn::visit::visit_expr(self, argument);
            }
            return;
        }
        // A single expression: `assert!(cond)` with a comma inside a call, and
        // similar.
        if let Ok(expression) = syn::parse2::<Expr>(tokens.clone()) {
            syn::visit::visit_expr(self, &expression);
            return;
        }
        // Statements: a block-bodied macro such as `lazy_static!`, once the
        // `static ref` spelling is normalized to something Rust can parse.
        let statement_tokens = rewrite_static_ref_tokens(tokens.clone());
        if let Ok(block) = syn::parse2::<syn::Block>(quote::quote! { { #statement_tokens } }) {
            syn::visit::visit_block(self, &block);
            return;
        }
        // Items: a macro that declares functions or types.
        if let Ok(file) = syn::parse2::<syn::File>(statement_tokens) {
            for item in &file.items {
                syn::visit::visit_item(self, item);
            }
            return;
        }
        if !explained {
            self.unanalyzed_macros.insert(format!("{path}!"));
        }
    }

    /// Emits the `macro` declaration for a `macro_rules!` definition the
    /// pre-pass collected. The definition body itself is never walked.
    fn declare_macro_rules(&mut self, name: Option<&proc_macro2::Ident>, mac: &syn::Macro) {
        let Some(name) = name else {
            return;
        };
        let Some((definition, qualified_name)) = self.macro_table.find_definition(
            &self.file_ctx.crate_path,
            &self.file_ctx.module_path,
            &self.file_ctx.relative_file_path,
            &name.to_string(),
            (name.span().start().line.max(1), name.span().start().column),
        ) else {
            return;
        };
        let signature = definition.signature();
        let declaration = Declaration {
            // Two definitions of one name in one module (the later shadows
            // the earlier) differ only by position, so it is part of the id.
            id: stable_id(
                "decl",
                &[
                    &self.file_ctx.package_path,
                    &qualified_name,
                    &signature,
                    &format!(
                        "{}:{}",
                        name.span().start().line,
                        name.span().start().column
                    ),
                ],
            ),
            name: name.to_string(),
            canonical_name: rusi_schema::canonical_name(&qualified_name),
            qualified_name,
            kind: "macro".to_string(),
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            file_path: self.file_ctx.relative_file_path.clone(),
            signature,
            receiver: None,
            position: self.evidence_position(mac.path.span()),
            cfg_gate: self.current_cfg_gate(),
            expanded_from: self.current_expanded_from(),
        };
        self.declarations.push(declaration);
    }

    /// Expands one workspace macro invocation and visits the result. Returns
    /// false when nothing could be produced, so the caller falls back to the
    /// argument recovery.
    fn expand_workspace_macro(
        &mut self,
        mac: &syn::Macro,
        definition: &macro_expand::MacroDefinition,
        reference: &macro_expand::MacroRef,
    ) -> bool {
        let written_path = path_to_string(&mac.path);
        let crate_name = self.macro_table.crate_name_of(&reference.crate_path);
        let depth_limit = self.macro_table.recursion_limit(&self.file_ctx.crate_path);
        if self.expansion_stack.len() >= depth_limit {
            self.push_macro_diagnostic(
                mac,
                format!(
                    "expansion of `{written_path}!` was stopped at the depth limit {depth_limit}; \
                     nested expansions beyond it are not in the report"
                ),
            );
            return false;
        }
        // Work already spent in this file or in the analysis stops every
        // later invocation before it costs anything; the diagnostic was
        // emitted when the ceiling was reached.
        if self.file_work > macro_expand::MAX_FILE_EXPANSION_WORK
            || self.macro_table.ledger().exhausted()
        {
            return false;
        }
        let key = expansion_value_key(mac, self.current_expansion_sequence());
        let (outcome, sequence) = match self.expansion_cache.remove(&key) {
            Some((expansion, sequence)) => (Ok(expansion), sequence),
            None => {
                self.expansion_counter += 1;
                (
                    macro_expand::expand(
                        definition,
                        &crate_name,
                        mac.tokens.clone(),
                        &self.expansion_counter.to_string(),
                    ),
                    self.expansion_counter,
                )
            }
        };
        let expansion = match outcome {
            Ok(expansion) => expansion,
            Err(error) => {
                if error == macro_expand::ExpandError::StepBudget {
                    self.charge_expansion_work(mac, macro_expand::MAX_MATCH_STEPS / 10);
                }
                let message = match error {
                    macro_expand::ExpandError::NoRuleMatches => {
                        format!("no rule of `{written_path}!` matched the invocation tokens")
                    }
                    macro_expand::ExpandError::Ambiguous => format!(
                        "the invocation of `{written_path}!` is locally ambiguous (more than one way to match it), which rustc rejects; it is not expanded"
                    ),
                    macro_expand::ExpandError::StepBudget => format!(
                        "matching the invocation of `{written_path}!` passed the step budget {}; the invocation is not expanded",
                        macro_expand::MAX_MATCH_STEPS
                    ),
                    macro_expand::ExpandError::IterationLimit => format!(
                        "a repetition of `{written_path}!` passed the iteration limit {}; the \
                         invocation is not expanded",
                        macro_expand::MAX_REPETITION_ITERATIONS
                    ),
                    macro_expand::ExpandError::Malformed(reason) => {
                        format!("the definition of `{written_path}!` could not be read: {reason}")
                    }
                    macro_expand::ExpandError::TooDeep => format!(
                        "the invocation of `{written_path}!` nests deeper than the expander reads"
                    ),
                    macro_expand::ExpandError::Transcribe(reason) => {
                        format!("transcription of `{written_path}!` failed: {reason}")
                    }
                };
                self.push_macro_diagnostic(mac, message);
                return false;
            }
        };
        self.hygiene_renamed |= expansion.renamed;
        let expansion_steps = expansion.steps;
        let expanded = expansion.tokens;
        // The budget covers everything one hand-written invocation produces,
        // nested and sibling expansions alike, so a macro that invokes itself
        // twice per level cannot grow without bound under the depth limit.
        if self.expansion_stack.is_empty() {
            self.expansion_tokens = 0;
        }
        let produced = count_tokens(&expanded);
        if self.expansion_tokens.saturating_add(produced) > macro_expand::MAX_EXPANSION_TOKENS {
            // One diagnostic per hand-written invocation: every later
            // attempt under the same root fails here without another one.
            let first = self.expansion_tokens <= macro_expand::MAX_EXPANSION_TOKENS;
            self.expansion_tokens = usize::MAX;
            if !first {
                return false;
            }
            self.push_macro_diagnostic(
                mac,
                format!(
                    "expansion of `{written_path}!` passed the token budget {}; later \
                     expansions of this invocation are not in the report",
                    macro_expand::MAX_EXPANSION_TOKENS
                ),
            );
            return false;
        }
        if !self.charge_expansion_work(mac, produced.saturating_add(expansion_steps / 10)) {
            return false;
        }
        let frame = ExpansionFrame {
            expanded_from: rusi_schema::ExpandedFrom {
                macro_path: definition.canonical_path(&crate_name),
                file_path: definition.file_path.clone(),
                line: definition.line,
            },
            position: self.evidence_position(mac.path.span()),
            site: self.invocation_site(mac),
            sequence,
        };
        self.expansion_tokens = self.expansion_tokens.saturating_add(produced);
        // Items, statements, or an expression. Inside a function body the
        // statements shape comes first, because that is what the position
        // accepts; at module level only items are possible.
        let mut handled = false;
        let watermark_calls = self
            .current_function
            .as_ref()
            .map(|frame| frame.direct_calls.len())
            .unwrap_or(0);
        let watermark_operations = self
            .current_function
            .as_ref()
            .map(|frame| frame.operations.len())
            .unwrap_or(0);
        let in_function = self.current_function.is_some();
        self.expansion_stack.push(frame);
        self.sync_expansion_sequence();
        let as_block = || syn::parse2::<syn::Block>(quote::quote! { { #expanded } });
        if in_function && let Ok(block) = as_block() {
            self.prescan_expression_macros(&block);
            syn::visit::visit_block(self, &block);
            handled = true;
        } else if let Ok(file) = syn::parse2::<syn::File>(expanded.clone()) {
            for item in &file.items {
                // The collector's own `visit_item` is the single choke point
                // for cfg gates and item declarations, so the expansion's
                // items go through it exactly like hand-written ones.
                self.visit_item(item);
            }
            handled = true;
        } else if let Ok(block) = as_block() {
            self.prescan_expression_macros(&block);
            syn::visit::visit_block(self, &block);
            handled = true;
        } else if let Ok(expression) = syn::parse2::<Expr>(expanded.clone()) {
            syn::visit::visit_expr(self, &expression);
            handled = true;
        }
        let popped = self.expansion_stack.pop();
        self.sync_expansion_sequence();
        let Some(frame) = popped else {
            return false;
        };
        if !handled {
            self.push_macro_diagnostic(
                mac,
                format!(
                    "expansion of `{written_path}!` did not parse as items, statements, or an \
                     expression; its contents are not in the report"
                ),
            );
            return false;
        }
        // Everything the enclosing function recorded during the expansion
        // belongs to the invocation site. Operations built by the span-only
        // helpers still carry transcriber positions, so they are moved here;
        // a call recorded inside a nested expansion keeps that inner origin.
        if let Some(function) = self.current_function.as_mut() {
            for call in &mut function.direct_calls[watermark_calls..] {
                call.position = frame.position.clone();
                if call.expanded_from.is_none() {
                    call.expanded_from = Some(frame.expanded_from.clone());
                }
            }
            for operation in &mut function.operations[watermark_operations..] {
                override_operation_position(operation, &frame.position);
            }
        }
        true
    }

    /// Records a dependency macro invocation: the `macro-call` usage plus the
    /// call-graph edge target the stable call graph builder turns into a
    /// `macro` edge.
    fn record_dependency_macro_call(&mut self, resolved_path: &str, mac: &syn::Macro) {
        let name = format!("{resolved_path}!");
        let usage_id = stable_id(
            "usage",
            &[
                &self.file_ctx.relative_file_path,
                &name,
                &self.evidence_span_key(mac.path.span()),
            ],
        );
        let (position, expanded_from) = (
            self.evidence_position(mac.path.span()),
            self.current_expanded_from(),
        );
        self.usages.push(LibraryUsage {
            id: usage_id,
            kind: "macro-call".to_string(),
            name,
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            enclosing_declaration: self.current_declaration_id(),
            position,
            properties: IndexMap::new(),
            expanded_from,
        });
        let (call_position, call_expanded_from) = (
            self.evidence_position(mac.path.span()),
            self.current_expanded_from(),
        );
        if let Some(frame) = self.current_function.as_mut() {
            frame.record_call(SimplifiedCall {
                callee_text: resolved_path.to_string(),
                position: call_position,
                receiver_text: None,
                receiver_expr: None,
                method_name: None,
                is_higher_order: false,
                is_macro_call: true,
                qualified_trait_call: None,
                expanded_from: call_expanded_from,
            });
        }
    }

    /// Records a bare invocation that more than one `#[macro_use] extern
    /// crate` could supply: the candidates are named, the target is not
    /// guessed, and no purl is attributed.
    fn record_ambiguous_macro_call(
        &mut self,
        mac: &syn::Macro,
        written_path: &str,
        candidates: &[String],
    ) {
        let name = format!("{written_path}!");
        let usage_id = stable_id(
            "usage",
            &[
                &self.file_ctx.relative_file_path,
                &name,
                &self.evidence_span_key(mac.path.span()),
            ],
        );
        let mut properties = IndexMap::new();
        properties.insert(
            "candidates".to_string(),
            candidates
                .iter()
                .map(|candidate| format!("{candidate}!"))
                .collect::<Vec<_>>()
                .join(", "),
        );
        self.usages.push(LibraryUsage {
            id: usage_id,
            kind: "macro-call".to_string(),
            name,
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            enclosing_declaration: self.current_declaration_id(),
            position: self.evidence_position(mac.path.span()),
            properties,
            expanded_from: self.current_expanded_from(),
        });
    }

    /// Walks the value expressions inside a `serde_json::json!` body, which
    /// is not Rust. Returns false when the body does not read as JSON with
    /// Rust value expressions, so the caller can fall back to recovery.
    fn visit_json_macro_body(&mut self, tokens: &proc_macro2::TokenStream) -> bool {
        let mut values = Vec::new();
        let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
        if !collect_json_values(&trees, &mut values) {
            return false;
        }
        for value in &values {
            syn::visit::visit_expr(self, value);
        }
        true
    }

    /// Adds expansion work to this file's total and to the analysis's, and
    /// says so once when either ceiling is passed. Returns whether the
    /// expansion may still be walked.
    fn charge_expansion_work(&mut self, mac: &syn::Macro, work: usize) -> bool {
        let written_path = path_to_string(&mac.path);
        let was_within_file = self.file_work <= macro_expand::MAX_FILE_EXPANSION_WORK;
        self.file_work = self.file_work.saturating_add(work);
        let within_analysis = self.macro_table.ledger().charge(work);
        if self.file_work > macro_expand::MAX_FILE_EXPANSION_WORK {
            if was_within_file {
                self.push_macro_diagnostic(
                    mac,
                    format!(
                        "the macro expansions in this file passed the work budget {} at \
                         `{written_path}!`; later invocations in the file are not expanded",
                        macro_expand::MAX_FILE_EXPANSION_WORK
                    ),
                );
            }
            return false;
        }
        if !within_analysis {
            if self.macro_table.ledger().report_once() {
                self.push_macro_diagnostic(
                    mac,
                    format!(
                        "the macro expansions of the analysis passed the work budget {} at \
                         `{written_path}!`; later invocations in any file are not expanded",
                        macro_expand::MAX_ANALYSIS_EXPANSION_WORK
                    ),
                );
            }
            return false;
        }
        true
    }

    fn current_expansion_sequence(&self) -> usize {
        self.expansion_stack
            .last()
            .map_or(0, |frame| frame.sequence)
    }

    fn sync_expansion_sequence(&self) {
        EXPANSION_SEQUENCE.with(|sequence| sequence.set(self.current_expansion_sequence()));
    }

    /// Expands the workspace macro invocations in expression position inside
    /// `block` ahead of the walk, and leaves each one's value for
    /// `simple_expr`. The walk records a statement's assignment before it
    /// reaches the macro inside it, so without this a value read inside a
    /// macro (`let v = get!();`) reaches the data-flow pass as unknown. The
    /// expansion itself is kept and used by the walk, so nothing is expanded
    /// twice.
    fn prescan_expression_macros(&mut self, block: &syn::Block) {
        let mut finder = MacroFinder::default();
        finder.visit_block(block);
        for found in finder.found {
            self.prescan_macro(&found);
        }
    }

    /// The same for an initializer expression, such as a `static`'s.
    fn prescan_expression_macros_in(&mut self, expr: &Expr) {
        let mut finder = MacroFinder::default();
        finder.visit_expr(expr);
        for found in finder.found {
            self.prescan_macro(&found);
        }
    }

    fn prescan_macro(&mut self, mac: &syn::Macro) {
        let path = path_to_string(&mac.path);
        if path == "macro_rules"
            || self.expansion_stack.len()
                >= self.macro_table.recursion_limit(&self.file_ctx.crate_path)
            || self.file_work > macro_expand::MAX_FILE_EXPANSION_WORK
            || self.macro_table.ledger().exhausted()
        {
            return;
        }
        let site = self.invocation_site(mac);
        let macro_expand::InvocationTarget::Workspace { reference } =
            self.macro_table.resolve_invocation(
                &self.file_ctx.crate_path,
                &self.file_ctx.module_path,
                &self.file_ctx.relative_file_path,
                site,
                &path,
                &self.use_records,
            )
        else {
            return;
        };
        let Some(definition) = self.macro_table.definition(&reference).cloned() else {
            return;
        };
        let crate_name = self.macro_table.crate_name_of(&reference.crate_path);
        self.expansion_counter += 1;
        let sequence = self.expansion_counter;
        let Ok(expansion) = macro_expand::expand(
            &definition,
            &crate_name,
            mac.tokens.clone(),
            &sequence.to_string(),
        ) else {
            return;
        };
        let key = expansion_value_key(mac, self.current_expansion_sequence());
        if let Ok(expression) = syn::parse2::<Expr>(expansion.tokens.clone()) {
            let mut value = simple_expr(&expression);
            override_expr_position(&mut value, &self.evidence_position(mac.path.span()));
            EXPANDED_VALUES.with(|values| values.borrow_mut().insert(key, value));
        }
        self.expansion_cache.insert(key, (expansion, sequence));
    }

    /// The position a macro path resolves against: the outermost hand-written
    /// invocation when inside an expansion (transcribed tokens carry no real
    /// positions), the path's own start otherwise.
    fn invocation_site(&self, mac: &syn::Macro) -> macro_expand::Pos {
        match self.expansion_stack.first() {
            Some(frame) => frame.site,
            None => {
                let start = mac.path.span().start();
                (start.line.max(1), start.column)
            }
        }
    }

    fn push_macro_diagnostic(&mut self, mac: &syn::Macro, message: String) {
        self.macro_diagnostics.push(Diagnostic {
            kind: "macro".to_string(),
            message,
            package_path: Some(self.file_ctx.package_path.clone()),
            file_path: Some(self.file_ctx.relative_file_path.clone()),
            position: Some(self.evidence_position(mac.path.span())),
        });
    }

    /// The conjunction of the `#[cfg(...)]` gates currently in scope.
    fn current_cfg_gate(&self) -> Option<String> {
        if self.cfg_gates.is_empty() {
            return None;
        }
        Some(self.cfg_gates.join(" && "))
    }

    fn current_declaration_id(&self) -> Option<String> {
        self.current_function
            .as_ref()
            .map(|frame| frame.declaration_id.clone())
    }

    fn current_function_name(&self) -> String {
        self.current_function
            .as_ref()
            .and_then(|frame| {
                self.declarations
                    .iter()
                    .find(|declaration| declaration.id == frame.declaration_id)
            })
            .map(|declaration| declaration.qualified_name.clone())
            .unwrap_or_default()
    }

    fn push_crypto_library(&mut self, provider: &str, family: &str, span: Span, evidence: &str) {
        let file_path = self.file_ctx.relative_file_path.clone();
        let mut properties = IndexMap::new();
        properties.insert("evidence".to_string(), evidence.to_string());
        properties.insert("confidence".to_string(), "medium".to_string());
        let library = CryptoLibrary {
            id: stable_id("crypto-library", &[provider, &file_path]),
            path: provider.to_string(),
            family: family.to_string(),
            package_path: self.file_ctx.package_path.clone(),
            file_path: file_path.clone(),
            position: self.evidence_position(span),
            properties,
        };
        if !self
            .crypto
            .libraries
            .iter()
            .any(|existing| existing.id == library.id)
        {
            self.crypto.libraries.push(library);
        }
    }

    fn push_crypto_component(&mut self, rule: &StableCryptoRule, span: Span, evidence: &str) {
        self.push_crypto_library(rule.provider, rule.kind, span, evidence);
        let file_path = self.file_ctx.relative_file_path.clone();
        let position = self.evidence_position(span);
        let mut properties = IndexMap::new();
        properties.insert("evidence".to_string(), evidence.to_string());
        properties.insert("confidence".to_string(), "medium".to_string());
        let component = CryptoComponent {
            id: stable_id(
                "crypto-component",
                &[rule.symbol, &file_path, &self.evidence_span_key(span)],
            ),
            kind: rule.kind.to_string(),
            algorithm: rule.algorithm.to_string(),
            provider: rule.provider.to_string(),
            operation: rule.operation.to_string(),
            symbol: rule.symbol.to_string(),
            package_path: self.file_ctx.package_path.clone(),
            file_path: file_path.clone(),
            position: position.clone(),
            properties,
        };
        if !self
            .crypto
            .components
            .iter()
            .any(|existing| existing.id == component.id)
        {
            self.crypto.components.push(component);
        }
        if let Some((category, severity, summary)) = rule.finding {
            let finding = CryptoFinding {
                id: stable_id(
                    "crypto-finding",
                    &[category, rule.symbol, &self.evidence_span_key(span)],
                ),
                category: category.to_string(),
                severity: severity.to_string(),
                confidence: "medium".to_string(),
                summary: summary.to_string(),
                package_path: self.file_ctx.package_path.clone(),
                file_path,
                position,
                properties: IndexMap::new(),
            };
            if !self
                .crypto
                .findings
                .iter()
                .any(|existing| existing.id == finding.id)
            {
                self.crypto.findings.push(finding);
            }
        }
    }

    fn push_crypto_material(&mut self, span: Span, kind: &str, name: &str) {
        if !looks_like_secret_name(name) {
            return;
        }
        let file_path = self.file_ctx.relative_file_path.clone();
        let material = CryptoMaterial {
            id: stable_id(
                "crypto-material",
                &[kind, name, &file_path, &self.evidence_span_key(span)],
            ),
            kind: kind.to_string(),
            name: name.to_string(),
            package_path: self.file_ctx.package_path.clone(),
            file_path: file_path.clone(),
            function: self.current_function_name(),
            confidence: "medium".to_string(),
            position: self.evidence_position(span),
            properties: IndexMap::new(),
        };
        if !self
            .crypto
            .materials
            .iter()
            .any(|existing| existing.id == material.id)
        {
            self.crypto.materials.push(material);
        }
    }

    /// Collects an inline closure as its own callable record and returns the
    /// record's declaration id, so a caller that binds the closure to a local
    /// (`let f = |u| ..; f(x)`) can route calls through the binding to it.
    /// A static initializer as data: a call's closure arguments become calls of
    /// the closure records the visitor collects for them.
    fn initializer_expr(&self, expr: &Expr) -> SimpleExpr {
        let closure_call = |closure: &ExprClosure| SimpleExpr::Call {
            callee: qualify_name(&self.file_ctx, None, &self.closure_name(closure.span())),
            args: Vec::new(),
            position: self.evidence_position(closure.span()),
        };
        let arg_expr = |arg: &Expr| match arg {
            Expr::Closure(closure) => closure_call(closure),
            other => self.initializer_expr(other),
        };
        match expr {
            Expr::Call(call) => SimpleExpr::Call {
                callee: callee_text_from_expr(&call.func),
                args: call.args.iter().map(arg_expr).collect(),
                position: self.evidence_position(call.func.span()),
            },
            Expr::MethodCall(call) => SimpleExpr::MethodCall {
                receiver: Box::new(self.initializer_expr(&call.receiver)),
                method: call.method.to_string(),
                args: call.args.iter().map(arg_expr).collect(),
                position: self.evidence_position(call.method.span()),
            },
            other => simple_expr(other),
        }
    }

    /// Renames a collected closure's first parameter to `alias` throughout its
    /// record.
    fn alias_closure_parameter(&mut self, closure_id: &str, alias: &str) {
        let Some(record) = self
            .functions
            .iter_mut()
            .rev()
            .find(|record| record.declaration.id == closure_id)
        else {
            return;
        };
        let Some(original) = record.params.first().cloned() else {
            return;
        };
        record.params[0] = alias.to_string();
        for operation in &mut record.operations {
            rename_binding_in_operation(operation, &original, alias);
        }
    }

    fn collect_inline_closure(
        &mut self,
        closure: &ExprClosure,
        source_category: Option<&str>,
    ) -> String {
        let name = self.closure_name(closure.span());
        let declaration = self.push_declaration(
            &name,
            "closure",
            closure.to_token_stream().to_string(),
            None,
            closure.span(),
        );
        let id = declaration.id.clone();
        let position = self.evidence_position(closure.span());
        let closure_expanded_from = self.current_expanded_from();
        if let Some(parent) = self.current_function.as_mut() {
            parent.record_call(SimplifiedCall {
                callee_text: declaration.qualified_name.clone(),
                position,
                receiver_text: None,
                receiver_expr: None,
                method_name: None,
                is_higher_order: true,
                is_macro_call: false,
                qualified_trait_call: None,
                expanded_from: closure_expanded_from,
            });
        }

        let previous = self.current_function.replace(FunctionFrame {
            declaration_id: declaration.id.clone(),
            operations: parameter_pattern_bindings(closure.inputs.iter().map(Some)),
            direct_calls: Vec::new(),
            receiver_type: None,
            loop_regions: Vec::new(),
            open_loops: Vec::new(),
            channel_pairs: Vec::new(),
            declared_types: BTreeMap::new(),
            declared_type_texts: BTreeMap::new(),
            declared_element_types: BTreeMap::new(),
            loop_iterables: Vec::new(),
            collect_bodies: self.collect_bodies,
            bound_closures: Vec::new(),
        });
        match &*closure.body {
            // An assignment body (`|c| *c.borrow_mut() = v`) is a statement
            // whose write must be recorded; walked as a bare expression it
            // only records the calls inside it.
            body @ (Expr::Assign(_) | Expr::Binary(_)) => {
                let statement = Stmt::Expr(body.clone(), None);
                self.visit_stmt(&statement);
            }
            body => visit_callable_body(self, body),
        }
        let mut finished = self.current_function.take().expect("closure frame exists");
        if let Some(tail_expr) = callable_body_tail_expr(&closure.body) {
            finished.operations.push(Operation::Return(tail_expr));
        }
        finished.apply_bound_closures();
        self.stamp_expansion(&mut finished);
        let param_types = closure_parameter_types(closure);
        self.functions.push(FunctionRecord {
            declaration,
            package_path: self.file_ctx.package_path.clone(),
            file_path: self.file_ctx.relative_file_path.clone(),
            params: closure_parameters(closure),
            param_types: param_types.clone(),
            generic_params: Vec::new(),
            generic_bounds: Vec::new(),
            param_source_categories: if let Some(category) = source_category {
                closure_source_categories(closure, category)
            } else {
                infer_param_source_categories(&param_types)
            },
            return_type: closure_return_type(closure),
            operations: finished.operations.clone(),
            direct_calls: finished.direct_calls,
            receiver_type: None,
            loop_regions: finished.loop_regions.clone(),
            channel_pairs: finished.channel_pairs.clone(),
            declared_types: finished.declared_types.clone(),
            declared_type_texts: finished.declared_type_texts.clone(),
            declared_element_types: finished.declared_element_types.clone(),
            loop_iterables: finished.loop_iterables.clone(),
            has_body: self.collect_bodies,
            expanded_from: self.current_expanded_from(),
        });
        self.current_function = previous;
        id
    }
}

impl<'ast> Visit<'ast> for SourceCollector {
    fn visit_file(&mut self, node: &'ast syn::File) {
        self.record_local_type_names(&node.items);
        syn::visit::visit_file(self, node);
    }

    fn visit_item_use(&mut self, item_use: &'ast syn::ItemUse) {
        collect_use_records(item_use, &self.file_ctx.module_path, &mut self.use_records);
        let before = self.imports.len();
        flatten_use_tree(
            &item_use.tree,
            String::new(),
            &self.file_ctx.package_path,
            &self.file_ctx.relative_file_path,
            item_use.span(),
            &mut self.imports,
        );
        let imported_paths = self.imports[before..]
            .iter()
            .map(|import| import.path.clone())
            .collect::<Vec<_>>();
        for path in imported_paths {
            if let Some((provider, family)) = classify_crypto_import_path(&path) {
                self.push_crypto_library(provider, family, item_use.span(), "import");
            }
        }
        syn::visit::visit_item_use(self, item_use);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let declaration = self.push_declaration(
            &node.sig.ident.to_string(),
            if matches!(node.sig.safety, syn::Safety::Unsafe(_)) {
                "unsafe-function"
            } else {
                "function"
            },
            signature_text(&node.sig),
            None,
            node.sig.ident.span(),
        );
        if matches!(node.sig.safety, syn::Safety::Unsafe(_)) {
            self.security_signals.push(SecuritySignal {
                id: stable_id("signal", &[&declaration.id, "unsafe-fn"]),
                category: "unsafe-code".to_string(),
                severity: "medium".to_string(),
                confidence: "high".to_string(),
                description: format!("function {} is declared unsafe", declaration.qualified_name),
                package_path: declaration.package_path.clone(),
                purl: String::new(),
                file_path: declaration.file_path.clone(),
                position: declaration.position.clone(),
                cfg_gate: self.current_cfg_gate(),
                properties: IndexMap::new(),
                expanded_from: self.current_expanded_from(),
            });
        }

        let previous = self.current_function.replace(FunctionFrame {
            declaration_id: declaration.id.clone(),
            operations: parameter_pattern_bindings(signature_patterns(&node.sig)),
            direct_calls: Vec::new(),
            receiver_type: None,
            loop_regions: Vec::new(),
            open_loops: Vec::new(),
            channel_pairs: Vec::new(),
            declared_types: BTreeMap::new(),
            declared_type_texts: BTreeMap::new(),
            declared_element_types: BTreeMap::new(),
            loop_iterables: Vec::new(),
            collect_bodies: self.collect_bodies,
            bound_closures: Vec::new(),
        });
        self.prescan_expression_macros(&node.block);
        syn::visit::visit_block(self, &node.block);
        let mut finished = self.current_function.take().expect("function frame exists");
        if let Some(tail_expr) = block_tail_expr(&node.block) {
            finished.operations.push(Operation::Return(tail_expr));
        }
        finished.apply_bound_closures();
        self.stamp_expansion(&mut finished);
        let param_types = function_parameter_types(&node.sig);
        self.functions.push(FunctionRecord {
            declaration,
            package_path: self.file_ctx.package_path.clone(),
            file_path: self.file_ctx.relative_file_path.clone(),
            params: function_parameters(&node.sig),
            param_types: param_types.clone(),
            generic_params: sig_generic_params(&node.sig.generics),
            generic_bounds: generic_bound_texts(&node.sig.generics),
            param_source_categories: infer_param_source_categories_with_attrs(
                &node.sig,
                &node.attrs,
            ),
            return_type: function_return_type(&node.sig),
            operations: finished.operations.clone(),
            direct_calls: finished.direct_calls,
            receiver_type: None,
            loop_regions: finished.loop_regions.clone(),
            channel_pairs: finished.channel_pairs.clone(),
            declared_types: finished.declared_types.clone(),
            declared_type_texts: finished.declared_type_texts.clone(),
            declared_element_types: finished.declared_element_types.clone(),
            loop_iterables: finished.loop_iterables.clone(),
            has_body: self.collect_bodies,
            expanded_from: self.current_expanded_from(),
        });
        self.current_function = previous;
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        let receiver = node.self_ty.to_token_stream().to_string().replace(' ', "");
        let trait_name = node.trait_.as_ref().map(|(path, _)| path_to_string(path));
        // The trait as written with its generic arguments, which is what
        // separates two impls of one trait for one type under different
        // context arguments (`ToJson<ApiCtx>` vs `ToJson<RpcCtx>`).
        let trait_with_args = node
            .trait_
            .as_ref()
            .map(|(path, _)| path_with_arguments_text(path));
        // The self type qualified to the crate that owns it: `Uuid` written
        // in the app is the uuid crate's type, not `app::Uuid`.
        let impl_type_qualified = self.qualified_self_type(&receiver);
        let impl_generic_params: Vec<String> = node
            .generics
            .params
            .iter()
            .filter_map(|param| match param {
                syn::GenericParam::Type(param) => Some(param.ident.to_string()),
                _ => None,
            })
            .collect();
        let trait_args = trait_with_args
            .as_deref()
            .map_or_else(Vec::new, trait_argument_texts);
        let previous_impl_trait = self.current_impl_trait.replace(
            trait_with_args
                .clone()
                .unwrap_or(trait_name.clone().unwrap_or_default()),
        );
        // A trait impl's methods are named after the impl block, rustc's
        // spelling. An inherent impl's methods keep `Type::method`.
        let method_qualified_prefix = trait_with_args.as_ref().map(|trait_text| {
            self.module_qualified(&format!("<impl {trait_text} for {impl_type_qualified}>"))
        });
        let mut method_ids = Vec::new();
        let mut method_names = Vec::new();
        for item in &node.items {
            if let ImplItem::Fn(method) = item {
                // A method can carry its own gate on top of the impl block's.
                let method_gate = CfgExpr::from_attrs(&method.attrs);
                if !self.evaluator.is_enabled(&method_gate) {
                    continue;
                }
                let method_gate = method_gate.display();
                if let Some(gate) = method_gate.clone() {
                    self.cfg_gates.push(gate);
                }
                let declaration = match method_qualified_prefix.as_deref() {
                    Some(prefix) => self.push_named_declaration(
                        &method.sig.ident.to_string(),
                        if matches!(method.sig.safety, syn::Safety::Unsafe(_)) {
                            "unsafe-method"
                        } else {
                            "method"
                        },
                        signature_text(&method.sig),
                        Some(receiver.clone()),
                        method.sig.ident.span(),
                        format!("{}::{}", prefix, method.sig.ident),
                    ),
                    None => self.push_declaration(
                        &method.sig.ident.to_string(),
                        if matches!(method.sig.safety, syn::Safety::Unsafe(_)) {
                            "unsafe-method"
                        } else {
                            "method"
                        },
                        signature_text(&method.sig),
                        Some(receiver.clone()),
                        method.sig.ident.span(),
                    ),
                };
                method_ids.push(declaration.id.clone());
                method_names.push(declaration.qualified_name.clone());
                let previous = self.current_function.replace(FunctionFrame {
                    declaration_id: declaration.id.clone(),
                    operations: parameter_pattern_bindings(signature_patterns(&method.sig)),
                    direct_calls: Vec::new(),
                    receiver_type: Some(receiver.clone()),
                    loop_regions: Vec::new(),
                    open_loops: Vec::new(),
                    channel_pairs: Vec::new(),
                    declared_types: BTreeMap::new(),
                    declared_type_texts: BTreeMap::new(),
                    declared_element_types: BTreeMap::new(),
                    loop_iterables: Vec::new(),
                    collect_bodies: self.collect_bodies,
                    bound_closures: Vec::new(),
                });
                self.prescan_expression_macros(&method.block);
                syn::visit::visit_block(self, &method.block);
                let mut finished = self.current_function.take().expect("method frame exists");
                if let Some(tail_expr) = block_tail_expr(&method.block) {
                    finished.operations.push(Operation::Return(tail_expr));
                }
                finished.apply_bound_closures();
                self.stamp_expansion(&mut finished);
                let param_types = function_parameter_types(&method.sig);
                self.functions.push(FunctionRecord {
                    declaration,
                    package_path: self.file_ctx.package_path.clone(),
                    file_path: self.file_ctx.relative_file_path.clone(),
                    params: function_parameters(&method.sig),
                    param_types: param_types.clone(),
                    generic_params: impl_generic_params
                        .iter()
                        .cloned()
                        .chain(sig_generic_params(&method.sig.generics))
                        .collect(),
                    generic_bounds: generic_bound_texts(&node.generics)
                        .into_iter()
                        .chain(generic_bound_texts(&method.sig.generics))
                        .collect(),
                    param_source_categories: infer_param_source_categories_with_attrs(
                        &method.sig,
                        &method.attrs,
                    ),
                    return_type: function_return_type(&method.sig),
                    operations: finished.operations.clone(),
                    direct_calls: finished.direct_calls,
                    receiver_type: Some(receiver.clone()),
                    loop_regions: finished.loop_regions.clone(),
                    channel_pairs: finished.channel_pairs.clone(),
                    declared_types: finished.declared_types.clone(),
                    declared_type_texts: finished.declared_type_texts.clone(),
                    declared_element_types: finished.declared_element_types.clone(),
                    loop_iterables: finished.loop_iterables.clone(),
                    has_body: self.collect_bodies,
                    expanded_from: self.current_expanded_from(),
                });
                self.current_function = previous;
                if method_gate.is_some() {
                    self.cfg_gates.pop();
                }
            }
        }
        if let Some(trait_name) = trait_name {
            self.trait_impl_records.push(TraitImplRecord {
                trait_name,
                is_blanket: impl_is_blanket(node),
                impl_type: receiver,
                method_ids,
                method_names,
                trait_args,
                impl_generic_params: impl_generic_params.clone(),
                impl_type_qualified,
            });
        }
        // The method bodies were walked above. Delegating to the default
        // visitor here would walk them a second time, which duplicated every
        // item declared inside a body — and for a nested `fn`, re-emitted its
        // whole call set under the same declaration id. Visit only the impl
        // items the loop above skipped.
        for item in &node.items {
            if !matches!(item, ImplItem::Fn(_)) {
                syn::visit::visit_impl_item(self, item);
            }
        }
        self.current_impl_trait = previous_impl_trait;
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        self.push_declaration(
            &node.ident.to_string(),
            "module",
            format!("mod {}", node.ident),
            None,
            node.ident.span(),
        );
        // Items inside an inline module live one level deeper, so the module
        // segment has to be in scope while they are collected; otherwise they
        // are qualified as if they sat at file level.
        if let Some((_, items)) = &node.content {
            self.file_ctx.module_path.push(node.ident.to_string());
            self.record_local_type_names(items);
            syn::visit::visit_item_mod(self, node);
            self.file_ctx.module_path.pop();
        } else {
            syn::visit::visit_item_mod(self, node);
        }
    }

    fn visit_item(&mut self, node: &'ast Item) {
        // Single choke point for conditional compilation: `syn` routes every
        // item — in a file, an inline module, or a block — through here before
        // the kind-specific visitors, so a disabled item is never collected.
        let gate = CfgExpr::from_attrs(item_attrs(node));
        if !self.evaluator.is_enabled(&gate) {
            return;
        }
        let gate = gate.display();
        if let Some(gate) = gate.clone() {
            self.cfg_gates.push(gate);
        }
        match node {
            Item::Struct(item) => {
                self.push_declaration(
                    &item.ident.to_string(),
                    "struct",
                    item.to_token_stream().to_string(),
                    None,
                    item.ident.span(),
                );
                for field in &item.fields {
                    if let Some(ident) = field.ident.as_ref() {
                        let field_text = field.ty.to_token_stream().to_string();
                        if let Some(field_type) = bare_type_token(&field_text) {
                            self.field_types
                                .insert(format!("{}::{}", item.ident, ident), field_type);
                        }
                        // A container field's element type is what an indexed
                        // or iterated receiver dispatches on:
                        // `self.handlers[i].handle()` is a `Handler` call, not
                        // a `Vec` call.
                        if let Some(element_type) = container_element_type_of(&field_text) {
                            self.field_element_types
                                .insert(format!("{}::{}", item.ident, ident), element_type);
                        }
                    }
                }
            }
            Item::Static(item) if self.collect_bodies => {
                // `static` items anywhere — at file level, in a block, or in a
                // `lazy_static!`/`thread_local!` body — keep their initializer
                // so a source in it seeds the global. A closure argument
                // (`LazyLock::new(|| ..)`) is read as a call of its record,
                // whose return is what the global holds.
                self.prescan_expression_macros_in(&item.expr);
                let value = self.initializer_expr(&item.expr);
                self.static_initializers.push(StaticInitializer {
                    name: item.ident.to_string(),
                    value,
                    position: self.evidence_position(item.ident.span()),
                    package_path: self.file_ctx.package_path.clone(),
                });
            }
            Item::Enum(item) => {
                self.push_declaration(
                    &item.ident.to_string(),
                    "enum",
                    item.to_token_stream().to_string(),
                    None,
                    item.ident.span(),
                );
            }
            Item::Trait(item) => {
                self.push_declaration(
                    &item.ident.to_string(),
                    "trait",
                    item.to_token_stream().to_string(),
                    None,
                    item.ident.span(),
                );
                // Object safety is a fact about the trait definition, so it is
                // recorded where the definition is visited. The name stored is
                // the bare identifier — the same key the type token reducer
                // produces for a `dyn Trait` receiver.
                self.trait_def_records.push(TraitDefRecord {
                    name: item.ident.to_string(),
                    non_object_safety_reasons: non_object_safety_reasons(item),
                });
            }
            _ => {}
        }
        syn::visit::visit_item(self, node);
        if gate.is_some() {
            self.cfg_gates.pop();
        }
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        let callee_name = callee_text_from_expr(&node.func);
        let qualified_trait_call = qualified_trait_call_parts(&node.func);
        if let Some(rule) = classify_stable_crypto_call(&callee_name, None) {
            self.push_crypto_component(&rule, node.span(), "syntax-call");
        }
        // Mutating the process environment is a security-relevant hotspot
        // (`env::set_var` is `unsafe` from the 2024 edition for its
        // thread-safety), so it is signalled like unsafe code rather than
        // left invisible.
        {
            let last_two = callee_name.rsplit("::").take(2).collect::<Vec<_>>();
            let suffix = if last_two.len() == 2 {
                format!("{}::{}", last_two[1], last_two[0])
            } else {
                callee_name.clone()
            };
            if suffix == "env::set_var" || suffix == "env::remove_var" {
                self.security_signals.push(SecuritySignal {
                    id: stable_id(
                        "signal",
                        &[
                            &self.file_ctx.relative_file_path,
                            "env-mutation",
                            &self.evidence_span_key(node.span()),
                        ],
                    ),
                    category: "env-mutation".to_string(),
                    severity: "low".to_string(),
                    confidence: "high".to_string(),
                    description: format!("environment mutation via {suffix}"),
                    package_path: self.file_ctx.package_path.clone(),
                    purl: String::new(),
                    file_path: self.file_ctx.relative_file_path.clone(),
                    position: self.evidence_position(node.span()),
                    cfg_gate: self.current_cfg_gate(),
                    properties: IndexMap::new(),
                    expanded_from: self.current_expanded_from(),
                });
            }
        }
        let usage_id = stable_id(
            "usage",
            &[
                &self.file_ctx.relative_file_path,
                &callee_name,
                &self.evidence_span_key(node.span()),
            ],
        );
        self.usages.push(LibraryUsage {
            id: usage_id,
            kind: "call".to_string(),
            name: callee_name.clone(),
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            enclosing_declaration: self.current_declaration_id(),
            position: self.evidence_position(node.span()),
            properties: IndexMap::new(),
            expanded_from: self.current_expanded_from(),
        });

        let (call_position, expanded_from) = (
            self.evidence_position(node.span()),
            self.current_expanded_from(),
        );
        if let Some(frame) = self.current_function.as_mut() {
            let args = node.args.iter().map(simple_expr).collect::<Vec<_>>();
            let call = SimpleExpr::Call {
                callee: callee_name.clone(),
                args: args.clone(),
                position: call_position.clone(),
            };
            frame.record_operation(Operation::Expr(call.clone()));
            // A trait-form qualified call (`ToJson::<RpcCtx>::to_json(&id)`)
            // names no self type; its first argument is the receiver, and its
            // type narrows the impls the call can reach.
            let trait_form = qualified_trait_call
                .as_ref()
                .is_some_and(|parts| parts.self_type.is_none());
            frame.record_call(SimplifiedCall {
                callee_text: callee_name.clone(),
                position: call_position.clone(),
                receiver_text: trait_form
                    .then(|| {
                        node.args
                            .first()
                            .map(|arg| arg.to_token_stream().to_string())
                    })
                    .flatten(),
                receiver_expr: trait_form
                    .then(|| node.args.first())
                    .flatten()
                    .map(simple_expr),
                method_name: None,
                is_higher_order: false,
                is_macro_call: false,
                qualified_trait_call: qualified_trait_call.clone(),
                expanded_from: expanded_from.clone(),
            });
        }
        syn::visit::visit_expr(self, &node.func);
        for (index, arg) in node.args.iter().enumerate() {
            if let Expr::Closure(closure) = arg {
                self.collect_inline_closure(
                    closure,
                    inline_closure_source_category_for_call(&callee_name, index),
                );
            } else {
                syn::visit::visit_expr(self, arg);
            }
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let callee_name = method_call_callee(&node.receiver, &node.method.to_string());
        let receiver_text = node.receiver.to_token_stream().to_string();
        if let Some(rule) = classify_stable_crypto_call(&callee_name, Some(&receiver_text)) {
            self.push_crypto_component(&rule, node.span(), "syntax-call");
        }
        self.trusted_proxy_signal_for_receiver(&receiver_text, node.span());
        let usage_id = stable_id(
            "usage",
            &[
                &self.file_ctx.relative_file_path,
                &callee_name,
                &self.evidence_span_key(node.span()),
            ],
        );
        let mut properties = IndexMap::new();
        properties.insert("receiver".to_string(), receiver_text.clone());
        self.usages.push(LibraryUsage {
            id: usage_id,
            kind: "method-call".to_string(),
            name: callee_name.clone(),
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            enclosing_declaration: self.current_declaration_id(),
            position: self.evidence_position(node.span()),
            properties,
            expanded_from: self.current_expanded_from(),
        });

        // A lazy initializer's closure argument is recorded as a call of the
        // closure's own record: the value stored is what the closure returns,
        // which is how `TOKEN.get_or_init(|| env::var(..))` seeds the static.
        let method_name = node.method.to_string();
        let lazy_initializer = STATIC_STORE_METHODS.contains(&method_name.as_str());
        let closure_value = CLOSURE_VALUE_METHODS.contains(&method_name.as_str());
        let mut args = vec![simple_expr(&node.receiver)];
        args.extend(node.args.iter().map(|arg| match arg {
            Expr::Closure(closure) if lazy_initializer => SimpleExpr::Call {
                callee: qualify_name(&self.file_ctx, None, &self.closure_name(closure.span())),
                args: Vec::new(),
                position: self.evidence_position(closure.span()),
            },
            Expr::Closure(closure) if closure_value => closure_value_expr(closure),
            other => simple_expr(other),
        }));
        let (method_position, call_position, expanded_from) = (
            self.evidence_position(node.method.span()),
            self.evidence_position(node.span()),
            self.current_expanded_from(),
        );
        if let Some(frame) = self.current_function.as_mut() {
            let call = SimpleExpr::Call {
                callee: callee_name.clone(),
                args: args.clone(),
                // The METHOD token's span, matching the statement-level
                // MethodCall record of the same call: the sink nodes the two
                // records produce must share an id, or every sink fires
                // twice — once per form.
                position: method_position.clone(),
            };
            frame.record_operation(Operation::Expr(call.clone()));
            frame.record_call(SimplifiedCall {
                callee_text: callee_name.clone(),
                position: call_position.clone(),
                receiver_text: Some(receiver_text.clone()),
                receiver_expr: Some(simple_expr(&node.receiver)),
                method_name: Some(node.method.to_string()),
                is_higher_order: false,
                is_macro_call: false,
                qualified_trait_call: None,
                expanded_from: expanded_from.clone(),
            });
        }
        syn::visit::visit_expr(self, &node.receiver);
        // `KEY.with(|value| ..)` on a `thread_local!` global hands the closure
        // the global itself: the closure's parameter is renamed to it, so a
        // write through it seeds the global and a read sees its seeds.
        let local_key = matches!(
            method_name.as_str(),
            "with" | "with_borrow" | "with_borrow_mut"
        )
        .then(|| extract_path_name(&node.receiver))
        .flatten()
        .filter(|name| is_global_name(name));
        for (index, arg) in node.args.iter().enumerate() {
            if let Expr::Closure(closure) = arg {
                let closure_id = self.collect_inline_closure(
                    closure,
                    inline_closure_source_category_for_method_call(
                        &callee_name,
                        &node.receiver,
                        index,
                    ),
                );
                if index == 0
                    && let Some(global) = &local_key
                {
                    self.alias_closure_parameter(&closure_id, global);
                }
            } else {
                syn::visit::visit_expr(self, arg);
            }
        }
    }

    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        self.visit_macro_body(&node.mac);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        self.visit_macro_body(&node.mac);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        // A `macro_rules!` definition carries its name on the item, not in
        // the macro's tokens.
        if node.mac.path.is_ident("macro_rules") {
            self.declare_macro_rules(node.ident.as_ref(), &node.mac);
            return;
        }
        self.visit_macro_body(&node.mac);
    }

    fn visit_impl_item_macro(&mut self, node: &'ast syn::ImplItemMacro) {
        self.visit_macro_body(&node.mac);
    }

    fn visit_trait_item_macro(&mut self, node: &'ast syn::TraitItemMacro) {
        self.visit_macro_body(&node.mac);
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        // The condition is re-evaluated on every trip, so it belongs to the
        // region (`while let Some(x) = rx.recv()` rebinds `x` each time).
        self.open_loop();
        syn::visit::visit_expr_while(self, node);
        self.close_loop();
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        self.open_loop();
        syn::visit::visit_expr_loop(self, node);
        self.close_loop();
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        // The pattern's binding is re-made on every trip, so it belongs to
        // the region along with the body.
        self.open_loop();
        self.visit_for_loop_parts(node);
        self.close_loop();
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        // `if let Some(t) = env::var_os(..) { .. }` and `while let`: the
        // pattern's names hold the scrutinee's data inside the branch.
        if let Some(frame) = self.current_function.as_mut() {
            let value = destructured_value(simple_expr(&node.expr));
            for name in pattern_bindings(&node.pat) {
                frame.record_operation(Operation::Assign {
                    target: name,
                    value: value.clone(),
                });
            }
        }
        syn::visit::visit_expr_let(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        // `match env::var(..) { Ok(t) => .., Err(_) => .. }`: each arm's
        // names hold the scrutinee's data. They are bound before the arm is
        // walked, so the calls recorded from its body see them.
        syn::visit::visit_expr(self, &node.expr);
        let value = destructured_value(simple_expr(&node.expr));
        for arm in &node.arms {
            if let Some(frame) = self.current_function.as_mut() {
                for name in pattern_bindings(&arm.pat) {
                    frame.record_operation(Operation::Assign {
                        target: name,
                        value: value.clone(),
                    });
                }
            }
            syn::visit::visit_arm(self, arm);
        }
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.security_signals.push(SecuritySignal {
            id: stable_id(
                "signal",
                &[
                    &self.file_ctx.relative_file_path,
                    "unsafe-block",
                    &self.evidence_span_key(node.span()),
                ],
            ),
            category: "unsafe-code".to_string(),
            severity: "medium".to_string(),
            confidence: "high".to_string(),
            description: "unsafe block detected".to_string(),
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            file_path: self.file_ctx.relative_file_path.clone(),
            position: self.evidence_position(node.span()),
            cfg_gate: self.current_cfg_gate(),
            properties: IndexMap::new(),
            expanded_from: self.current_expanded_from(),
        });
        syn::visit::visit_expr_unsafe(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        let secret_binding = match node {
            Stmt::Local(local) => match &local.pat {
                Pat::Ident(PatIdent { ident, .. }) => {
                    let kind = classify_secret_name_kind(&ident.to_string());
                    if kind != "material" {
                        Some((ident.span(), kind, ident.to_string()))
                    } else {
                        None
                    }
                }
                _ => None,
            },
            _ => None,
        };
        if let Some((span, kind, name)) = secret_binding {
            self.push_crypto_material(span, kind, &name);
        }
        // A closure bound to a local (`let f = |u| ..; f(x)`) is called by
        // the binding's name. The closure is collected as its own record here,
        // before the frame borrow below records assignments, because the
        // collector and the frame cannot be borrowed at once. The variables it
        // reads from this function become trailing parameters, and calls
        // through the binding are rewritten to pass them when the frame
        // finishes.
        let mut bound_closure = false;
        if let Stmt::Local(local) = node
            && self.current_function.is_some()
            && let Some(init) = &local.init
            && let Pat::Ident(PatIdent { ident, .. }) = match &local.pat {
                Pat::Type(pat_type) => pat_type.pat.as_ref(),
                other => other,
            }
            && let Expr::Closure(closure) = &*init.expr
        {
            let closure_id = self.collect_inline_closure(closure, None);
            if let Some(record) = self
                .functions
                .iter_mut()
                .rev()
                .find(|record| record.declaration.id == closure_id)
            {
                let captures = closure_captures(record);
                record.params.extend(captures.iter().cloned());
                record
                    .param_types
                    .extend(captures.iter().map(|_| String::new()));
                let callee = record.declaration.qualified_name.clone();
                if let Some(frame) = self.current_function.as_mut() {
                    frame.bound_closures.push(BoundClosure {
                        binding: ident.to_string(),
                        callee,
                        captures,
                        first_operation: frame.operations.len(),
                        first_call: frame.direct_calls.len(),
                    });
                }
                bound_closure = true;
            }
        }
        if let Some(frame) = self.current_function.as_mut() {
            match node {
                Stmt::Local(local) => {
                    // `let x: T = ..` wraps the pattern in `Pat::Type`. Matching
                    // only on the inner shapes below meant an annotated binding
                    // recorded no assignment at all, so taint stopped dead at
                    // it — `let secret: String = env::var(..)` propagated
                    // nothing, while the identical unannotated line did.
                    let (pattern, declared_type) = match &local.pat {
                        Pat::Type(pat_type) => (
                            pat_type.pat.as_ref(),
                            Some(pat_type.ty.to_token_stream().to_string()),
                        ),
                        other => (other, None),
                    };
                    // An annotation is the most reliable type information
                    // available, so it is kept verbatim rather than re-derived.
                    if let (Some(declared_type), Pat::Ident(PatIdent { ident, .. })) =
                        (declared_type.as_deref(), pattern)
                    {
                        if let Some(token) = bare_type_token(declared_type) {
                            frame.declared_types.insert(ident.to_string(), token);
                        }
                        // The written text is kept beside the reduced token:
                        // `dyn Store` and `impl Store` reduce identically, and
                        // only the text says which one dispatches through a
                        // vtable. The element view feeds loop-variable and
                        // indexed-receiver typing.
                        frame
                            .declared_type_texts
                            .insert(ident.to_string(), declared_type.to_string());
                        if let Some(element) = container_element_type_of(declared_type) {
                            frame
                                .declared_element_types
                                .insert(ident.to_string(), element);
                        }
                    }
                    if let Some(init) = &local.init {
                        // P4.2: detect `let (tx, rx) = ... channel()`-style
                        // tuple bindings so the concrete pass can unify
                        // per-channel taint slots across the two endpoints.
                        if let Pat::Tuple(pat_tuple) = pattern
                            && pat_tuple.elems.len() == 2
                            && let Some((tx_name, rx_name)) = channel_pair_names(pat_tuple)
                            && channel_construction(init)
                        {
                            frame.record_channel_pair((tx_name.clone(), rx_name.clone()));
                            // Bind both names so the rest of the visitor
                            // treats them like ordinary locals.
                            frame.record_operation(Operation::Assign {
                                target: tx_name,
                                value: simple_expr(&init.expr),
                            });
                            frame.record_operation(Operation::Assign {
                                target: rx_name,
                                value: simple_expr(&init.expr),
                            });
                        } else if let Pat::Tuple(pat_tuple) = pattern {
                            // Tuple destructuring. Against a tuple literal the
                            // element expression binds directly; against
                            // anything else (a var, a call) a positional field
                            // read is recorded, whose whole-object fallback
                            // keeps soundness when the tuple was bound whole.
                            let value = simple_expr(&init.expr);
                            for (index, elem) in pat_tuple.elems.iter().enumerate() {
                                let elem_expr = match &value {
                                    SimpleExpr::Compose(items) => {
                                        items.get(index).cloned().unwrap_or(SimpleExpr::Unknown)
                                    }
                                    other => SimpleExpr::Field {
                                        base: Box::new(other.clone()),
                                        field: index.to_string(),
                                    },
                                };
                                // A nested pattern (`let (Some(a), b) = ..`)
                                // binds every name inside it from its element.
                                let value = if matches!(elem, Pat::Ident(_)) {
                                    elem_expr
                                } else {
                                    destructured_value(elem_expr)
                                };
                                for name in pattern_bindings(elem) {
                                    frame.record_operation(Operation::Assign {
                                        target: name,
                                        value: value.clone(),
                                    });
                                }
                            }
                        } else if let Pat::Ident(PatIdent { ident, .. }) = pattern {
                            if let Expr::Struct(syn::ExprStruct { fields, .. }) = &*init.expr {
                                // P3.5: struct-literal binding. Emit one
                                // AssignField per named field so access-path-
                                // aware reads can distinguish `x.tainted`
                                // from `x.clean`. Critically, do NOT emit a
                                // whole-object Assign for `x` — that would
                                // union every field's taint back onto the
                                // base key and defeat the per-field precision.
                                // Whole-object reads of `x` still see the
                                // union of all `x.*` keys via the
                                // `SimpleExpr::Var` arm (sound-leaning).
                                let target = ident.to_string();
                                for field in fields {
                                    let field_name = member_from_expr(&field.member);
                                    frame.record_operation(Operation::AssignField {
                                        target: target.clone(),
                                        field: field_name,
                                        value: simple_expr(&field.expr),
                                    });
                                }
                            } else {
                                frame.record_operation(Operation::Assign {
                                    target: ident.to_string(),
                                    value: simple_expr(&init.expr),
                                });
                            }
                        } else {
                            // A refutable or destructuring pattern
                            // (`let Some(x) = .. else {..}`, `let Point { x,
                            // .. } = p`, `let [a, b] = arr`) binds every name
                            // in it from the initializer.
                            let value = destructured_value(simple_expr(&init.expr));
                            for name in pattern_bindings(pattern) {
                                frame.record_operation(Operation::Assign {
                                    target: name,
                                    value: value.clone(),
                                });
                            }
                        }
                    }
                }
                Stmt::Expr(expr, _) => {
                    if let Expr::Return(ExprReturn {
                        expr: Some(value), ..
                    }) = expr
                    {
                        frame.record_operation(Operation::Return(simple_expr(value)));
                    } else if let Expr::Binary(binary) = expr
                        && binary_op_assigns(&binary.op)
                    {
                        // `s += &t`: the target keeps its own data and gains
                        // the right-hand side's.
                        let value = SimpleExpr::Compose(vec![
                            simple_expr(&binary.left),
                            simple_expr(&binary.right),
                        ]);
                        if let Expr::Field(field_expr) = &*binary.left
                            && let Some(target_var) = extract_path_name(&field_expr.base)
                        {
                            frame.record_operation(Operation::AssignField {
                                target: target_var,
                                field: member_from_expr(&field_expr.member),
                                value,
                            });
                        } else if let Some(target) = dotted_ident_path(&binary.left) {
                            frame.record_operation(Operation::Assign { target, value });
                        } else {
                            frame.record_operation(Operation::Expr(value));
                        }
                    } else if let Expr::Assign(assign) = expr {
                        if let Expr::Field(field_expr) = &*assign.left
                            && let Some(target_var) = extract_path_name(&field_expr.base)
                        {
                            // Keyed `target.field`, the access path field
                            // reads consult.
                            frame.record_operation(Operation::AssignField {
                                target: target_var,
                                field: member_from_expr(&field_expr.member),
                                value: simple_expr(&assign.right),
                            });
                        } else if let syn::Expr::Unary(syn::ExprUnary {
                            op: syn::UnOp::Deref(_),
                            expr: deref_target,
                            ..
                        }) = &*assign.left
                            && let Some(target) = deref_write_target(deref_target)
                        {
                            // `*v = value`: a write through a reference, the
                            // out-parameter shape (`fn load(v: &mut String)
                            // { *v = .. }`).
                            frame.record_operation(Operation::AssignDeref {
                                target,
                                value: simple_expr(&assign.right),
                            });
                        } else if let Some(target) = dotted_ident_path(&assign.left) {
                            // A plain re-assignment (`s = x.clone();`) is an
                            // assignment to the binding, not an opaque
                            // expression: recording it as Assign keeps the
                            // binding's taint current.
                            frame.record_operation(Operation::Assign {
                                target,
                                value: simple_expr(&assign.right),
                            });
                        } else {
                            frame.record_operation(Operation::Expr(simple_expr(expr)));
                        }
                    } else {
                        frame.record_operation(Operation::Expr(simple_expr(expr)));
                    }
                }
                _ => {}
            }
        }
        if bound_closure && let Stmt::Local(local) = node {
            // The closure body was collected as its own record above. Walking
            // the initializer again would attribute every call, usage, and
            // signal inside it to this function a second time.
            syn::visit::visit_pat(self, &local.pat);
            if let Some(init) = &local.init
                && let Some((_, diverge)) = &init.diverge
            {
                syn::visit::visit_expr(self, diverge);
            }
        } else {
            syn::visit::visit_stmt(self, node);
        }
    }
}

/// Renames binding `from` to `to` in an operation: variable reads, assignment
/// targets, and the dotted access paths rooted at it.
fn rename_binding_in_operation(operation: &mut Operation, from: &str, to: &str) {
    let rename_target = |target: &mut String| {
        if target == from {
            *target = to.to_string();
        } else if let Some(rest) = target.strip_prefix(&format!("{from}.")) {
            *target = format!("{to}.{rest}");
        }
    };
    match operation {
        Operation::Assign { target, value } | Operation::AssignDeref { target, value } => {
            rename_target(target);
            rename_binding_in_expr(value, from, to);
        }
        Operation::AssignField { target, value, .. } => {
            rename_target(target);
            rename_binding_in_expr(value, from, to);
        }
        Operation::Expr(value) | Operation::Return(value) => {
            rename_binding_in_expr(value, from, to)
        }
    }
}

fn rename_binding_in_expr(expr: &mut SimpleExpr, from: &str, to: &str) {
    match expr {
        SimpleExpr::Var(name) if name == from => *name = to.to_string(),
        SimpleExpr::Var(_) | SimpleExpr::Literal { .. } | SimpleExpr::Unknown => {}
        SimpleExpr::Call { args, .. } => {
            for arg in args {
                rename_binding_in_expr(arg, from, to);
            }
        }
        SimpleExpr::MethodCall { receiver, args, .. } => {
            rename_binding_in_expr(receiver, from, to);
            for arg in args {
                rename_binding_in_expr(arg, from, to);
            }
        }
        SimpleExpr::Compose(items) => {
            for item in items {
                rename_binding_in_expr(item, from, to);
            }
        }
        SimpleExpr::Field { base, .. } | SimpleExpr::Reference { expr: base, .. } => {
            rename_binding_in_expr(base, from, to)
        }
    }
}

/// Variables a collected closure reads from its enclosing function: the plain
/// names its operations reference that it neither declares as a parameter nor
/// assigns itself. Paths (`std::env::var`) are not variables.
fn closure_captures(record: &FunctionRecord) -> Vec<String> {
    let mut referenced = BTreeSet::new();
    let mut assigned = BTreeSet::new();
    fn walk_operations(
        operations: &[Operation],
        referenced: &mut BTreeSet<String>,
        assigned: &mut BTreeSet<String>,
    ) {
        for operation in operations {
            match operation {
                Operation::Assign { target, value }
                | Operation::AssignField { target, value, .. }
                | Operation::AssignDeref { target, value } => {
                    if let Some(root) = target.split('.').next() {
                        assigned.insert(root.to_string());
                    }
                    collect_expr_vars(value, referenced);
                }
                Operation::Expr(value) | Operation::Return(value) => {
                    collect_expr_vars(value, referenced);
                }
            }
        }
    }
    walk_operations(&record.operations, &mut referenced, &mut assigned);
    referenced
        .into_iter()
        .filter(|name| !record.params.contains(name) && !assigned.contains(name))
        .collect()
}

/// The root binding names a simplified expression reads.
fn collect_expr_vars(expr: &SimpleExpr, out: &mut BTreeSet<String>) {
    match expr {
        SimpleExpr::Var(name) => {
            let root = name.split('.').next().unwrap_or(name).trim();
            if !root.is_empty()
                && !root.contains("::")
                && root
                    .chars()
                    .all(|character| character.is_alphanumeric() || character == '_')
            {
                out.insert(root.to_string());
            }
        }
        SimpleExpr::Call { args, .. } => {
            for arg in args {
                collect_expr_vars(arg, out);
            }
        }
        SimpleExpr::MethodCall { receiver, args, .. } => {
            collect_expr_vars(receiver, out);
            for arg in args {
                collect_expr_vars(arg, out);
            }
        }
        SimpleExpr::Compose(items) => {
            for item in items {
                collect_expr_vars(item, out);
            }
        }
        SimpleExpr::Field { base, .. } => collect_expr_vars(base, out),
        SimpleExpr::Reference { expr, .. } => collect_expr_vars(expr, out),
        SimpleExpr::Literal { .. } | SimpleExpr::Unknown => {}
    }
}

/// The closure binding of `name` in effect at a frame index: the last one made
/// at or before it, so a shadowing `let f = ..` takes over from the earlier one.
fn bound_closure_in_effect<'a>(
    bound: &'a [BoundClosure],
    name: &str,
    index: usize,
    first_index: fn(&BoundClosure) -> usize,
) -> Option<&'a BoundClosure> {
    bound
        .iter()
        .rfind(|closure| closure.binding == name && first_index(closure) <= index)
}

/// Applies [`FunctionFrame::apply_bound_closures`]' rewrite to one operation.
fn rewrite_bound_closure_operation(
    operation: &mut Operation,
    binding_in_effect: &dyn Fn(&str) -> Option<BoundClosure>,
) {
    match operation {
        Operation::Assign { value, .. }
        | Operation::AssignField { value, .. }
        | Operation::AssignDeref { value, .. }
        | Operation::Expr(value)
        | Operation::Return(value) => rewrite_bound_closure_expr(value, binding_in_effect),
    }
}

fn rewrite_bound_closure_expr(
    expr: &mut SimpleExpr,
    binding_in_effect: &dyn Fn(&str) -> Option<BoundClosure>,
) {
    match expr {
        SimpleExpr::Call { callee, args, .. } => {
            for arg in args.iter_mut() {
                rewrite_bound_closure_expr(arg, binding_in_effect);
            }
            if let Some(closure) = binding_in_effect(callee) {
                *callee = closure.callee.clone();
                args.extend(
                    closure
                        .captures
                        .iter()
                        .map(|name| SimpleExpr::Var(name.clone())),
                );
            }
        }
        SimpleExpr::MethodCall { receiver, args, .. } => {
            rewrite_bound_closure_expr(receiver, binding_in_effect);
            for arg in args.iter_mut() {
                rewrite_bound_closure_expr(arg, binding_in_effect);
            }
        }
        SimpleExpr::Compose(items) => {
            for item in items.iter_mut() {
                rewrite_bound_closure_expr(item, binding_in_effect);
            }
        }
        SimpleExpr::Field { base, .. } => rewrite_bound_closure_expr(base, binding_in_effect),
        SimpleExpr::Reference { expr, .. } => rewrite_bound_closure_expr(expr, binding_in_effect),
        SimpleExpr::Var(_) | SimpleExpr::Literal { .. } | SimpleExpr::Unknown => {}
    }
}

/// Whether an impl block is a blanket impl: its self type is one of its own
/// generic type parameters, so it applies to every type that satisfies the
/// bounds rather than to one named type.
fn impl_is_blanket(node: &ItemImpl) -> bool {
    let self_type = node.self_ty.to_token_stream().to_string().replace(' ', "");
    node.generics.params.iter().any(|param| match param {
        syn::GenericParam::Type(type_param) => type_param.ident == self_type,
        _ => false,
    })
}

/// Attributes written on any item, for cfg evaluation.
pub(crate) fn item_attrs(item: &Item) -> &[syn::Attribute] {
    match item {
        Item::Const(item) => &item.attrs,
        Item::Enum(item) => &item.attrs,
        Item::ExternCrate(item) => &item.attrs,
        Item::Fn(item) => &item.attrs,
        Item::ForeignMod(item) => &item.attrs,
        Item::Impl(item) => &item.attrs,
        Item::Macro(item) => &item.attrs,
        Item::Mod(item) => &item.attrs,
        Item::Static(item) => &item.attrs,
        Item::Struct(item) => &item.attrs,
        Item::Trait(item) => &item.attrs,
        Item::TraitAlias(item) => &item.attrs,
        Item::Type(item) => &item.attrs,
        Item::Union(item) => &item.attrs,
        Item::Use(item) => &item.attrs,
        // `Item` is non-exhaustive; an unrecognized shape carries no gate we
        // can evaluate, so it stays enabled.
        _ => &[],
    }
}

fn flatten_use_tree(
    tree: &UseTree,
    prefix: String,
    package_path: &str,
    file_path: &str,
    span: Span,
    imports: &mut Vec<ImportUsage>,
) {
    match tree {
        UseTree::Path(path) => {
            let next = if prefix.is_empty() {
                path.ident.to_string()
            } else {
                format!("{prefix}::{}", path.ident)
            };
            flatten_use_tree(&path.tree, next, package_path, file_path, span, imports);
        }
        UseTree::Name(name) => {
            let path = if prefix.is_empty() {
                name.ident.to_string()
            } else {
                format!("{prefix}::{}", name.ident)
            };
            imports.push(ImportUsage {
                path,
                alias: None,
                package_path: package_path.to_string(),
                purl: String::new(),
                position: position_from_span(file_path, span),
            });
        }
        UseTree::Rename(UseRename { ident, rename, .. }) => {
            let path = if prefix.is_empty() {
                ident.to_string()
            } else {
                format!("{prefix}::{ident}")
            };
            imports.push(ImportUsage {
                path,
                alias: Some(rename.to_string()),
                package_path: package_path.to_string(),
                purl: String::new(),
                position: position_from_span(file_path, span),
            });
        }
        UseTree::Group(group) => {
            for item in &group.items {
                flatten_use_tree(item, prefix.clone(), package_path, file_path, span, imports);
            }
        }
        UseTree::Glob(_) => {
            let path = if prefix.is_empty() {
                "*".to_string()
            } else {
                format!("{prefix}::*")
            };
            imports.push(ImportUsage {
                path,
                alias: None,
                package_path: package_path.to_string(),
                purl: String::new(),
                position: position_from_span(file_path, span),
            });
        }
    }
}

/// One name per parameter, aligned with [`function_parameter_types`]: a
/// destructuring parameter (`Query(params): Query<..>`, `(a, b): (u8, u8)`)
/// gets a positional stand-in, and [`parameter_pattern_bindings`] binds the
/// names inside it from that stand-in. Dropping such parameters instead
/// shifted every later parameter's index against its type and its call-site
/// argument.
fn function_parameters(sig: &Signature) -> Vec<String> {
    sig.inputs
        .iter()
        .enumerate()
        .map(|(index, input)| match input {
            FnArg::Typed(pat_type) => match &*pat_type.pat {
                Pat::Ident(ident) => ident.ident.to_string(),
                _ => format!("arg_{index}"),
            },
            FnArg::Receiver(_) => "self".to_string(),
        })
        .collect()
}

/// Assignments that bind the names inside destructuring parameters from their
/// positional stand-ins (`arg_<index>`), recorded ahead of the body. `None`
/// is a parameter with no pattern (a `self` receiver).
fn parameter_pattern_bindings<'p>(
    patterns: impl Iterator<Item = Option<&'p Pat>>,
) -> Vec<Operation> {
    let mut operations = Vec::new();
    for (index, pat) in patterns.enumerate() {
        let Some(pat) = pat else {
            continue;
        };
        let pat = match pat {
            Pat::Type(pat_type) => pat_type.pat.as_ref(),
            other => other,
        };
        if matches!(pat, Pat::Ident(_)) {
            continue;
        }
        for name in pattern_bindings(pat) {
            operations.push(Operation::Assign {
                target: name,
                value: destructured_value(SimpleExpr::Var(format!("arg_{index}"))),
            });
        }
    }
    operations
}

fn signature_patterns(sig: &Signature) -> impl Iterator<Item = Option<&Pat>> {
    sig.inputs.iter().map(|input| match input {
        FnArg::Typed(pat_type) => Some(pat_type.pat.as_ref()),
        FnArg::Receiver(_) => None,
    })
}

fn function_parameter_types(sig: &Signature) -> Vec<String> {
    sig.inputs
        .iter()
        .map(|input| match input {
            FnArg::Typed(pat_type) => pat_type.ty.to_token_stream().to_string(),
            FnArg::Receiver(receiver) => match &receiver.kind {
                // `&self` / `&mut self`; the `mut` lives inside the variant,
                // while `Receiver::mutability` only covers by-value `mut self`.
                syn::ReceiverKind::Reference(.., Some(_)) => "&mut Self".to_string(),
                syn::ReceiverKind::Reference(.., None) => "&Self".to_string(),
                // `self`, `mut self`, and explicit `self: Box<Self>` receivers.
                _ => "Self".to_string(),
            },
        })
        .collect()
}

fn function_return_type(sig: &Signature) -> String {
    match &sig.output {
        ReturnType::Default => "()".to_string(),
        ReturnType::Type(_, ty) => ty.to_token_stream().to_string(),
    }
}

fn closure_parameters(closure: &ExprClosure) -> Vec<String> {
    closure
        .inputs
        .iter()
        .enumerate()
        .map(|(index, input)| closure_parameter_name(input, index))
        .collect()
}

fn closure_parameter_types(closure: &ExprClosure) -> Vec<String> {
    closure
        .inputs
        .iter()
        .map(|input| match input {
            Pat::Type(PatType { ty, .. }) => ty.to_token_stream().to_string(),
            _ => "_".to_string(),
        })
        .collect()
}

fn closure_parameter_name(input: &Pat, index: usize) -> String {
    match input {
        Pat::Ident(ident) => ident.ident.to_string(),
        Pat::Type(PatType { pat, .. }) => match &**pat {
            Pat::Ident(ident) => ident.ident.to_string(),
            _ => format!("arg_{index}"),
        },
        _ => format!("arg_{index}"),
    }
}

fn closure_source_categories(closure: &ExprClosure, category: &str) -> BTreeMap<usize, String> {
    let mut sources = BTreeMap::new();
    for (index, _) in closure.inputs.iter().enumerate() {
        sources.insert(index, category.to_string());
    }
    sources
}

fn closure_return_type(_closure: &ExprClosure) -> String {
    "_".to_string()
}

fn closure_symbol_name(span: Span) -> String {
    let start = span.start();
    format!("closure_{}_{}", start.line, start.column + 1)
}

fn visit_callable_body<'ast, V: Visit<'ast>>(visitor: &mut V, body: &'ast Expr) {
    match body {
        Expr::Block(ExprBlock { block, .. }) => syn::visit::visit_block(visitor, block),
        Expr::Async(ExprAsync { block, .. }) => syn::visit::visit_block(visitor, block),
        other => syn::visit::visit_expr(visitor, other),
    }
}

/// The value a closure argument contributes to a combinator's result: its
/// tail expression, with its own parameters blanked out. The parameters are
/// bound by the combinator (to the receiver's element, whose data the
/// receiver already carries), so a same-named variable of the enclosing
/// function must not be read in their place.
fn closure_value_expr(closure: &ExprClosure) -> SimpleExpr {
    let Some(mut value) = callable_body_tail_expr(&closure.body) else {
        return SimpleExpr::Unknown;
    };
    for input in &closure.inputs {
        for name in pattern_bindings(input) {
            blank_binding_in_expr(&mut value, &name);
        }
    }
    value
}

fn blank_binding_in_expr(expr: &mut SimpleExpr, name: &str) {
    match expr {
        SimpleExpr::Var(var) if var == name => *expr = SimpleExpr::Unknown,
        SimpleExpr::Var(_) | SimpleExpr::Literal { .. } | SimpleExpr::Unknown => {}
        SimpleExpr::Call { args, .. } => {
            for arg in args {
                blank_binding_in_expr(arg, name);
            }
        }
        SimpleExpr::MethodCall { receiver, args, .. } => {
            blank_binding_in_expr(receiver, name);
            for arg in args {
                blank_binding_in_expr(arg, name);
            }
        }
        SimpleExpr::Compose(items) => {
            for item in items {
                blank_binding_in_expr(item, name);
            }
        }
        SimpleExpr::Field { base, .. } | SimpleExpr::Reference { expr: base, .. } => {
            blank_binding_in_expr(base, name)
        }
    }
}

fn callable_body_tail_expr(body: &Expr) -> Option<SimpleExpr> {
    match body {
        Expr::Block(ExprBlock { block, .. }) => block_tail_expr(block),
        Expr::Async(ExprAsync { block, .. }) => block_tail_expr(block),
        Expr::Return(_) => None,
        other => Some(simple_expr(other)),
    }
}

fn http_source_type_patterns() -> &'static [&'static str] {
    &[
        "Request",
        "HttpRequest",
        "IncomingRequest",
        "RouterRequest",
        "axum::extract::Path<",
        "axum::extract::Query<",
        "axum::extract::Json<",
        "axum::extract::Form<",
        "axum::extract::RawQuery",
        "actix_web::web::Path<",
        "actix_web::web::Query<",
        "actix_web::web::Json<",
        "actix_web::web::Form<",
        "rocket::form::Form<",
        "rocket::serde::json::Json<",
        "rocket::request::Request",
        "poem::web::Path<",
        "poem::web::Query<",
        "poem::web::Json<",
        "poem::web::Form<",
        "salvo::Request",
        "salvo::http::Request",
        "salvo::extract::QueryParam<",
        "salvo::extract::FormBody<",
        "salvo::extract::JsonBody<",
        "ntex::web::types::Path<",
        "ntex::web::types::Query<",
        "ntex::web::types::Json<",
        "ntex::web::types::Form<",
        "gotham::state::State",
        "gotham::extractor::path::PathExtractor<",
        "gotham::extractor::query_string::QueryStringExtractor<",
        "dropshot::RequestContext<",
        "dropshot::TypedBody<",
        "dropshot::Query<",
        "tide::Request<",
        "rouille::Request",
        "iron::Request",
        "nickel::Request<",
        "thruster::Context",
        "hyper::Request<",
        "warp::filters::path::Tail",
        "poem_openapi::payload::Json<",
    ]
}

/// Handler parameter types whose value the client can choose through the
/// `Forwarded` and `X-Forwarded-*` headers behind a reverse proxy that passes
/// them through unchanged. They are `proxy-derived` sources rather than the
/// generic `http-request`: the socket view (`axum::extract::ConnectInfo<`,
/// `HttpRequest::peer_addr`) is deliberately absent, because no middleware
/// rewrites it from a header.
///
/// `axum::extract::Host` was previously in [`http_source_type_patterns`]; a
/// handler taking it is re-categorised rather than newly discovered.
fn proxy_derived_source_type_patterns() -> &'static [&'static str] {
    &[
        "axum::extract::Host",
        "axum_client_ip::InsecureClientIp",
        "axum_client_ip::SecureClientIp",
        "axum_client_ip::ClientIp",
        "axum_client_ip::RightmostXForwardedFor",
        "axum_client_ip::RightmostForwarded",
        "axum_client_ip::XRealIp",
    ]
}

fn http_route_attr_names() -> &'static [&'static str] {
    &[
        "get", "post", "put", "delete", "patch", "head", "options", "route", "routes", "handler",
        "endpoint", "oai", "method", "trace",
    ]
}

fn looks_like_http_payload_type(normalized: &str) -> bool {
    matches!(
        normalized,
        "String"
            | "&str"
            | "str"
            | "usize"
            | "u64"
            | "u32"
            | "u16"
            | "u8"
            | "isize"
            | "i64"
            | "i32"
            | "i16"
            | "i8"
            | "bool"
            | "PathBuf"
            | "Bytes"
    ) || normalized.starts_with("Option<")
        || normalized.starts_with("Vec<")
        || normalized.starts_with("HashMap<")
        || normalized.starts_with("BTreeMap<")
        || normalized.starts_with("serde_json::Value")
        || normalized.starts_with("Value")
}

fn looks_like_injected_framework_state(normalized: &str) -> bool {
    [
        "State<",
        "Extension<",
        "Data<",
        "Pool",
        "Client",
        "Connection",
        "Config",
        "Context",
    ]
    .iter()
    .any(|pattern| normalized.contains(pattern))
}

fn infer_param_source_categories(param_types: &[String]) -> BTreeMap<usize, String> {
    let mut sources = BTreeMap::new();
    for (index, ty) in param_types.iter().enumerate() {
        let normalized = ty.replace(' ', "");
        if proxy_derived_source_type_patterns()
            .iter()
            .any(|pattern| normalized.contains(pattern))
        {
            sources.insert(index, "proxy-derived".to_string());
        } else if http_source_type_patterns()
            .iter()
            .any(|pattern| normalized.contains(pattern))
        {
            sources.insert(index, "http-request".to_string());
        }
    }
    sources
}

fn infer_param_source_categories_with_attrs(
    sig: &Signature,
    attrs: &[syn::Attribute],
) -> BTreeMap<usize, String> {
    let param_types = function_parameter_types(sig);
    let mut sources = infer_param_source_categories(&param_types);
    let route_handler = attrs.iter().any(|attr| {
        let attr_path = path_to_string(attr.path());
        let name = last_segment(&attr_path);
        http_route_attr_names().contains(&name)
    });
    if route_handler {
        for (index, ty) in param_types.iter().enumerate() {
            let normalized = ty.replace(' ', "");
            if looks_like_http_payload_type(&normalized)
                && !looks_like_injected_framework_state(&normalized)
            {
                sources
                    .entry(index)
                    .or_insert_with(|| "http-request".to_string());
            }
        }
    }
    sources
}

fn inline_closure_source_category_for_call(
    callee_name: &str,
    index: usize,
) -> Option<&'static str> {
    let normalized = normalize_pattern_text(callee_name);
    // Only the first argument is the handler closure in either shape: the
    // whole-server form (`Iron::new(handler)`) and the per-route form
    // (`get(handler)`). Both hand the closure an HTTP request.
    let is_handler_position = index == 0
        && (matches!(normalized.as_str(), "Iron::new" | "iron::Iron::new")
            || matches!(
                last_segment(&normalized),
                "get"
                    | "post"
                    | "put"
                    | "delete"
                    | "patch"
                    | "options"
                    | "head"
                    | "route"
                    | "handler"
            ));
    is_handler_position.then_some("http-request")
}

fn inline_closure_source_category_for_method_call(
    method_name: &str,
    receiver: &Expr,
    index: usize,
) -> Option<&'static str> {
    if index > 0 {
        return None;
    }
    let normalized_receiver = receiver.to_token_stream().to_string().replace(' ', "");
    if matches!(method_name, "map" | "then" | "and_then")
        && [
            "warp::path::param()",
            "warp::query()",
            "warp::body::json()",
            "warp::body::form()",
        ]
        .iter()
        .any(|pattern| normalized_receiver.contains(pattern))
    {
        Some("http-request")
    } else {
        None
    }
}

/// Rewrites `static ref NAME: T = ...` to `static NAME: T = ...`.
///
/// `lazy_static!` and its relatives spell their bodies with a `ref` that is not
/// valid Rust, so the body cannot be parsed as-is. Dropping that one token
/// makes the initializer — usually where the interesting call lives, such as
/// `Regex::new` or a client constructor — recoverable.
/// Rewrites every position in an operation to one site. Evidence produced
/// inside an expansion is positioned at the invocation, because transcribed
/// tokens carry no positions of their own.
/// Every token in a stream, counting the contents of groups, so a large body
/// inside one pair of braces counts at its real size.
fn count_tokens(tokens: &proc_macro2::TokenStream) -> usize {
    // An explicit stack, because the nesting of an expansion is bounded by
    // the input and not by this function.
    let mut count = 0usize;
    let mut stack = vec![tokens.clone().into_iter()];
    while let Some(mut iter) = stack.pop() {
        while let Some(tree) = iter.next() {
            count += 1;
            if let TokenTree::Group(group) = tree {
                stack.push(iter);
                stack.push(group.stream().into_iter());
                break;
            }
        }
    }
    count
}

fn override_operation_position(operation: &mut Operation, position: &Position) {
    match operation {
        Operation::Assign { value, .. }
        | Operation::AssignField { value, .. }
        | Operation::AssignDeref { value, .. }
        | Operation::Expr(value)
        | Operation::Return(value) => override_expr_position(value, position),
    }
}

fn override_expr_position(expr: &mut SimpleExpr, position: &Position) {
    match expr {
        SimpleExpr::Var(_) | SimpleExpr::Literal { .. } => {}
        SimpleExpr::Call {
            position: at, args, ..
        } => {
            *at = position.clone();
            for arg in args {
                override_expr_position(arg, position);
            }
        }
        SimpleExpr::MethodCall {
            receiver,
            position: at,
            args,
            ..
        } => {
            *at = position.clone();
            override_expr_position(receiver, position);
            for arg in args {
                override_expr_position(arg, position);
            }
        }
        SimpleExpr::Compose(parts) => {
            for part in parts {
                override_expr_position(part, position);
            }
        }
        SimpleExpr::Field { base, .. } => override_expr_position(base, position),
        SimpleExpr::Reference { expr, .. } => override_expr_position(expr, position),
        SimpleExpr::Unknown => {}
    }
}

/// Collects the value expressions of a `serde_json::json!` body. The body is
/// JSON with Rust expressions for values, so objects contribute their
/// values, arrays their elements, and anything else must parse as one
/// expression. Returns false when the body does not read that way.
fn collect_json_values(tokens: &[TokenTree], out: &mut Vec<Expr>) -> bool {
    match tokens.first() {
        Some(TokenTree::Group(group)) => match group.delimiter() {
            proc_macro2::Delimiter::Brace => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                for entry in split_top_level_commas(&inner) {
                    // An object entry is `"key": value`; the key is a string
                    // literal and not Rust of its own.
                    let value = match (entry.first(), entry.get(1)) {
                        (Some(TokenTree::Literal(_)), Some(TokenTree::Punct(punct)))
                            if punct.as_char() == ':' =>
                        {
                            &entry[2..]
                        }
                        _ => &entry[..],
                    };
                    if value.is_empty() {
                        continue;
                    }
                    if !collect_json_values(value, out) {
                        return false;
                    }
                }
                true
            }
            proc_macro2::Delimiter::Bracket => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                for element in split_top_level_commas(&inner) {
                    if element.is_empty() {
                        continue;
                    }
                    if !collect_json_values(&element, out) {
                        return false;
                    }
                }
                true
            }
            _ => collect_json_expression(tokens, out),
        },
        _ => collect_json_expression(tokens, out),
    }
}

fn collect_json_expression(tokens: &[TokenTree], out: &mut Vec<Expr>) -> bool {
    let stream: proc_macro2::TokenStream = tokens.iter().cloned().collect();
    match syn::parse2::<Expr>(stream) {
        Ok(expression) => {
            out.push(expression);
            true
        }
        Err(_) => false,
    }
}

/// Splits a token slice on commas that sit outside every group.
fn split_top_level_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for token in tokens {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == ',' => {
                parts.push(std::mem::take(&mut current));
            }
            other => current.push(other.clone()),
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}

fn rewrite_static_ref_tokens(tokens: proc_macro2::TokenStream) -> proc_macro2::TokenStream {
    let mut output = proc_macro2::TokenStream::new();
    let mut after_static = false;
    for token in tokens {
        match &token {
            proc_macro2::TokenTree::Ident(ident) if after_static && ident == "ref" => {
                // Drop it, and stay out of `after_static` so `static ref ref`
                // (which cannot occur) is not treated specially.
                after_static = false;
                continue;
            }
            proc_macro2::TokenTree::Ident(ident) => {
                after_static = ident == "static";
            }
            proc_macro2::TokenTree::Group(group) => {
                after_static = false;
                let inner = rewrite_static_ref_tokens(group.stream());
                let mut rewritten = proc_macro2::Group::new(group.delimiter(), inner);
                rewritten.set_span(group.span());
                output.extend(std::iter::once(proc_macro2::TokenTree::Group(rewritten)));
                continue;
            }
            _ => after_static = false,
        }
        output.extend(std::iter::once(token));
    }
    output
}

/// The pseudo-callee a `write!`/`writeln!` macro lowers to. Which sink it is
/// depends on the writer's type (see the `write!#io` patterns): a file or a
/// socket is one, a `String` or a `fmt::Formatter` is not.
const WRITE_MACRO_CALLEE: &str = "write!#io";

/// The pseudo-call a `write!`/`writeln!` macro lowers to, from its raw tokens:
/// `[writer, values..]`, with the format string replaced by the variables its
/// inline placeholders name (`"{secret}"`). The position is the macro name's,
/// so the statement-form and expression-form records of one macro produce one
/// sink node.
fn write_macro_simple_expr(
    path: &str,
    tokens: &proc_macro2::TokenStream,
    span: proc_macro2::Span,
) -> Option<SimpleExpr> {
    if path != "write" && path != "writeln" {
        return None;
    }
    let args = Punctuated::<Expr, Token![,]>::parse_terminated
        .parse2(tokens.clone())
        .ok()?;
    let mut args_iter = args.into_iter();
    let writer = args_iter.next()?;
    let mut call_args = vec![simple_expr(&writer)];
    call_args.extend(format_macro_values(args_iter));
    let start = span.start();
    Some(SimpleExpr::Call {
        callee: WRITE_MACRO_CALLEE.to_string(),
        args: call_args,
        position: Position {
            filename: String::new(),
            line: start.line,
            column: start.column + 1,
        },
    })
}

/// The values a format-style macro interpolates: the arguments after the
/// format string, plus the variables its inline placeholders capture
/// (`format!("{name}")` reads `name` without passing it).
fn format_macro_values(mut args: impl Iterator<Item = Expr>) -> Vec<SimpleExpr> {
    let mut values = Vec::new();
    match args.next() {
        Some(Expr::Lit(ExprLit {
            lit: Lit::Str(template),
            ..
        })) => values.extend(
            inline_format_captures(&template.value())
                .into_iter()
                .map(SimpleExpr::Var),
        ),
        Some(other) => values.push(simple_expr(&other)),
        None => {}
    }
    values.extend(args.map(|arg| simple_expr(&arg)));
    values
}

/// Identifiers named by a format string's inline placeholders: `{name}`,
/// `{name:?}`, `{name:>8}`. Positional (`{0}`), empty (`{}`), and escaped
/// (`{{`) placeholders capture nothing.
fn inline_format_captures(template: &str) -> Vec<String> {
    let mut captures = Vec::new();
    let mut chars = template.chars().peekable();
    while let Some(character) = chars.next() {
        if character != '{' {
            continue;
        }
        if chars.peek() == Some(&'{') {
            chars.next();
            continue;
        }
        let mut name = String::new();
        for next in chars.by_ref() {
            if next == '}' || next == ':' {
                break;
            }
            name.push(next);
        }
        let name = name.trim();
        let is_identifier = name
            .chars()
            .next()
            .is_some_and(|first| first.is_alphabetic() || first == '_')
            && name
                .chars()
                .all(|character| character.is_alphanumeric() || character == '_');
        if is_identifier && !captures.iter().any(|seen| seen == name) {
            captures.push(name.to_string());
        }
    }
    captures
}

fn parse_macro_like_call(expr: &ExprMacro) -> Option<SimpleExpr> {
    // A `json!` value is the composite of everything inside it: a tainted
    // value reaching the body taints the value the macro builds.
    if path_to_string(&expr.mac.path) == "serde_json::json" {
        let trees: Vec<TokenTree> = expr.mac.tokens.clone().into_iter().collect();
        let mut values = Vec::new();
        if collect_json_values(&trees, &mut values) {
            return Some(SimpleExpr::Compose(
                values.iter().map(simple_expr).collect(),
            ));
        }
        return None;
    }
    if expr.mac.path.is_ident("write") || expr.mac.path.is_ident("writeln") {
        return write_macro_simple_expr(
            &path_to_string(&expr.mac.path),
            &expr.mac.tokens,
            expr.mac.path.span(),
        );
    }
    // `vec![a, b]` behaves like the tuple it builds for taint purposes:
    // a whole-container binding made of the elements' taints.
    if expr.mac.path.is_ident("vec") {
        let args = Punctuated::<Expr, Token![,]>::parse_terminated
            .parse2(expr.mac.tokens.clone())
            .ok()?;
        return Some(SimpleExpr::Compose(
            args.into_iter().map(|arg| simple_expr(&arg)).collect(),
        ));
    }
    if !expr.mac.path.is_ident("format") {
        return None;
    }

    let parser = Punctuated::<Expr, Token![,]>::parse_terminated;
    let args = parser.parse2(expr.mac.tokens.clone()).ok()?;
    let template = match args.first() {
        Some(Expr::Lit(ExprLit {
            lit: Lit::Str(value),
            ..
        })) => Some(value.value()),
        _ => None,
    };
    let callee = match template.as_deref() {
        Some(text) if text.contains('<') => "format!#html",
        // A statement assembled by string formatting is the SQL-injection
        // shape itself, so it marks the query sink it reaches as confidently
        // SQL even when the connection's type is unknown.
        Some(text) if looks_like_sql_text(text) => SQL_TEMPLATE_CALLEE,
        _ => "format!",
    };
    Some(SimpleExpr::Call {
        callee: callee.to_string(),
        args: format_macro_values(args.into_iter()),
        position: Position::default(),
    })
}

/// Whether a string literal reads as a SQL statement: a leading statement
/// keyword and a clause keyword after it (`SELECT .. FROM`, `DELETE FROM`,
/// `UPDATE .. SET`, `INSERT INTO`).
fn looks_like_sql_text(text: &str) -> bool {
    let upper = text.trim_start().to_ascii_uppercase();
    let words: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|word| !word.is_empty())
        .collect();
    let Some(first) = words.first() else {
        return false;
    };
    let clause = |names: &[&str]| words.iter().skip(1).any(|word| names.contains(word));
    match *first {
        "SELECT" => clause(&["FROM"]),
        "DELETE" => clause(&["FROM"]),
        "INSERT" | "REPLACE" => clause(&["INTO", "VALUES"]),
        "UPDATE" => clause(&["SET"]),
        "CREATE" | "DROP" | "ALTER" | "TRUNCATE" => clause(&["TABLE", "INDEX", "VIEW", "DATABASE"]),
        "WITH" => clause(&["SELECT", "INSERT", "UPDATE", "DELETE"]),
        _ => false,
    }
}

fn optional_crypto_evidence(crypto: &CryptoEvidence) -> Option<CryptoEvidence> {
    if crypto.libraries.is_empty()
        && crypto.components.is_empty()
        && crypto.materials.is_empty()
        && crypto.findings.is_empty()
    {
        None
    } else {
        Some(crypto.clone())
    }
}

fn classify_crypto_import_path(path: &str) -> Option<(&'static str, &'static str)> {
    let normalized = normalize_pattern_text(path).replace('-', "_");
    let root = normalized.split("::").next().unwrap_or(normalized.as_str());
    match root {
        "sha1" => Some(("sha1", "hash")),
        "sha2" => Some(("sha2", "hash")),
        "md5" => Some(("md5", "hash")),
        "blake3" => Some(("blake3", "hash")),
        "aes_gcm" => Some(("aes_gcm", "aead")),
        "aes_gcm_siv" => Some(("aes_gcm_siv", "aead")),
        "chacha20poly1305" => Some(("chacha20poly1305", "aead")),
        "hmac" => Some(("hmac", "mac")),
        "argon2" => Some(("argon2", "kdf")),
        "pbkdf2" => Some(("pbkdf2", "kdf")),
        "scrypt" => Some(("scrypt", "kdf")),
        "hkdf" => Some(("hkdf", "kdf")),
        "jsonwebtoken" => Some(("jsonwebtoken", "token")),
        "rustls" => Some(("rustls", "protocol")),
        "tokio_rustls" => Some(("tokio_rustls", "protocol")),
        "native_tls" => Some(("native_tls", "protocol")),
        "openssl" => Some(("openssl", "protocol")),
        "x509_parser" => Some(("x509_parser", "certificate")),
        "webpki" => Some(("webpki", "certificate")),
        "rustls_pemfile" => Some(("rustls_pemfile", "certificate")),
        "rcgen" => Some(("rcgen", "certificate")),
        "rsa" => Some(("rsa", "asymmetric")),
        "p256" => Some(("p256", "asymmetric")),
        "p384" => Some(("p384", "asymmetric")),
        "k256" => Some(("k256", "asymmetric")),
        "ed25519_dalek" => Some(("ed25519_dalek", "asymmetric")),
        "x25519_dalek" => Some(("x25519_dalek", "asymmetric")),
        "ring" if normalized.contains("::aead") => Some(("ring", "aead")),
        "ring" if normalized.contains("::digest") => Some(("ring", "hash")),
        "ring" if normalized.contains("::signature") || normalized.contains("::agreement") => {
            Some(("ring", "asymmetric"))
        }
        "ring" => Some(("ring", "crypto")),
        _ => None,
    }
}

fn classify_stable_crypto_call(
    callee: &str,
    receiver_text: Option<&str>,
) -> Option<StableCryptoRule> {
    let normalized = normalize_pattern_text(callee);
    let receiver = receiver_text
        .map(normalize_pattern_text)
        .unwrap_or_default();

    if normalized.ends_with("sha2::Sha256::digest") || normalized.ends_with("Sha256::digest") {
        Some(StableCryptoRule {
            kind: "hash",
            algorithm: "SHA-256",
            provider: "sha2",
            operation: "digest",
            symbol: "sha2::Sha256::digest",
            finding: None,
        })
    } else if normalized.ends_with("sha2::Sha512::digest") || normalized.ends_with("Sha512::digest")
    {
        Some(StableCryptoRule {
            kind: "hash",
            algorithm: "SHA-512",
            provider: "sha2",
            operation: "digest",
            symbol: "sha2::Sha512::digest",
            finding: None,
        })
    } else if normalized.ends_with("sha1::Sha1::digest") || normalized.ends_with("Sha1::digest") {
        Some(StableCryptoRule {
            kind: "hash",
            algorithm: "SHA-1",
            provider: "sha1",
            operation: "digest",
            symbol: "sha1::Sha1::digest",
            finding: Some(("weak-crypto", "high", "SHA-1 usage detected")),
        })
    } else if normalized.ends_with("md5::compute") {
        Some(StableCryptoRule {
            kind: "hash",
            algorithm: "MD5",
            provider: "md5",
            operation: "digest",
            symbol: "md5::compute",
            finding: Some(("weak-crypto", "high", "MD5 usage detected")),
        })
    } else if normalized.ends_with("blake3::hash") {
        Some(StableCryptoRule {
            kind: "hash",
            algorithm: "BLAKE3",
            provider: "blake3",
            operation: "digest",
            symbol: "blake3::hash",
            finding: None,
        })
    } else if normalized.ends_with("ring::digest::digest") || normalized == "digest" {
        Some(StableCryptoRule {
            kind: "hash",
            algorithm: "SHA-256",
            provider: "ring",
            operation: "digest",
            symbol: "ring::digest::digest",
            finding: None,
        })
    } else if normalized.ends_with("Aes256Gcm::new_from_slice")
        || normalized.ends_with("aes_gcm::Aes256Gcm::new_from_slice")
        || normalized.ends_with("aes_gcm::aead::KeyInit::new_from_slice")
    {
        Some(StableCryptoRule {
            kind: "aead",
            algorithm: "AES-GCM",
            provider: "aes_gcm",
            operation: "key-init",
            symbol: "aes_gcm::aead::KeyInit::new_from_slice",
            finding: None,
        })
    } else if normalized.ends_with("ChaCha20Poly1305::new_from_slice")
        || normalized.ends_with("chacha20poly1305::ChaCha20Poly1305::new_from_slice")
        || normalized.ends_with("chacha20poly1305::aead::KeyInit::new_from_slice")
    {
        Some(StableCryptoRule {
            kind: "aead",
            algorithm: "ChaCha20-Poly1305",
            provider: "chacha20poly1305",
            operation: "key-init",
            symbol: "chacha20poly1305::aead::KeyInit::new_from_slice",
            finding: None,
        })
    } else if normalized.ends_with("ring::aead::UnboundKey::new")
        || normalized.ends_with("UnboundKey::new")
    {
        Some(StableCryptoRule {
            kind: "aead",
            algorithm: "Ring-AEAD",
            provider: "ring",
            operation: "key-init",
            symbol: "ring::aead::UnboundKey::new",
            finding: None,
        })
    } else if (normalized.contains("Hmac<") || normalized.ends_with("Hmac::new_from_slice"))
        && normalized.ends_with("new_from_slice")
    {
        Some(StableCryptoRule {
            kind: "mac",
            algorithm: if normalized.contains("Sha256") {
                "HMAC-SHA256"
            } else {
                "HMAC"
            },
            provider: "hmac",
            operation: "key-init",
            symbol: "hmac::Mac::new_from_slice",
            finding: None,
        })
    } else if normalized == "pbkdf2_hmac"
        || normalized.ends_with("::pbkdf2_hmac")
        || normalized.starts_with("pbkdf2_hmac::<")
    {
        Some(StableCryptoRule {
            kind: "kdf",
            algorithm: if normalized.contains("Sha256") {
                "PBKDF2-HMAC-SHA256"
            } else {
                "PBKDF2"
            },
            provider: "pbkdf2",
            operation: "derive",
            symbol: "pbkdf2::pbkdf2_hmac",
            finding: None,
        })
    } else if normalized.ends_with("EncodingKey::from_secret")
        || normalized.ends_with("jsonwebtoken::EncodingKey::from_secret")
    {
        Some(StableCryptoRule {
            kind: "token",
            algorithm: "JWT",
            provider: "jsonwebtoken",
            operation: "encode-key",
            symbol: "jsonwebtoken::EncodingKey::from_secret",
            finding: None,
        })
    } else if normalized.ends_with("ClientConfig::builder")
        || normalized.ends_with("ServerConfig::builder")
        || normalized.ends_with("rustls::ClientConfig::builder")
        || normalized.ends_with("rustls::ServerConfig::builder")
    {
        Some(StableCryptoRule {
            kind: "protocol",
            algorithm: "TLS",
            provider: "rustls",
            operation: "config-builder",
            symbol: "rustls::ClientConfig::builder",
            finding: None,
        })
    } else if normalized.ends_with("rsa::RsaPrivateKey::new")
        || normalized.ends_with("RsaPrivateKey::new")
    {
        Some(StableCryptoRule {
            kind: "asymmetric",
            algorithm: "RSA",
            provider: "rsa",
            operation: "keygen",
            symbol: "rsa::RsaPrivateKey::new",
            finding: None,
        })
    } else if normalized.ends_with("ed25519_dalek::SigningKey::from_bytes")
        || normalized.ends_with("SigningKey::from_bytes")
    {
        Some(StableCryptoRule {
            kind: "asymmetric",
            algorithm: "Ed25519",
            provider: "ed25519_dalek",
            operation: "key-init",
            symbol: "ed25519_dalek::SigningKey::from_bytes",
            finding: None,
        })
    } else if normalized == "hash_password"
        && (receiver.contains("Argon2::default()")
            || receiver.contains("argon2::Argon2::default()"))
    {
        Some(StableCryptoRule {
            kind: "kdf",
            algorithm: "Argon2",
            provider: "argon2",
            operation: "hash-password",
            symbol: "argon2::Argon2::hash_password",
            finding: None,
        })
    } else {
        None
    }
}

fn looks_like_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "key", "secret", "password", "token", "nonce", "salt", "iv", "seed",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn classify_secret_name_kind(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.contains("nonce") || lower.contains("salt") || lower == "iv" {
        "nonce"
    } else if lower.contains("key")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
    {
        "key"
    } else {
        "material"
    }
}

fn built_in_sanitizer_patterns() -> &'static [&'static str] {
    &[
        "ammonia::clean",
        "clean",
        "html_escape::encode_safe",
        "encode_safe",
        "html_escape::encode_text",
        "v_htmlescape::escape",
        "bind",
        "push_bind",
        "push_values",
        "params",
        "params_from_iter",
    ]
}

fn is_sanitizer_call(callee: &str) -> bool {
    let normalized = normalize_pattern_text(callee);
    built_in_sanitizer_patterns()
        .iter()
        .any(|pattern| pattern_matches_callee(&normalized, pattern))
}

fn method_call_callee(receiver: &Expr, method: &str) -> String {
    let receiver_text = receiver.to_token_stream().to_string().replace(' ', "");
    if method == "body" && receiver_text.contains("HttpResponse") {
        return "HttpResponse::body".to_string();
    }
    if method == "body"
        && (receiver_text.contains("Response::builder")
            || receiver_text.contains("http::Response::builder"))
    {
        return "Response::body".to_string();
    }
    if method == "html" && receiver_text.contains("warp::reply") {
        return "warp::reply::html".to_string();
    }
    method.to_string()
}

/// Extract `(tx_name, rx_name)` from a 2-element tuple pattern, when both
/// elements are simple identifiers (the `let (tx, rx) = ...` shape). Used
/// by the channel-pair discovery in P4.2.
fn channel_pair_names(pat: &syn::PatTuple) -> Option<(String, String)> {
    let mut elems = pat.elems.iter();
    let tx = match elems.next()? {
        Pat::Ident(ident) => ident.ident.to_string(),
        _ => return None,
    };
    let rx = match elems.next()? {
        Pat::Ident(ident) => ident.ident.to_string(),
        _ => return None,
    };
    if elems.next().is_some() {
        return None;
    }
    Some((tx, rx))
}

/// True when the local initializer looks like a channel construction:
/// `channel()`, `mpsc::channel()`, `unbounded()`, `sync_channel(...)`, etc.
/// Conservative — only matches the bare-call shape whose callee last
/// segment is one of the recognized constructor names.
fn channel_construction(init: &syn::LocalInit) -> bool {
    let expr = &init.expr;
    let callee = match expr.as_ref() {
        Expr::Call(ExprCall { func, .. }) => callee_text_from_expr(func),
        _ => return false,
    };
    let last = last_segment(&callee);
    matches!(
        last,
        "channel" | "sync_channel" | "unbounded_channel" | "unbounded" | "bounded"
    )
}

fn signature_text(sig: &Signature) -> String {
    let mut text = sig.to_token_stream().to_string();
    if let ReturnType::Default = sig.output {
        text = text.replace(" ->", "");
    }
    text
}

/// The key [`SourceCollector::local_type_names`] stores a type under.
fn module_item_key(module_path: &[String], name: &str) -> String {
    let mut key = module_path.join("::");
    key.push_str("::");
    key.push_str(name);
    key
}

/// A `use` path or a written type path made absolute: `crate::` becomes
/// the crate's own name, `self::` the module the path is written in, and
/// each leading `super::` one module up. Any other path is returned as is,
/// since it already starts at a crate.
fn absolute_item_path(path: &str, module_path: &[String], crate_path: &str) -> String {
    let path = path.strip_prefix("::").unwrap_or(path);
    if let Some(rest) = path.strip_prefix("crate::") {
        return format!("{crate_path}::{rest}");
    }
    let mut base: Vec<&str> = module_path.iter().map(String::as_str).collect();
    let mut rest = path;
    let mut relative = false;
    if let Some(after) = rest.strip_prefix("self::") {
        rest = after;
        relative = true;
    }
    while let Some(after) = rest.strip_prefix("super::") {
        base.pop();
        rest = after;
        relative = true;
    }
    if !relative {
        return path.to_string();
    }
    let mut segments = vec![crate_path];
    segments.extend(base);
    segments.push(rest);
    segments.join("::")
}

fn qualify_name(file_ctx: &FileContext, receiver: Option<&str>, name: &str) -> String {
    let mut segments = vec![file_ctx.crate_path.clone()];
    segments.extend(file_ctx.module_path.clone());
    if let Some(receiver) = receiver {
        segments.push(receiver.to_string());
    }
    segments.push(name.to_string());
    segments.join("::")
}

pub(crate) fn position_from_span(file_path: &str, span: Span) -> Position {
    let start = span.start();
    Position {
        filename: file_path.to_string(),
        line: start.line,
        column: start.column + 1,
    }
}

fn span_key(span: Span) -> String {
    let start = span.start();
    format!("{}:{}", start.line, start.column + 1)
}

/// Finds the macro invocations in expression position inside a body, and those
/// in the comma-separated arguments of a standard-library macro such as
/// `format!`, which the walk reads as expressions too.
#[derive(Default)]
struct MacroFinder {
    found: Vec<syn::Macro>,
    depth: usize,
}

impl<'ast> Visit<'ast> for MacroFinder {
    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        self.found.push(node.mac.clone());
        let path = path_to_string(&node.mac.path);
        let is_std = path
            .strip_prefix("std::")
            .or_else(|| path.strip_prefix("core::"))
            .unwrap_or(&path);
        if self.depth < 8
            && macro_expand::is_std_macro(is_std)
            && let Ok(arguments) =
                Punctuated::<Expr, Token![,]>::parse_terminated.parse2(node.mac.tokens.clone())
        {
            self.depth += 1;
            for argument in &arguments {
                self.visit_expr(argument);
            }
            self.depth -= 1;
        }
    }

    fn visit_item(&mut self, _: &'ast Item) {}
}

thread_local! {
    /// The value of an expression-position workspace macro invocation, as the
    /// simplified expression its expansion parses to, keyed by
    /// [`expansion_value_key`]. `simple_expr` runs on the enclosing statement
    /// before the collector walks the invocation, so the collector expands
    /// such invocations ahead of the statement and leaves their values here.
    static EXPANDED_VALUES: std::cell::RefCell<HashMap<(usize, usize, usize, u64), SimpleExpr>> =
        std::cell::RefCell::new(HashMap::new());
    /// The sequence number of the expansion being visited, zero for
    /// hand-written code. Part of the key, because tokens of two expansions
    /// can share a transcriber position.
    static EXPANSION_SEQUENCE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Identifies one macro invocation within one file: the expansion it sits in,
/// its start, and a hash of its tokens, since the copies of one template item
/// that a repetition produces share a start.
fn expansion_value_key(mac: &syn::Macro, sequence: usize) -> (usize, usize, usize, u64) {
    use std::hash::{Hash, Hasher};
    let start = mac.path.span().start();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    mac.tokens.to_string().hash(&mut hasher);
    (sequence, start.line, start.column, hasher.finish())
}

fn expanded_value(mac: &syn::Macro) -> Option<SimpleExpr> {
    let key = expansion_value_key(mac, EXPANSION_SEQUENCE.with(std::cell::Cell::get));
    EXPANDED_VALUES.with(|values| values.borrow().get(&key).cloned())
}

fn simple_expr(expr: &Expr) -> SimpleExpr {
    match expr {
        Expr::Path(ExprPath { path, .. }) => SimpleExpr::Var(path_to_string(path)),
        Expr::Call(ExprCall { func, args, .. }) => {
            let span = func.span();
            let start = span.start();
            SimpleExpr::Call {
                callee: callee_text_from_expr(func),
                args: args.iter().map(simple_expr).collect(),
                position: Position {
                    filename: String::new(),
                    line: start.line,
                    column: start.column + 1,
                },
            }
        }
        Expr::MethodCall(ExprMethodCall {
            receiver,
            method,
            args,
            ..
        }) => {
            let span = method.span();
            let start = span.start();
            let callee_name = method_call_callee(receiver, &method.to_string());
            // A combinator whose result can be its closure's return value
            // (`opt.unwrap_or_else(|| env::var(..))`) reads that value
            // through the closure's tail expression; any other closure
            // argument is opaque here and analyzed as its own record.
            let closure_value = CLOSURE_VALUE_METHODS.contains(&method.to_string().as_str());
            let all_args = args
                .iter()
                .map(|arg| match arg {
                    Expr::Closure(closure) if closure_value => closure_value_expr(closure),
                    other => simple_expr(other),
                })
                .collect::<Vec<_>>();
            SimpleExpr::MethodCall {
                receiver: Box::new(simple_expr(receiver)),
                method: callee_name.clone(),
                args: all_args,
                position: Position {
                    filename: String::new(),
                    line: start.line,
                    column: start.column + 1,
                },
            }
        }
        Expr::Reference(ExprReference {
            expr, mutability, ..
        }) => SimpleExpr::Reference {
            expr: Box::new(simple_expr(expr)),
            mutable: mutability.is_some(),
        },
        Expr::Paren(ExprParen { expr, .. }) => simple_expr(expr),
        Expr::Field(ExprField { base, member, .. }) => SimpleExpr::Field {
            base: Box::new(simple_expr(base)),
            field: member_from_expr(member),
        },
        Expr::Return(ExprReturn {
            expr: Some(expr), ..
        }) => simple_expr(expr),
        Expr::Block(ExprBlock { block, .. }) => block
            .stmts
            .last()
            .map(stmt_tail_expr)
            .unwrap_or(SimpleExpr::Unknown),
        Expr::Tuple(ExprTuple { elems, .. }) if elems.len() == 1 => simple_expr(&elems[0]),
        Expr::Tuple(ExprTuple { elems, .. }) => {
            SimpleExpr::Compose(elems.iter().map(simple_expr).collect())
        }
        // An array literal holds its elements the way `vec![..]` does:
        // `[a, b].join("-")` and `.args(["-c", &t])` read them back out.
        Expr::Array(syn::ExprArray { elems, .. }) if elems.len() == 1 => simple_expr(&elems[0]),
        Expr::Array(syn::ExprArray { elems, .. }) => {
            SimpleExpr::Compose(elems.iter().map(simple_expr).collect())
        }
        Expr::Repeat(syn::ExprRepeat { expr, .. }) => simple_expr(expr),
        // `if let PAT = value` / `while let PAT = value`: the condition's data
        // is the scrutinee's, and the bindings are recorded by the visitor.
        Expr::Let(syn::ExprLet { expr, .. }) => simple_expr(expr),
        Expr::Await(syn::ExprAwait { base, .. }) => simple_expr(base),
        Expr::Macro(expr_macro) => expanded_value(&expr_macro.mac)
            .or_else(|| parse_macro_like_call(expr_macro))
            .unwrap_or(SimpleExpr::Unknown),
        Expr::Lit(lit) => SimpleExpr::Literal {
            text: match &lit.lit {
                Lit::Str(lit_str) => lit_str.value(),
                _ => String::new(),
            },
        },
        Expr::If(syn::ExprIf {
            cond,
            then_branch,
            else_branch,
            ..
        }) => {
            let mut items = vec![
                simple_expr(cond),
                then_branch
                    .stmts
                    .last()
                    .map(stmt_tail_expr)
                    .unwrap_or(SimpleExpr::Unknown),
            ];
            if let Some((_, else_expr)) = else_branch {
                items.push(simple_expr(else_expr));
            }
            SimpleExpr::Compose(items)
        }
        Expr::Match(syn::ExprMatch { expr, arms, .. }) => {
            let mut items = vec![simple_expr(expr)];
            items.extend(arms.iter().map(|arm| simple_expr(&arm.body)));
            SimpleExpr::Compose(items)
        }
        Expr::Try(syn::ExprTry { expr, .. }) => simple_expr(expr),
        Expr::Binary(syn::ExprBinary { left, right, .. }) => {
            SimpleExpr::Compose(vec![simple_expr(left), simple_expr(right)])
        }
        Expr::Cast(syn::ExprCast { expr, .. }) => simple_expr(expr),
        Expr::Index(syn::ExprIndex { expr, .. }) => simple_expr(expr),
        Expr::Unary(syn::ExprUnary {
            op: syn::UnOp::Deref(_),
            expr,
            ..
        }) => simple_expr(expr),
        Expr::Unary(syn::ExprUnary { expr, .. }) => simple_expr(expr),
        Expr::Assign(syn::ExprAssign { left, right, .. }) => {
            if let Expr::Field(field_expr) = &**left
                && let Some(_base) = extract_path_name(&field_expr.base)
            {
                let _result = simple_expr(right);
                SimpleExpr::Compose(vec![
                    SimpleExpr::Field {
                        base: Box::new(simple_expr(&field_expr.base)),
                        field: member_from_expr(&field_expr.member),
                    },
                    simple_expr(right),
                ])
            } else {
                SimpleExpr::Compose(vec![simple_expr(left), simple_expr(right)])
            }
        }
        Expr::Group(syn::ExprGroup { expr, .. }) => simple_expr(expr),
        Expr::Struct(syn::ExprStruct { fields, .. }) => {
            let items: Vec<SimpleExpr> = fields
                .iter()
                .map(|field| simple_expr(&field.expr))
                .collect();
            if items.len() == 1 {
                items.into_iter().next().unwrap_or(SimpleExpr::Unknown)
            } else {
                SimpleExpr::Compose(items)
            }
        }
        _ => SimpleExpr::Unknown,
    }
}

fn stmt_tail_expr(stmt: &Stmt) -> SimpleExpr {
    match stmt {
        Stmt::Expr(expr, _) => simple_expr(expr),
        _ => SimpleExpr::Unknown,
    }
}

fn block_tail_expr(block: &syn::Block) -> Option<SimpleExpr> {
    match block.stmts.last() {
        Some(Stmt::Expr(expr, _)) if !matches!(expr, Expr::Return(_)) => Some(simple_expr(expr)),
        _ => None,
    }
}

fn callee_text_from_expr(expr: &Expr) -> String {
    match expr {
        Expr::Path(ExprPath { path, .. }) => path_to_string(path),
        other => other.to_token_stream().to_string(),
    }
}

/// The parts of a fully qualified call expression, as written:
/// `<T as Trait<A>>::m(..)` carries a self type (`T`) and a trait with its
/// arguments, and `Trait::<A>::m(..)` a trait whose first segment carries a
/// turbofish. Everything else is `None`.
fn qualified_trait_call_parts(func: &Expr) -> Option<QualifiedTraitCall> {
    let Expr::Path(ExprPath { qself, path, .. }) = func else {
        return None;
    };
    let segment_text = |segment: &syn::PathSegment| {
        let arguments = match &segment.arguments {
            syn::PathArguments::None => String::new(),
            other => compact_type_text(&other.to_token_stream().to_string()),
        };
        format!("{}{}", segment.ident, arguments)
    };
    if let Some(qself) = qself {
        let position = qself.position.min(path.segments.len());
        let trait_with_args = path
            .segments
            .iter()
            .take(position)
            .map(segment_text)
            .collect::<Vec<_>>()
            .join("::");
        let method = path
            .segments
            .iter()
            .skip(position)
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        if trait_with_args.is_empty() || method.is_empty() {
            return None;
        }
        return Some(QualifiedTraitCall {
            self_type: Some(compact_type_text(&qself.ty.to_token_stream().to_string())),
            trait_with_args,
            method,
        });
    }
    // `Trait::<A>::m(..)`: the first segment carries a turbofish, and at
    // least one further segment names the method.
    let mut segments = path.segments.iter();
    let first = segments.next()?;
    let syn::PathArguments::AngleBracketed(_) = &first.arguments else {
        return None;
    };
    segments.next()?;
    let method = path
        .segments
        .iter()
        .skip(1)
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    Some(QualifiedTraitCall {
        self_type: None,
        trait_with_args: segment_text(first),
        method,
    })
}

fn path_to_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

/// Type text with the spaces a token stream puts between tokens removed,
/// except a space between two words (`&'a str`, `dyn Trait`), which is
/// part of the type.
fn compact_type_text(text: &str) -> String {
    let is_word = |ch: char| ch.is_alphanumeric() || ch == '_';
    let chars: Vec<char> = text.trim().chars().collect();
    let mut out = String::with_capacity(chars.len());
    for (index, &ch) in chars.iter().enumerate() {
        if ch.is_whitespace() {
            let before = out.chars().last();
            let after = chars[index + 1..].iter().find(|next| !next.is_whitespace());
            if before.is_some_and(is_word)
                && after.is_some_and(|next| is_word(*next) || *next == '\'')
                && !out.ends_with(' ')
            {
                out.push(' ');
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// A path as written, with each segment's generic arguments kept
/// (`ToJson<ApiCtx>`), whitespace-normalized.
fn path_with_arguments_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| {
            let arguments = match &segment.arguments {
                syn::PathArguments::None => String::new(),
                other => compact_type_text(&other.to_token_stream().to_string()),
            };
            format!("{}{}", segment.ident, arguments)
        })
        .collect::<Vec<_>>()
        .join("::")
}

/// A trait path's generic arguments as written (`ApiCtx` of
/// `ToJson<ApiCtx>`), split on top-level commas. Qualified arguments keep
/// their paths, so both sides of a comparison see the same spelling.
fn trait_argument_texts(trait_text: &str) -> Vec<String> {
    let Some(open) = trait_text.find('<') else {
        return Vec::new();
    };
    let Some(close) = trait_text.rfind('>').filter(|close| *close > open) else {
        return Vec::new();
    };
    let inner = &trait_text[open + 1..close];
    let mut arguments = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, ch) in inner.char_indices() {
        match ch {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if !inner[start..index].trim().is_empty() {
                    arguments.push(compact_type_text(&inner[start..index]));
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    if !inner[start..].trim().is_empty() {
        arguments.push(compact_type_text(&inner[start..]));
    }
    arguments
}

/// The trait bounds a generic parameter list and its `where` clause put on
/// each type parameter, with the traits' generic arguments as written.
fn generic_bound_texts(generics: &syn::Generics) -> Vec<(String, Vec<String>)> {
    let trait_bounds = |bounds: &syn::punctuated::Punctuated<
        syn::TypeParamBound,
        syn::Token![+],
    >| {
        bounds
            .iter()
            .filter_map(|bound| match bound {
                syn::TypeParamBound::Trait(bound) => Some(path_with_arguments_text(&bound.path)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for param in &generics.params {
        if let syn::GenericParam::Type(param) = param {
            let bounds = trait_bounds(&param.bounds);
            if !bounds.is_empty() {
                out.push((param.ident.to_string(), bounds));
            }
        }
    }
    if let Some(where_clause) = &generics.where_clause {
        for predicate in &where_clause.predicates {
            if let syn::WherePredicate::Type(predicate) = predicate
                && let syn::Type::Path(bounded) = &predicate.bounded_ty
                && bounded.qself.is_none()
                && let Some(ident) = bounded.path.get_ident()
            {
                let bounds = trait_bounds(&predicate.bounds);
                if !bounds.is_empty() {
                    out.push((ident.to_string(), bounds));
                }
            }
        }
    }
    out
}

/// A signature's own generic type parameters, by name.
fn sig_generic_params(generics: &syn::Generics) -> Vec<String> {
    generics
        .params
        .iter()
        .filter_map(|param| match param {
            syn::GenericParam::Type(param) => Some(param.ident.to_string()),
            _ => None,
        })
        .collect()
}

fn extract_path_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(ExprPath { path, .. }) => path.get_ident().map(|ident| ident.to_string()),
        Expr::Field(ExprField { base, .. }) => extract_path_name(base),
        _ => None,
    }
}

fn member_from_expr(member: &syn::Member) -> String {
    match member {
        syn::Member::Named(ident) => ident.to_string(),
        syn::Member::Unnamed(index) => format!("field_{}", index.index),
    }
}

fn build_trait_impl_index(analyzed_files: &[AnalyzedFile]) -> TraitImplIndex {
    let mut trait_to_impl_methods: HashMap<String, Vec<String>> = HashMap::new();
    let mut method_to_impls: HashMap<String, Vec<String>> = HashMap::new();
    let mut blanket_method_to_impls: HashMap<String, Vec<String>> = HashMap::new();
    let mut non_object_safe: HashMap<String, Vec<String>> = HashMap::new();
    let mut method_impls: HashMap<String, ImplMethodFacts> = HashMap::new();

    for file in analyzed_files {
        for record in &file.trait_def_records {
            if !record.non_object_safety_reasons.is_empty() {
                non_object_safe
                    .entry(record.name.clone())
                    .or_default()
                    .extend(record.non_object_safety_reasons.iter().cloned());
            }
        }
        for record in &file.trait_impl_records {
            // Keyed by the trait's last path segment, the same token a
            // receiver's type reduces to, so `impl fmt::Display` and
            // `impl Display` land under one key.
            let trait_key = last_segment(&record.trait_name).to_string();
            for (method_id, method_name) in record.method_ids.iter().zip(record.method_names.iter())
            {
                trait_to_impl_methods
                    .entry(trait_key.clone())
                    .or_default()
                    .push(method_id.clone());
                method_to_impls
                    .entry(last_segment(method_name).to_string())
                    .or_default()
                    .push(method_id.clone());
                method_to_impls
                    .entry(method_name.clone())
                    .or_default()
                    .push(method_id.clone());
                method_impls.insert(
                    method_id.clone(),
                    ImplMethodFacts {
                        trait_name: trait_key.clone(),
                        trait_args: record.trait_args.clone(),
                        impl_generic_params: record.impl_generic_params.clone(),
                        impl_type: record.impl_type.clone(),
                        impl_type_qualified: record.impl_type_qualified.clone(),
                    },
                );
                if record.is_blanket {
                    blanket_method_to_impls
                        .entry(last_segment(method_name).to_string())
                        .or_default()
                        .push(method_id.clone());
                }
            }
        }
    }

    TraitImplIndex {
        trait_to_impl_methods,
        method_to_impls,
        blanket_method_to_impls,
        non_object_safe,
        method_impls,
    }
}

fn build_call_graph(
    functions: &[FunctionRecord],
    trait_index: &TraitImplIndex,
    field_types: &HashMap<String, String>,
    field_element_types: &HashMap<String, String>,
    local_types: &HashSet<String>,
    max_call_candidates: usize,
) -> CallGraph {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut diagnostics = Vec::new();
    // Ambiguous call sites whose candidate list was truncated, reported once in
    // aggregate: one diagnostic per site would itself be tens of thousands of
    // records on a large workspace.
    let mut truncated_sites = 0usize;
    let mut truncated_candidates = 0usize;
    let local_index = build_local_position_index(functions);
    let return_types = ReturnTypeIndex::build(functions);
    let mut seen_nodes = HashSet::new();
    // Per-function receiver-type bindings cache (P1.2). Computed lazily inside
    // the loop because most functions never benefit (no method calls).
    let mut type_bindings_cache: HashMap<String, HashMap<String, String>> = HashMap::new();
    // Element types of a function's own bindings, consulted when an indexed
    // receiver (`stores[i]`) dispatches on the element rather than the
    // container.
    let mut element_bindings_cache: HashMap<String, HashMap<String, String>> = HashMap::new();
    // Bindings whose written type is a trait object, per function. Only these
    // may take the `dyn` dispatch path — the same reduced token also stands for
    // an `impl Trait` parameter, which dispatches statically. The written type
    // text travels alongside, because its generic arguments are what
    // disambiguates the impls of the trait.
    let mut dyn_bindings_cache: HashMap<String, HashSet<String>> = HashMap::new();
    let mut dyn_type_texts_cache: HashMap<String, HashMap<String, String>> = HashMap::new();
    // The resolution paths carry id handles; the interner holds their texts
    // and the position of each id that names a record.
    let interner = FunctionIdInterner::build(functions, trait_index);
    let name_facts = build_function_name_facts(functions);
    // The trait indexes are read by method and trait name; their id lists
    // are interned once here instead of per call site.
    let trait_method_candidates: HashMap<&str, std::sync::Arc<Vec<u32>>> = trait_index
        .method_to_impls
        .iter()
        .map(|(method, ids)| {
            (
                method.as_str(),
                std::sync::Arc::new(ids.iter().map(|id| interner.handle_of(id)).collect()),
            )
        })
        .collect();
    let blanket_method_candidates: HashMap<&str, std::sync::Arc<Vec<u32>>> = trait_index
        .blanket_method_to_impls
        .iter()
        .map(|(method, ids)| {
            (
                method.as_str(),
                std::sync::Arc::new(ids.iter().map(|id| interner.handle_of(id)).collect()),
            )
        })
        .collect();
    let trait_dispatch_sets: HashMap<&str, std::sync::Arc<HashSet<u32>>> = trait_index
        .trait_to_impl_methods
        .iter()
        .map(|(trait_name, ids)| {
            (
                trait_name.as_str(),
                std::sync::Arc::new(
                    ids.iter()
                        .map(|id| interner.handle_of(id))
                        .collect::<HashSet<u32>>(),
                ),
            )
        })
        .collect();
    // Resolve a candidate's decl id back to its qualified name so truncated
    // candidate lists sort by it as they did. Built once.
    let id_to_qualified: HashMap<&str, &str> = functions
        .iter()
        .map(|f| {
            (
                f.declaration.id.as_str(),
                f.declaration.qualified_name.as_str(),
            )
        })
        .collect();
    let context = ResolutionContext {
        local_index: &local_index,
        trait_index,
        trait_method_candidates: &trait_method_candidates,
        blanket_method_candidates: &blanket_method_candidates,
        trait_dispatch_sets: &trait_dispatch_sets,
        interner: &interner,
        name_facts: &name_facts,
        field_types,
        field_element_types,
        return_types: &return_types,
        local_types,
    };
    let mut method_candidates_cache: HashMap<String, MethodCandidates> = HashMap::new();

    // Helper closures borrow `nodes`/`seen_nodes` mutably, so they live inline.
    for function in functions {
        if seen_nodes.insert(function.declaration.id.clone()) {
            nodes.push(CallGraphNode {
                id: function.declaration.id.clone(),
                name: function.declaration.name.clone(),
                qualified_name: function.declaration.qualified_name.clone(),
                canonical_name: rusi_schema::canonical_name(&function.declaration.qualified_name),
                kind: function.declaration.kind.clone(),
                package_path: function.package_path.clone(),
                purl: String::new(),
                file_path: function.file_path.clone(),
                local: true,
                external: false,
                receiver: function.declaration.receiver.clone(),
                position: function.declaration.position.clone(),
            });
        }

        let bindings = type_bindings_cache
            .entry(function.declaration.id.clone())
            .or_insert_with(|| {
                infer_type_bindings(function, field_types, field_element_types, &return_types)
            });
        let element_bindings = element_bindings_cache
            .entry(function.declaration.id.clone())
            .or_insert_with(|| infer_element_bindings(function));
        let dyn_bindings = dyn_bindings_cache
            .entry(function.declaration.id.clone())
            .or_insert_with(|| trait_object_binding_names(function));
        let dyn_type_texts = dyn_type_texts_cache
            .entry(function.declaration.id.clone())
            .or_insert_with(|| trait_object_binding_types(function));

        for call in &function.direct_calls {
            let candidates = resolve_call_targets(
                call,
                &function.package_path,
                &context,
                bindings,
                element_bindings,
                dyn_bindings,
                dyn_type_texts,
                &function.generic_params,
                &mut method_candidates_cache,
            );

            if candidates.is_empty() {
                // An empty resolution from a `dyn` receiver on a local trait
                // that reads as not object safe is not "unknown target" — the
                // trait cannot back a vtable, so dispatching to its impls
                // would assert calls the program cannot make. Report what was
                // read and what was withheld, next to the legacy
                // unresolved-call diagnostic. The message states rusi's own
                // reading, not a verdict on the code: the reader is a
                // syntactic approximation of rustc's dyn-compatibility rules,
                // so a wrong reading here must send a reviewer to this
                // analyzer, not to their compiler.
                if let Some((trait_name, reasons)) = object_safety_violation(
                    call,
                    &context,
                    bindings,
                    element_bindings,
                    dyn_bindings,
                ) {
                    diagnostics.push(Diagnostic {
                        kind: "object-safety".to_string(),
                        message: format!(
                            "receiver reads as `dyn {trait_name}`, and `{trait_name}` reads \
                             as not object safe ({}); a trait object needs a vtable this \
                             trait cannot have, so no dispatch target was asserted for this \
                             call",
                            reasons.join("; ")
                        ),
                        package_path: Some(function.package_path.clone()),
                        file_path: Some(function.file_path.clone()),
                        position: Some(call.position.clone()),
                    });
                }
                // Truly external — preserve the legacy synthetic node + diagnostic
                // so consumers still see the call (e.g. for reachability matching).
                // A method call on a chain built from a dependency's
                // constructor names the type it is called on, so `enc` reads
                // `context_impl_tojson::Client::enc` and carries that crate.
                let external_name = call
                    .method_name
                    .as_deref()
                    .and_then(|method| {
                        qualified_receiver_crate_type(call, &function.package_path)
                            .map(|type_path| format!("{type_path}::{method}"))
                    })
                    .unwrap_or_else(|| call.callee_text.clone());
                let synthetic_id = stable_id("cg-node", &["external", &external_name]);
                if seen_nodes.insert(synthetic_id.clone()) {
                    nodes.push(CallGraphNode {
                        id: synthetic_id.clone(),
                        name: last_segment(&external_name).to_string(),
                        qualified_name: external_name.clone(),
                        canonical_name: rusi_schema::canonical_name(&external_name),
                        kind: "external-function".to_string(),
                        package_path: inferred_package_path(&external_name),
                        purl: String::new(),
                        file_path: String::new(),
                        local: false,
                        external: true,
                        receiver: None,
                        position: call.position.clone(),
                    });
                }
                // A dependency macro's target is the macro path itself;
                // reporting it as an unresolved call would misread a target
                // the analyzer does know.
                if !call.is_macro_call {
                    diagnostics.push(Diagnostic {
                        kind: "resolution".to_string(),
                        message: format!("unresolved or external call target {}", call.callee_text),
                        package_path: Some(function.package_path.clone()),
                        file_path: Some(function.file_path.clone()),
                        position: Some(call.position.clone()),
                    });
                }
                edges.push(CallGraphEdge {
                    id: stable_id(
                        "cg-edge",
                        &[
                            &function.declaration.id,
                            &synthetic_id,
                            &call.position.line.to_string(),
                            &call.position.column.to_string(),
                            call.receiver_text.as_deref().unwrap_or_default(),
                        ],
                    ),
                    source_id: function.declaration.id.clone(),
                    target_id: synthetic_id,
                    call_type: if call.is_macro_call {
                        "macro".to_string()
                    } else {
                        CallProvenance::External.call_type().to_string()
                    },
                    line: call.position.line,
                    column: call.position.column,
                    callee_text: Some(call.callee_text.clone()),
                    receiver: call.receiver_text.clone(),
                    method: call.method_name.clone(),
                    candidate_count: None,
                    emitted_candidate_count: None,
                    dispatch_trait: None,
                    properties: IndexMap::new(),
                    target_purl: String::new(),
                    expanded_from: call.expanded_from.clone(),
                });
                continue;
            }

            // Over-approx path: emit one edge per candidate, capped for
            // ambiguous sites. The edge id is disambiguated by the candidate id
            // so duplicates don't collapse.
            let candidate_count = candidates.len();
            let emitted = truncate_candidates(
                &candidates,
                max_call_candidates,
                &function.declaration.qualified_name,
                &interner,
                &id_to_qualified,
            );
            let emitted_count = emitted.len();
            if emitted_count < candidate_count {
                truncated_sites += 1;
                truncated_candidates += candidate_count - emitted_count;
            }
            for candidate in emitted {
                let target_id = interner.id(candidate.target_id);
                edges.push(CallGraphEdge {
                    id: stable_id(
                        "cg-edge",
                        &[
                            &function.declaration.id,
                            target_id,
                            &call.position.line.to_string(),
                            &call.position.column.to_string(),
                            // Every link of a method chain shares the chain's
                            // start position; the receiver text is what tells
                            // `a.f(..).f(..)`'s two calls apart.
                            call.receiver_text.as_deref().unwrap_or_default(),
                        ],
                    ),
                    source_id: function.declaration.id.clone(),
                    target_id: target_id.to_string(),
                    call_type: candidate.provenance.call_type().to_string(),
                    line: call.position.line,
                    column: call.position.column,
                    callee_text: Some(call.callee_text.clone()),
                    receiver: call.receiver_text.clone(),
                    method: call.method_name.clone(),
                    candidate_count: (candidate_count > 1).then_some(candidate_count),
                    // Present only for a truncated site, so its presence marks
                    // the emitted edges as a sample.
                    emitted_candidate_count: (emitted_count < candidate_count)
                        .then_some(emitted_count),
                    dispatch_trait: candidate.dispatch_trait.clone(),
                    properties: IndexMap::new(),
                    target_purl: String::new(),
                    expanded_from: call.expanded_from.clone(),
                });
            }
        }
    }

    if truncated_sites > 0 {
        diagnostics.push(Diagnostic {
            kind: "resolution".to_string(),
            message: format!(
                "{truncated_sites} ambiguous call sites were truncated to at most \
                 {max_call_candidates} candidate edges each, dropping {truncated_candidates} \
                 over-approximated edges; affected edges carry candidateCount and \
                 candidatesTruncated. Raise --max-call-candidates (0 disables the cap) to emit \
                 the full candidate set"
            ),
            package_path: None,
            file_path: None,
            position: None,
        });
    }

    nodes.sort_by(|left, right| left.id.cmp(&right.id));
    edges.sort_by(|left, right| left.id.cmp(&right.id));
    // Collapse edges that are identical in every field. A repeated identical
    // edge carries no information, and some source shapes (a closure body
    // reachable by more than one traversal path) still emit one call twice.
    // Sorting by id first puts any duplicates adjacent.
    edges.dedup_by(|left, right| left == right);
    diagnostics.sort_by(|left, right| left.message.cmp(&right.message));

    CallGraph {
        mode: "static".to_string(),
        stats: GraphStats {
            node_count: nodes.len(),
            edge_count: edges.len(),
        },
        nodes,
        edges,
        diagnostics,
    }
}

/// Picks which candidates of an ambiguous call site to emit edges for.
///
/// Exactly-resolved sites (a single candidate, or any provenance other than the
/// over-approximating ones) are returned untouched: the cap exists to bound
/// guesswork, not to drop resolved calls. For an over-approximated site the
/// candidates are ordered most-plausible-first and truncated:
///
/// 1. targets in the caller's own crate before targets elsewhere — a bare
///    method name is far more likely to mean something in the same crate,
/// 2. then by qualified name, so the surviving sample is stable across runs and
///    independent of file iteration order.
///
/// The caller is identified by its own qualified name rather than its package
/// path, because qualified names are rooted at the crate (target) a file
/// belongs to: inside a `bin` or `example` target the package path is not a
/// prefix of any qualified name, and every candidate then ranked as "elsewhere".
fn truncate_candidates<'a>(
    candidates: &'a [ResolvedCall],
    max_call_candidates: usize,
    caller_qualified_name: &str,
    interner: &FunctionIdInterner<'a>,
    id_to_qualified: &HashMap<&str, &str>,
) -> Vec<&'a ResolvedCall> {
    let uncapped = max_call_candidates == 0 || candidates.len() <= max_call_candidates;
    let over_approximated = candidates.iter().any(|candidate| {
        matches!(
            candidate.provenance,
            CallProvenance::StaticOverapprox | CallProvenance::TraitOverapprox
        )
    });
    if uncapped || !over_approximated {
        return candidates.iter().collect();
    }

    let crate_prefix = format!(
        "{}::",
        caller_qualified_name
            .split("::")
            .next()
            .unwrap_or(caller_qualified_name)
    );
    let mut ordered: Vec<&ResolvedCall> = candidates.iter().collect();
    ordered.sort_by_cached_key(|candidate| {
        let qualified = id_to_qualified
            .get(interner.id(candidate.target_id))
            .copied()
            .unwrap_or_default();
        // `false` sorts first, so same-crate candidates lead.
        let other_crate = !qualified.starts_with(&crate_prefix);
        (other_crate, qualified.to_string())
    });
    ordered.truncate(max_call_candidates);
    ordered
}

/// Function name (qualified, stripped of its package, and bare) -> the ids
/// of the records that declare it.
fn build_local_function_index(functions: &[FunctionRecord]) -> HashMap<String, Vec<String>> {
    build_local_position_index(functions)
        .into_iter()
        .map(|(name, positions)| {
            let ids = positions
                .into_iter()
                .map(|position| functions[position as usize].declaration.id.clone())
                .collect();
            (name, ids)
        })
        .collect()
}

/// The name facts of one function record, read once per build.
///
/// Receiver-type filtering asks two questions of each candidate's qualified
/// name: does it declare the receiver's type token, and is its last segment
/// the method's name. Both answers are fixed for the whole build, so the
/// segments are split out of the name (on `::` outside generic arguments)
/// once per record rather than once per candidate of every call site.
#[derive(Debug, Clone)]
struct FunctionNameFacts<'a> {
    /// The generic-free segments the name declares, sorted for a binary
    /// search. For a name spelled after an impl block these are the segments
    /// of the impl's self type, with the self type as written added; for
    /// every other name they are the name's own segments.
    declares: Vec<&'a str>,
    /// The name's text after its last `::`.
    last_segment: &'a str,
}

impl FunctionNameFacts<'_> {
    /// Whether the name declares `type_token` and ends with `method`, the
    /// two questions the receiver-type filter asks of every candidate.
    fn declares_and_ends_with(&self, type_token: &str, method: &str) -> bool {
        self.declares.binary_search(&type_token).is_ok() && self.last_segment == method
    }
}

/// The name facts of one qualified name.
///
/// Compare generic-free segments: a method on a generic type is qualified
/// `Expander<'a>::expand`, and matching that raw against the receiver token
/// `Expander` failed, which sent every `self.method()` on a generic type
/// back to over-approximation.
///
/// A trait impl's method carries the implementing type inside its
/// `<impl Trait for Type>` part (`app::<impl ToJson<ApiCtx> for
/// fakeuuid::Uuid>::to_json`), where the segments are the crate path and
/// the method, so the declared type is read out of the impl part.
fn name_facts_of(qname: &str) -> FunctionNameFacts<'_> {
    let declares = match qualified_impl_self_type(qname) {
        Some(impl_type) => {
            let mut segments: Vec<&str> = split_qualified_segments(impl_type).collect();
            if !segments.contains(&impl_type) {
                segments.push(impl_type);
            }
            segments.sort_unstable();
            segments
        }
        None => {
            let mut segments: Vec<&str> = split_qualified_segments(qname).collect();
            segments.sort_unstable();
            segments
        }
    };
    FunctionNameFacts {
        declares,
        last_segment: last_segment(qname),
    }
}

/// Reads the name facts of every record, from the record's own qualified
/// name, so the slices borrow rather than copy.
fn build_function_name_facts(functions: &[FunctionRecord]) -> Vec<FunctionNameFacts<'_>> {
    functions
        .iter()
        .map(|function| name_facts_of(function.declaration.qualified_name.as_str()))
        .collect()
}

/// Function ids as integer handles.
///
/// The resolution paths pass, clone, and compare candidate ids far more
/// often than they read one's text, so the call-graph indexes carry handles
/// and the strings stay here until an edge is written. A handle below
/// `record_count` names the function record at that position; the trait
/// indexes also mention ids whose records the build does not carry (an impl
/// method of a dependency at the lighter tier), and those get handles of
/// their own with no position, exactly the ids the string paths would have
/// carried into an edge.
#[derive(Debug, Default)]
struct FunctionIdInterner<'a> {
    strings: Vec<&'a str>,
    lookup: HashMap<&'a str, u32>,
    record_count: usize,
}

impl<'a> FunctionIdInterner<'a> {
    /// Interns every record id in position order, then every id the trait
    /// indexes mention that is not a record's, so a handle resolves without
    /// a hash lookup.
    fn build(
        functions: &'a [FunctionRecord],
        trait_index: &'a TraitImplIndex,
    ) -> FunctionIdInterner<'a> {
        let mut interner = FunctionIdInterner {
            strings: Vec::with_capacity(functions.len()),
            lookup: HashMap::with_capacity(functions.len()),
            record_count: functions.len(),
        };
        for (position, function) in functions.iter().enumerate() {
            let id = function.declaration.id.as_str();
            interner.strings.push(id);
            interner.lookup.insert(id, position as u32);
        }
        for ids in trait_index
            .method_to_impls
            .values()
            .chain(trait_index.blanket_method_to_impls.values())
            .chain(trait_index.trait_to_impl_methods.values())
        {
            for id in ids {
                if let std::collections::hash_map::Entry::Vacant(slot) =
                    interner.lookup.entry(id.as_str())
                {
                    let handle = interner.strings.len() as u32;
                    slot.insert(handle);
                    interner.strings.push(id);
                }
            }
        }
        interner
    }

    /// The function record a handle names, `None` for an id whose record the
    /// build does not carry.
    fn position(&self, handle: u32) -> Option<usize> {
        ((handle as usize) < self.record_count).then_some(handle as usize)
    }

    /// The id text a handle stands for.
    fn id(&self, handle: u32) -> &'a str {
        self.strings[handle as usize]
    }

    /// The handle of an id the indexes are known to hold.
    fn handle_of(&self, id: &str) -> u32 {
        self.lookup[id]
    }
}

/// Function name (qualified, stripped of its package, and bare) -> the
/// positions of the records that declare it, which are also their ids'
/// [`FunctionIdInterner`] handles.
fn build_local_position_index(functions: &[FunctionRecord]) -> HashMap<String, Vec<u32>> {
    let mut index: HashMap<String, Vec<u32>> = HashMap::new();
    for (position, function) in functions.iter().enumerate() {
        let qualified_name = function.declaration.qualified_name.as_str();
        index
            .entry(qualified_name.to_string())
            .or_default()
            .push(position as u32);
        index
            .entry(last_segment(qualified_name).to_string())
            .or_default()
            .push(position as u32);
        if let Some(stripped) = qualified_name.strip_prefix(&(function.package_path.clone() + "::"))
        {
            index
                .entry(stripped.to_string())
                .or_default()
                .push(position as u32);
        }
    }
    index
}

fn resolve_call_target(
    callee: &str,
    package_path: &str,
    local_index: &HashMap<String, Vec<String>>,
    trait_index: Option<&TraitImplIndex>,
) -> Option<String> {
    stats::work()
        .resolve_call_target_calls
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let normalized = normalize_local_path(callee, package_path);
    if let Some(ids) = local_index.get(&normalized)
        && ids.len() == 1
    {
        return ids.first().cloned();
    }
    if let Some(ids) = local_index.get(callee)
        && ids.len() == 1
    {
        return ids.first().cloned();
    }
    if let Some(ids) = local_index.get(last_segment(callee))
        && ids.len() == 1
    {
        return ids.first().cloned();
    }
    if let Some(trait_index) = trait_index {
        let last = last_segment(callee);
        if let Some(impl_ids) = trait_index.method_to_impls.get(last)
            && impl_ids.len() == 1
        {
            return impl_ids.first().cloned();
        }
        if let Some(impl_ids) = trait_index.method_to_impls.get(callee)
            && impl_ids.len() == 1
        {
            return impl_ids.first().cloned();
        }
    }
    None
}

/// Resolution provenance for a single call-graph edge.
///
/// Every value except `External` represents a real local target the resolver
/// managed to anchor. `External` is reserved for the synthetic node emitted
/// by [`build_call_graph`] when *no* candidate is known — those edges keep
/// the legacy `external` call_type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallProvenance {
    /// Single fully-qualified or unique-name local match.
    Static,
    /// Multiple local candidates; emitted as a sound over-approximation
    /// (one edge per candidate) rather than dropping the callsite.
    StaticOverapprox,
    /// Single trait-impl match resolved through the trait index.
    TraitImpl,
    /// Multiple trait impls visible; emitted as a sound over-approximation
    /// (one edge per impl) instead of dropping the callsite.
    TraitOverapprox,
    /// Receiver-type-aware resolution: candidates were filtered by the
    /// statically-known receiver type inferred from local bindings.
    ReceiverTyped,
    /// Closure / higher-order edge (combinator -> closure body).
    #[allow(dead_code)]
    HigherOrder,
    /// No local candidate found; synthetic external node.
    External,
}

impl CallProvenance {
    fn call_type(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::StaticOverapprox => "static-overapprox",
            Self::TraitImpl => "trait-impl",
            Self::TraitOverapprox => "trait-overapprox",
            Self::ReceiverTyped => "receiver-typed",
            Self::HigherOrder => "higher-order",
            Self::External => "external",
        }
    }
}

/// A single resolved target for a callsite, tagged with how it was resolved.
///
/// `target_id` is a [`FunctionIdInterner`] handle, not the id text: the text
/// is read from the interner when an edge is written.
#[derive(Debug, Clone)]
struct ResolvedCall {
    target_id: u32,
    provenance: CallProvenance,
    /// Trait whose vtable dispatches the call, when the receiver is a trait
    /// object resolved through that trait's impls. `None` for every other
    /// resolution shape.
    dispatch_trait: Option<String>,
}

/// The candidates of one method name: what the local index and the trait
/// impls hold for it, and their union with the locals first and the traits
/// the locals do not already carry.
///
/// Every call site of the same method name reads the same three lists, so
/// they are built once per name and shared through `Arc` instead of being
/// cloned apart per site.
#[derive(Debug, Clone)]
struct MethodCandidates {
    local: std::sync::Arc<Vec<u32>>,
    trait_candidates: std::sync::Arc<Vec<u32>>,
    combined: std::sync::Arc<Vec<u32>>,
}

/// The workspace-wide indexes call resolution consults.
///
/// Grouped because they are always used together and always live as long as one
/// call-graph build: a resolver needs all of them to answer a single call site.
struct ResolutionContext<'a> {
    /// Function name (qualified, stripped, and bare) -> id handles.
    local_index: &'a HashMap<String, Vec<u32>>,
    trait_index: &'a TraitImplIndex,
    /// Trait-impl method ids by method name, as handles.
    trait_method_candidates: &'a HashMap<&'a str, std::sync::Arc<Vec<u32>>>,
    /// Blanket-impl method ids by method name, as handles.
    blanket_method_candidates: &'a HashMap<&'a str, std::sync::Arc<Vec<u32>>>,
    /// Trait-impl method ids by dispatching trait, as handles: the set a
    /// trait-object receiver's vtable can reach.
    trait_dispatch_sets: &'a HashMap<&'a str, std::sync::Arc<HashSet<u32>>>,
    /// The id handles' texts and record positions.
    interner: &'a FunctionIdInterner<'a>,
    /// Per-record name facts for the receiver-type filter.
    name_facts: &'a [FunctionNameFacts<'a>],
    /// `"<TypeToken>::<field>" -> field's type token`.
    field_types: &'a HashMap<String, String>,
    /// `"<TypeToken>::<field>" -> field's element type token`, for container
    /// fields whose elements dispatch (`handlers: Vec<Box<dyn Handler>>`).
    field_element_types: &'a HashMap<String, String>,
    return_types: &'a ReturnTypeIndex,
    /// Type names declared in the analyzed code. Membership is what lets a
    /// missing method be read as "this call leaves the analyzed code" rather
    /// than "we do not know".
    local_types: &'a HashSet<String>,
}

/// The locals, the trait impls, and their union for one method name, read
/// from the indexes once per name instead of once per call site.
fn build_method_candidates(method: &str, context: &ResolutionContext<'_>) -> MethodCandidates {
    let local: Vec<u32> = context.local_index.get(method).cloned().unwrap_or_default();
    let trait_candidates: Vec<u32> = context
        .trait_method_candidates
        .get(method)
        .map(|candidates| candidates.as_ref().clone())
        .unwrap_or_default();
    let mut combined = local.clone();
    let mut seen: HashSet<&str> = local
        .iter()
        .map(|handle| context.interner.id(*handle))
        .collect();
    for handle in &trait_candidates {
        if seen.insert(context.interner.id(*handle)) {
            combined.push(*handle);
        }
    }
    MethodCandidates {
        local: std::sync::Arc::new(local),
        trait_candidates: std::sync::Arc::new(trait_candidates),
        combined: std::sync::Arc::new(combined),
    }
}

/// Receiver-type-aware multi-candidate resolver (P1.1 + P1.2 + P1.3).
///
/// Returns every local candidate the callsite could resolve to, tagged with
/// a provenance/confidence so downstream consumers can filter. The list is
/// non-empty only when at least one real local target exists; an empty
/// return tells [`build_call_graph`] to fall back to the synthetic external
/// node (we never silently drop a real local call to external).
///
/// Resolution order (sound-leaning: prefer exact, over-approximate when
/// ambiguous, filter by receiver type where the binding is known):
/// 1. Fully-qualified / normalized local match (single → Static,
///    multiple → StaticOverapprox — qualified keys rarely collide, but
///    two same-named items in different modules can both index under the
///    same normalized key when the qualifier was elided at the call site).
/// 2. Method call with a receiver (method_name present), in order:
///    - If receiver type is known and filters local same-name candidates to
///      one → ReceiverTyped.
///    - Single local same-name match → Static.
///    - Multiple local matches → StaticOverapprox.
///    - Trait dispatch via method_to_impls, with the same receiver-type
///      filter attempted first; one impl → TraitImpl, many →
///      TraitOverapprox.
/// 3. Free function with a bare-name collision (no method_name):
///    over-approximate via last-segment index.
#[allow(clippy::too_many_arguments)]
fn resolve_call_targets(
    call: &SimplifiedCall,
    package_path: &str,
    context: &ResolutionContext<'_>,
    type_bindings: &HashMap<String, String>,
    element_bindings: &HashMap<String, String>,
    dyn_bindings: &HashSet<String>,
    dyn_type_texts: &HashMap<String, String>,
    caller_generic_params: &[String],
    method_candidates_cache: &mut HashMap<String, MethodCandidates>,
) -> Vec<ResolvedCall> {
    let ResolutionContext {
        local_index,
        trait_index,
        blanket_method_candidates,
        trait_dispatch_sets,
        interner,
        name_facts,
        field_types,
        field_element_types,
        return_types,
        local_types,
        ..
    } = context;
    let callee = call.callee_text.as_str();
    let normalized = normalize_local_path(callee, package_path);

    // -1. A fully qualified call names the trait and its generic arguments.
    //     `<Product as ToJson<ApiCtx>>::to_json(p)` names the self type too;
    //     `ToJson::<RpcCtx>::to_json(&id)` takes it from the first argument.
    //     The impls of that trait for that self type whose written arguments
    //     match are the call's targets; when an argument is still one of the
    //     caller's own generic parameters, every local impl of the trait for
    //     that self type stays a candidate, the way a dyn dispatch is.
    if let Some(parts) = &call.qualified_trait_call {
        let candidates = resolve_qualified_trait_call(
            parts,
            call,
            context,
            type_bindings,
            caller_generic_params,
        );
        if !candidates.is_empty() {
            return candidates;
        }
    }

    // 0. Higher-order edge: combinator passed an inline closure. These
    //    resolve to exactly one local closure body, so we emit a single
    //    high-confidence edge tagged HigherOrder so consumers can filter.
    //    Run this first so the closure edge isn't routed through the
    //    generic over-approx path.
    if call.is_higher_order {
        if let Some(ids) = local_index.get(&normalized)
            && !ids.is_empty()
        {
            return resolutions(ids, CallProvenance::HigherOrder);
        }
        if callee.contains("::")
            && let Some(ids) = local_index.get(callee)
            && !ids.is_empty()
        {
            return resolutions(ids, CallProvenance::HigherOrder);
        }
        if let Some(ids) = local_index.get(callee)
            && !ids.is_empty()
        {
            return resolutions(ids, CallProvenance::HigherOrder);
        }
    }

    // 1. Fully-qualified / normalized match. Qualified keys only collide
    //    across modules with identical names; treat as StaticOverapprox
    //    in that rare case rather than silently picking one. A method call
    //    (`x.pair()`) never names a free function, so its bare method name is
    //    left to the receiver-typed branch below even when the crate root
    //    defines a function of that name.
    let bare_method_call = call.method_name.is_some() && !callee.contains("::");
    if !bare_method_call
        && let Some(ids) = local_index.get(&normalized)
        && !ids.is_empty()
    {
        return match ids.len() {
            1 => resolutions(ids, CallProvenance::Static),
            _ => resolutions(ids, CallProvenance::StaticOverapprox),
        };
    }
    // An exact-text match only fires for fully-qualified callee strings
    // (since the index stores qualified_name entries). Bare names fall
    // through to the method_name / last-segment branches below so they get
    // the right over-approx semantics.
    if callee.contains("::")
        && let Some(ids) = local_index.get(callee)
        && !ids.is_empty()
    {
        return match ids.len() {
            1 => resolutions(ids, CallProvenance::Static),
            _ => resolutions(ids, CallProvenance::StaticOverapprox),
        };
    }

    // 2. Method call with a receiver — apply receiver-type inference.
    if let Some(method) = call.method_name.as_deref() {
        if !method_candidates_cache.contains_key(method) {
            let built = build_method_candidates(method, context);
            method_candidates_cache.insert(method.to_string(), built);
        }
        let method_candidates = &method_candidates_cache[method];
        let local_candidates = &method_candidates.local;
        let trait_candidates = &method_candidates.trait_candidates;

        // Try to filter by the receiver's inferred type. This is the
        // highest-leverage disambiguator we have without typeck.
        if let Some(receiver_type) = call.receiver_text.as_deref().and_then(|receiver| {
            resolve_receiver_type(
                receiver,
                call.receiver_expr.as_ref(),
                type_bindings,
                element_bindings,
                field_types,
                field_element_types,
                return_types,
            )
        }) {
            let receiver_type = &receiver_type;
            // The union of the locals and the trait impls, built once per
            // method name, is what the receiver-type filter sees.
            let combined = &method_candidates.combined;
            if !combined.is_empty() {
                let mut filtered =
                    filter_by_receiver_type(combined, interner, name_facts, receiver_type, method);
                // A receiver bound to a trait object is also bound to the
                // trait's written arguments (`&dyn ToJson<ApiCtx>`), and the
                // impls of other contexts cannot be behind that vtable.
                let written_dyn = call
                    .receiver_text
                    .as_deref()
                    .and_then(|receiver| receiver.split('.').next())
                    .and_then(|base| dyn_type_texts.get(base))
                    .and_then(|type_text| written_trait_object_type(type_text));
                if let Some((_, written_args)) = &written_dyn {
                    filtered.retain(|handle| {
                        let Some(facts) = trait_index.method_impls.get(interner.id(*handle)) else {
                            return true;
                        };
                        trait_arguments_compatible(
                            written_args,
                            &facts.trait_args,
                            &facts.impl_generic_params,
                            caller_generic_params,
                        )
                    });
                }
                if !filtered.is_empty() {
                    return resolutions(&filtered, CallProvenance::ReceiverTyped);
                }
            }

            // A `&dyn Trait` / `impl Trait` receiver reduces to the trait's
            // name, and such a call dispatches to that trait's impls — not to
            // an impl of a type called `Trait`.
            //
            // Unless the trait is *clearly* not object safe: a trait object of
            // such a trait cannot exist in a program that compiles (a `Self`
            // return has a size the caller could not know; a generic method
            // would need infinitely many vtable entries), so dispatching to its
            // impls would assert calls the program cannot make. An `impl
            // Trait` receiver dispatches statically and stays eligible, which
            // is why dyn-ness is decided on the written type text rather than
            // the reduced token — both reduce to the same name.
            if receiver_names_trait_object(call.receiver_text.as_deref(), dyn_bindings)
                && let Some(reasons) = trait_index.non_object_safe.get(receiver_type)
                && !reasons.is_empty()
            {
                // The caller records an `object-safety` diagnostic alongside
                // the usual unresolved-call one.
                return Vec::new();
            }
            if let Some(trait_method_ids) = trait_dispatch_sets.get(receiver_type.as_str()) {
                // The written trait-object type keeps its generic arguments
                // (`&dyn ToJson<ApiCtx>`), and the impls of other contexts
                // cannot be behind that vtable. An impl whose argument is
                // still one of its own generic parameters stays: the object
                // may hold it at whatever the caller instantiates.
                let written_dyn = call
                    .receiver_text
                    .as_deref()
                    .and_then(|receiver| receiver.split('.').next())
                    .and_then(|base| dyn_type_texts.get(base))
                    .and_then(|type_text| written_trait_object_type(type_text));
                let dispatched: Vec<u32> = trait_candidates
                    .iter()
                    .filter(|handle| trait_method_ids.contains(handle))
                    .filter(|handle| {
                        let Some((_, written_args)) = written_dyn.as_ref() else {
                            return true;
                        };
                        let Some(facts) = trait_index.method_impls.get(interner.id(**handle))
                        else {
                            return true;
                        };
                        trait_arguments_compatible(
                            written_args,
                            &facts.trait_args,
                            &facts.impl_generic_params,
                            caller_generic_params,
                        )
                    })
                    .copied()
                    .collect();
                match dispatched.len() {
                    0 => {}
                    1 => {
                        return resolutions_via_trait(
                            &dispatched,
                            CallProvenance::TraitImpl,
                            receiver_type,
                        );
                    }
                    _ => {
                        return resolutions_via_trait(
                            &dispatched,
                            CallProvenance::TraitOverapprox,
                            receiver_type,
                        );
                    }
                }
            }

            // A blanket impl (`impl<T> Ext for T`) applies to a receiver of any
            // type, so it stays a candidate whatever the receiver turned out to
            // be.
            if let Some(blanket_candidates) = blanket_method_candidates.get(method) {
                return match blanket_candidates.len() {
                    1 => resolutions(blanket_candidates, CallProvenance::TraitImpl),
                    _ => resolutions(blanket_candidates, CallProvenance::TraitOverapprox),
                };
            }

            // Now the decisive question: do we *know* this receiver's type is a
            // concrete type with no local method of this name? Only two things
            // count as evidence. A locally declared type: we have seen all of
            // its impls, so if none carries the method, the call leaves the
            // analyzed code. Or a standard-library type, whose impls are never
            // local by definition.
            //
            // Over-approximating in those cases is not conservative, it is
            // wrong: `nodes.push(..)` on a `Vec` cannot reach a local
            // `Remap::push`, and claiming it can asserts a call the program
            // cannot make. That single fallback produced 19,592 `push` edges on
            // wasm-tools 1.247.0 — 14% of the whole graph — none of them real.
            //
            // Anything else (a generic parameter, a type alias, a foreign type
            // we have not modelled) is genuinely unknown, so those keep the
            // over-approximation below.
            if local_types.contains(receiver_type) || is_std_type(receiver_type) {
                return Vec::new();
            }
        }

        // The receiver's type is unknown, so every same-named candidate is
        // still possible. Emit one edge per candidate, preferring local statics
        // over trait impls when both exist (a local method is more likely the
        // intended target than a trait-method-family explosion).
        if local_candidates.len() == 1 {
            return resolutions(local_candidates, CallProvenance::Static);
        }
        if !local_candidates.is_empty() {
            return resolutions(local_candidates, CallProvenance::StaticOverapprox);
        }
        if trait_candidates.len() == 1 {
            return resolutions(trait_candidates, CallProvenance::TraitImpl);
        }
        if !trait_candidates.is_empty() {
            return resolutions(trait_candidates, CallProvenance::TraitOverapprox);
        }
        return Vec::new();
    }

    // 3. Free function with a bare-name collision (no method_name).
    //
    // Only for a callee written as a bare name. A qualified path that reached
    // this point failed both exact lookups above, which means it names something
    // outside this workspace — matching it on its last segment alone let
    // `std::process::Command::new` resolve to any local `new`, inventing an edge
    // to an unrelated type.
    if !callee.contains("::")
        && let Some(ids) = local_index.get(last_segment(callee))
        && !ids.is_empty()
    {
        return match ids.len() {
            1 => resolutions(ids, CallProvenance::Static),
            _ => resolutions(ids, CallProvenance::StaticOverapprox),
        };
    }
    if let Some(impl_ids) = trait_index.method_to_impls.get(callee)
        && !impl_ids.is_empty()
    {
        let handles: Vec<u32> = impl_ids.iter().map(|id| interner.handle_of(id)).collect();
        return match handles.len() {
            1 => resolutions(&handles, CallProvenance::TraitImpl),
            _ => resolutions(&handles, CallProvenance::TraitOverapprox),
        };
    }

    Vec::new()
}

/// The trait's name as written with its generic arguments
/// (`context_impl_tojson::ToJson<ApiCtx>`), reduced to the trait's own last
/// path segment, which is the key the impl records are indexed by.
fn trait_name_of_written(trait_with_args: &str) -> String {
    let mut stripped = String::with_capacity(trait_with_args.len());
    let mut depth = 0usize;
    for ch in trait_with_args.chars() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => stripped.push(ch),
            _ => {}
        }
    }
    last_segment(stripped.trim_end_matches(':')).to_string()
}

/// Whether an impl whose trait arguments are `impl_args` may be the target of
/// a call or trait object that writes `written`. Only an argument pair that
/// provably names different types rules the impl out; everything uncertain
/// keeps it. A list of a different length keeps it too, because a trait's
/// defaulted parameters may be left out on either side (`impl ToJson for
/// Plain` against `dyn ToJson<()>`).
fn trait_arguments_compatible(
    written: &[String],
    impl_args: &[String],
    impl_generic_params: &[String],
    caller_generic_params: &[String],
) -> bool {
    if written.len() != impl_args.len() {
        return true;
    }
    written
        .iter()
        .zip(impl_args)
        .all(|(written_arg, impl_arg)| {
            trait_argument_may_match(
                written_arg,
                impl_arg,
                impl_generic_params,
                caller_generic_params,
            )
        })
}

/// Whether one written trait argument and one impl argument may name the
/// same type. An argument that mentions a generic parameter of its side
/// (anywhere, `Vec<T>` included), `Self` or `_` may; otherwise the two are
/// compared with lifetimes dropped and every path reduced to its last
/// segment, so `crate::ApiCtx` and an imported `ApiCtx` match, and
/// `&'a str` matches `&'static str`. Two different types that share a last
/// segment then also match, which keeps a candidate rather than dropping one.
fn trait_argument_may_match(
    written: &str,
    impl_arg: &str,
    impl_generic_params: &[String],
    caller_generic_params: &[String],
) -> bool {
    let mentions_open = |text: &str, params: &[String]| {
        text.split(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
            .any(|word| word == "Self" || word == "_" || params.iter().any(|param| param == word))
    };
    if mentions_open(impl_arg, impl_generic_params) || mentions_open(written, caller_generic_params)
    {
        return true;
    }
    type_text_shape(written) == type_text_shape(impl_arg)
}

/// A type's text with whitespace and lifetimes dropped and every path
/// reduced to its last segment (`&'a crate::model::Id` reads `&Id`).
fn type_text_shape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\'' {
            index += 1;
            while index < chars.len() && (chars[index].is_alphanumeric() || chars[index] == '_') {
                index += 1;
            }
            continue;
        }
        if ch.is_alphanumeric() || ch == '_' {
            let start = index;
            while index < chars.len() && (chars[index].is_alphanumeric() || chars[index] == '_') {
                index += 1;
            }
            let word: String = chars[start..index].iter().collect();
            // A segment followed by `::` is a path prefix and is dropped.
            if chars.get(index) == Some(&':') && chars.get(index + 1) == Some(&':') {
                index += 2;
                continue;
            }
            out.push_str(&word);
            continue;
        }
        if !ch.is_whitespace() {
            out.push(ch);
        }
        index += 1;
    }
    out
}

/// The impl methods a fully qualified call resolves to, by the self type and
/// trait arguments its call site wrote. A trait argument that is one of the
/// caller's own generic parameters cannot be pinned, so every local impl of
/// the trait for the named self type stays a candidate: an
/// over-approximation never drops a possible target.
fn resolve_qualified_trait_target_ids(
    parts: &QualifiedTraitCall,
    trait_index: &TraitImplIndex,
    caller_generic_params: &[String],
) -> Vec<String> {
    let trait_name = trait_name_of_written(&parts.trait_with_args);
    let written_args = trait_argument_texts(&parts.trait_with_args);
    let mut matched: Vec<String> = Vec::new();
    for id in trait_index
        .method_to_impls
        .get(parts.method.as_str())
        .into_iter()
        .flatten()
    {
        let Some(facts) = trait_index.method_impls.get(id) else {
            continue;
        };
        if facts.trait_name != trait_name {
            continue;
        }
        if let Some(self_type) = &parts.self_type {
            let unref = self_type.trim_start_matches('&');
            let token = last_segment(unref);
            let self_matches = facts.impl_type_qualified == unref
                || facts.impl_type == token
                || facts
                    .impl_type_qualified
                    .rsplit("::")
                    .next()
                    .is_some_and(|last| last == token);
            if !self_matches {
                continue;
            }
        }
        if !trait_arguments_compatible(
            &written_args,
            &facts.trait_args,
            &facts.impl_generic_params,
            caller_generic_params,
        ) {
            continue;
        }
        matched.push(id.clone());
    }
    matched
}

/// Resolves a fully qualified call against the trait-impl index, by the self
/// type and the trait arguments the call names; a trait-form call takes the
/// self type from its first argument's type. One impl is a `trait-impl`
/// edge, several are a bounded over-approximation.
fn resolve_qualified_trait_call(
    parts: &QualifiedTraitCall,
    call: &SimplifiedCall,
    context: &ResolutionContext<'_>,
    type_bindings: &HashMap<String, String>,
    caller_generic_params: &[String],
) -> Vec<ResolvedCall> {
    let trait_index = context.trait_index;
    let interner = context.interner;
    // A trait-form call (`ToJson::<RpcCtx>::to_json(&id)`) names no self
    // type; its first argument is the receiver, and its type narrows the
    // impls the call can reach.
    let self_type = parts.self_type.clone().or_else(|| {
        call.receiver_expr.as_ref().and_then(|receiver| {
            infer_expr_type(
                receiver,
                type_bindings,
                context.field_types,
                context.return_types,
            )
        })
    });
    let written_parts = QualifiedTraitCall {
        self_type,
        trait_with_args: parts.trait_with_args.clone(),
        method: parts.method.clone(),
    };
    let matched =
        resolve_qualified_trait_target_ids(&written_parts, trait_index, caller_generic_params);
    match matched.len() {
        0 => Vec::new(),
        1 => resolutions(
            &[interner.handle_of(&matched[0])],
            CallProvenance::TraitImpl,
        ),
        _ => resolutions(
            &matched
                .iter()
                .map(|id| interner.handle_of(id))
                .collect::<Vec<u32>>(),
            CallProvenance::TraitOverapprox,
        ),
    }
}

/// The crate-qualified type a method call's receiver carries, when the
/// receiver's expression is built on a constructor named with a full path
/// (`Client::<()>::new().codec::<A>().enc(&id)` builds on
/// `context_impl_tojson::Client`). This is what names the external node of a
/// call the resolver could not place: `codec` alone names nothing, while
/// `context_impl_tojson::Client::codec` names the crate to attribute it to.
///
/// The chain is read as a builder chain: each link is assumed to return the
/// constructor's type, except a standard-library method of `Result`,
/// `Option` or the conversion traits. An unwrapping or type-preserving link
/// (`unwrap`, `clone`) keeps the type; any other such method ends the chain,
/// and such a method is never itself named after the constructor's type, so
/// `Uuid::parse_str(..).unwrap()` stays the standard library's `unwrap`.
/// A constructor in the analyzed crate or in the standard library is not
/// named either: the local crate's own paths are already qualified, and the
/// standard library's types are not attributed to any package.
fn qualified_receiver_crate_type(call: &SimplifiedCall, package_path: &str) -> Option<String> {
    let method = call.method_name.as_deref()?;
    if STD_CHAIN_METHODS.contains(&method) {
        return None;
    }
    let mut expr = call.receiver_expr.as_ref()?;
    loop {
        match expr {
            SimpleExpr::Reference { expr: inner, .. } => expr = inner,
            SimpleExpr::MethodCall {
                receiver, method, ..
            } => {
                let keeps_type = UNWRAPPING_METHODS.contains(&method.as_str())
                    || TYPE_PRESERVING_METHODS.contains(&method.as_str());
                if STD_CHAIN_METHODS.contains(&method.as_str()) && !keeps_type {
                    return None;
                }
                expr = &**receiver;
            }
            SimpleExpr::Call { callee, .. } => {
                let parts: Vec<&str> = callee.split("::").collect();
                if parts.len() < 2 {
                    return None;
                }
                // The type is the segment before the constructor (`Client` of
                // `Client::new`), and it must read as a type.
                let type_segment = parts[parts.len() - 2];
                bare_type_token(type_segment)?;
                let owner = parts[0];
                let owner_is_foreign =
                    owner != package_path && owner != "std" && owner != "core" && owner != "alloc";
                return owner_is_foreign.then(|| parts[..parts.len() - 1].join("::"));
            }
            _ => return None,
        }
    }
}

/// Standard-library methods a value of almost any type may be called with
/// through `Result`, `Option`, `Clone`, the conversion traits or the
/// iterator adapters, so a call of one is never attributed to the type a
/// builder chain started from.
const STD_CHAIN_METHODS: &[&str] = &[
    "and_then",
    "as_deref",
    "as_mut",
    "as_ref",
    "borrow",
    "borrow_mut",
    "clone",
    "collect",
    "err",
    "expect",
    "into",
    "into_inner",
    "into_iter",
    "is_err",
    "is_none",
    "is_ok",
    "is_some",
    "iter",
    "map",
    "map_err",
    "ok",
    "ok_or",
    "or_else",
    "to_owned",
    "to_string",
    "try_into",
    "unwrap",
    "unwrap_or",
    "unwrap_or_default",
    "unwrap_or_else",
];

fn resolutions(ids: &[u32], provenance: CallProvenance) -> Vec<ResolvedCall> {
    ids.iter()
        .map(|handle| ResolvedCall {
            target_id: *handle,
            provenance,
            dispatch_trait: None,
        })
        .collect()
}

/// Like [`resolutions`], but records the trait dispatching the call: a trait
/// object's single vtable belongs to its principal trait, so the trait names
/// exactly which set of impls the call can reach.
fn resolutions_via_trait(
    ids: &[u32],
    provenance: CallProvenance,
    dispatch_trait: &str,
) -> Vec<ResolvedCall> {
    ids.iter()
        .map(|handle| ResolvedCall {
            target_id: *handle,
            provenance,
            dispatch_trait: Some(dispatch_trait.to_string()),
        })
        .collect()
}

/// Container methods that store their arguments into the receiver, so the
/// receiver binding becomes tainted by what was stored (`v.push(secret)`
/// makes later reads of `v` carry `secret`). Argument 0 is the receiver, as
/// in every method call the collector records. The slice copies
/// (`buf.copy_from_slice(src)`) are the shape chunked byte loops write with.
/// Combinators whose result can be the return value of a closure argument:
/// the fallback of `unwrap_or_else(|| ..)`, the initializer of
/// `get_or_init(|| ..)`, the mapped value of `map(|x| ..)`. Lowering reads
/// such a closure through its tail expression, so a source or a captured
/// tainted variable in the closure reaches the call's result.
const CLOSURE_VALUE_METHODS: &[&str] = &[
    "and_then",
    "filter_map",
    "find_map",
    "flat_map",
    "get_or_init",
    "get_or_insert_with",
    "get_or_try_init",
    "map",
    "map_or",
    "map_or_else",
    "map_while",
    "ok_or_else",
    "or_else",
    "or_insert_with",
    "or_insert_with_key",
    "then",
    "unwrap_or_else",
];

const RECEIVER_MUTATING_METHODS: &[&str] = &[
    "append",
    "clone_from_slice",
    "copy_from_slice",
    "extend",
    "extend_from_slice",
    "insert",
    "insert_str",
    "push",
    "push_back",
    "push_front",
    "push_str",
    "push_within_capacity",
    "resize",
    "set_extension",
    "set_file_name",
];

/// Methods that yield their receiver's type.
///
/// Typing a binding through them is what makes `connect()?.query(..)` and
/// `make().unwrap().run()` resolve. `?` itself is not represented — `syn`'s
/// `Expr::Try` is flattened to the inner call — which is the other half of why
/// return types are indexed already unwrapped.
const TYPE_PRESERVING_METHODS: &[&str] = &[
    "as_mut",
    "as_ref",
    "borrow",
    "borrow_mut",
    "clone",
    "to_owned",
];

/// Methods that yield their receiver's type *with one `Result`/`Option` layer
/// removed.
///
/// Kept apart from [`TYPE_PRESERVING_METHODS`] because the distinction matters
/// whenever the receiver is bound as the wrapper itself — a parameter or an
/// annotated `let` of type `Option<Client>`, where treating `x.unwrap()` as an
/// `Option` types the call site wrong and, since `Option` is a known std type,
/// then concludes the following call leaves the crate.
const UNWRAPPING_METHODS: &[&str] = &[
    "expect",
    "into_inner",
    "unwrap",
    "unwrap_or_default",
    "unwrap_or_else",
];

/// Standard-library constructors whose result type is worth knowing, since the
/// value they produce is often what a sink is called on. The HTTP-client
/// builder entry points are here too: the client they build is the receiver
/// the `get`/`post`/.. sinks are restricted to.
///
/// The second element is the type produced *after* unwrapping any `Result` or
/// `Option`, matching how return types are indexed.
const STD_CONSTRUCTOR_RETURNS: &[(&str, &str)] = &[
    ("Client::builder", "ClientBuilder"),
    ("Command::new", "Command"),
    ("File::create", "File"),
    ("File::options", "OpenOptions"),
    ("File::open", "File"),
    ("OsString::from", "OsString"),
    ("PathBuf::from", "PathBuf"),
    ("String::from", "String"),
    ("String::new", "String"),
    ("TcpListener::bind", "TcpListener"),
    ("TcpStream::connect", "TcpStream"),
    ("Vec::new", "Vec"),
    ("Vec::with_capacity", "Vec"),
    ("ureq::agent", "Agent"),
    ("ureq::builder", "AgentBuilder"),
];

/// Methods of external builder types that return the builder, keyed by the
/// type token. Typing through them is what lets a receiver-typed sink see the
/// end of a chain; anything not listed leaves the chain untyped.
const EXTERNAL_BUILDER_METHODS: &[(&str, &[&str])] = &[
    (
        "Command",
        &[
            "arg",
            "arg0",
            "args",
            "creation_flags",
            "current_dir",
            "env",
            "env_clear",
            "env_remove",
            "envs",
            "gid",
            "groups",
            "pre_exec",
            "process_group",
            "raw_arg",
            "stderr",
            "stdin",
            "stdout",
            "uid",
        ],
    ),
    (
        "OpenOptions",
        &[
            "append",
            "create",
            "create_new",
            "custom_flags",
            "mode",
            "read",
            "truncate",
            "write",
        ],
    ),
];

/// External methods whose return type the sinks key on: a finisher's product
/// (`OpenOptions::open` → `File`), or the request builder an HTTP client's verb
/// starts (`Client::get` → `RequestBuilder`, which `send` finishes).
const EXTERNAL_METHOD_RETURNS: &[(&str, &str, &str)] = &[
    ("Client", "delete", "RequestBuilder"),
    ("Client", "get", "RequestBuilder"),
    ("Client", "head", "RequestBuilder"),
    ("Client", "patch", "RequestBuilder"),
    ("Client", "post", "RequestBuilder"),
    ("Client", "put", "RequestBuilder"),
    ("Client", "request", "RequestBuilder"),
    ("OpenOptions", "open", "File"),
];

/// The type an external method returns, when it is known: a listed builder
/// method keeps the builder, a listed finisher names its product, and any
/// method of a `*Builder` type other than `build` keeps the builder, which is
/// the builder pattern's own contract (`build` then yields the type the name
/// was built from, `ClientBuilder` → `Client`).
fn external_method_return(receiver_type: &str, method: &str) -> Option<String> {
    if EXTERNAL_BUILDER_METHODS
        .iter()
        .any(|(owner, methods)| *owner == receiver_type && methods.contains(&method))
    {
        return Some(receiver_type.to_string());
    }
    if let Some((_, _, returns)) = EXTERNAL_METHOD_RETURNS
        .iter()
        .find(|(owner, name, _)| *owner == receiver_type && *name == method)
    {
        return Some((*returns).to_string());
    }
    let built = receiver_type.strip_suffix("Builder")?;
    if built.is_empty() {
        return None;
    }
    if method == "build" {
        Some(built.to_string())
    } else {
        Some(receiver_type.to_string())
    }
}

/// Reduce a return type to the type a caller actually goes on to use.
///
/// A function returning `Result<Client, Error>` gives its caller a `Client`:
/// the wrapper is removed by `?` or `unwrap` before any method is called on the
/// value. Indexing the unwrapped type is what lets `let c = connect()?;` type
/// `c`, and costs nothing when the wrapper is kept, because `Result` and
/// `Option` are standard types whose own methods never resolve locally anyway.
/// Whether a type token is one of the wrappers [`unwrap_typing_wrapper`] peels.
fn is_typing_wrapper(token: &str) -> bool {
    matches!(last_segment_of_path(token), "Result" | "Option")
}

fn unwrap_typing_wrapper(return_type: &str) -> Option<String> {
    let trimmed = return_type.trim();
    let open = trimmed.find('<')?;
    if !trimmed.trim_end().ends_with('>') {
        return None;
    }
    let head = last_segment_of_path(&trimmed[..open]);
    if !matches!(head, "Result" | "Option") {
        return None;
    }
    let inner = &trimmed[open + 1..trimmed.trim_end().len() - 1];
    let first = split_generic_arguments(inner)
        .into_iter()
        .find(|argument| !argument.trim_start().starts_with('\''))?;
    // The inner type may itself be wrapped (`Result<Option<T>, E>`).
    unwrap_typing_wrapper(first).or_else(|| bare_type_token(first))
}

/// Return types of the workspace's own functions, for propagating a type
/// through `let x = f()` and through a method chain.
///
/// A key is dropped when candidates disagree: guessing between two same-named
/// functions with different return types would type a binding wrongly, which is
/// worse than leaving it unknown.
#[derive(Debug, Default)]
struct ReturnTypeIndex {
    /// `(receiver type token, method name) -> return type token`.
    by_type_method: HashMap<(String, String), String>,
    /// Free function, by bare name.
    by_name: HashMap<String, String>,
    /// Free function, by qualified name.
    by_qualified: HashMap<String, String>,
}

impl ReturnTypeIndex {
    fn build(functions: &[FunctionRecord]) -> Self {
        let mut index = Self::default();
        // Keys seen with conflicting return types, tracked so a later agreeing
        // entry cannot resurrect them.
        let mut poisoned_type_method: HashSet<(String, String)> = HashSet::new();
        let mut poisoned_name: HashSet<String> = HashSet::new();

        for function in functions {
            let Some(returns) = unwrap_typing_wrapper(&function.return_type)
                .or_else(|| bare_type_token(&function.return_type))
            else {
                continue;
            };
            let name = function.declaration.name.clone();
            match function
                .receiver_type
                .as_deref()
                .and_then(bare_type_token)
                .filter(|token| token != "Self")
            {
                Some(receiver) => {
                    let key = (receiver, name);
                    if poisoned_type_method.contains(&key) {
                        continue;
                    }
                    match index.by_type_method.get(&key) {
                        Some(existing) if existing != &returns => {
                            index.by_type_method.remove(&key);
                            poisoned_type_method.insert(key);
                        }
                        Some(_) => {}
                        None => {
                            index.by_type_method.insert(key, returns);
                        }
                    }
                }
                None => {
                    index
                        .by_qualified
                        .insert(function.declaration.qualified_name.clone(), returns.clone());
                    if poisoned_name.contains(&name) {
                        continue;
                    }
                    match index.by_name.get(&name) {
                        Some(existing) if existing != &returns => {
                            index.by_name.remove(&name);
                            poisoned_name.insert(name);
                        }
                        Some(_) => {}
                        None => {
                            index.by_name.insert(name, returns);
                        }
                    }
                }
            }
        }
        index
    }

    fn free_function(&self, callee: &str) -> Option<&str> {
        self.by_qualified
            .get(callee)
            .or_else(|| self.by_name.get(last_segment(callee)))
            .map(String::as_str)
    }

    fn method(&self, receiver_type: &str, method: &str) -> Option<&str> {
        self.by_type_method
            .get(&(receiver_type.to_string(), method.to_string()))
            .map(String::as_str)
    }
}

/// Infers the type of a simplified expression.
///
/// This is the structural counterpart to the name-keyed bindings: it follows
/// field accesses, references, constructor calls, local function returns, and
/// method-call returns, which is what types the receiver of a chained call.
fn infer_expr_type(
    expr: &SimpleExpr,
    bindings: &HashMap<String, String>,
    field_types: &HashMap<String, String>,
    return_types: &ReturnTypeIndex,
) -> Option<String> {
    match expr {
        SimpleExpr::Var(name) => bindings
            .get(name.as_str())
            .cloned()
            // A bare capitalized path is a type, not a binding (`Config::load`
            // arrives here as `Config`).
            .or_else(|| bare_type_token(name)),
        SimpleExpr::Reference { expr, .. } => {
            infer_expr_type(expr, bindings, field_types, return_types)
        }
        SimpleExpr::Field { base, field } => {
            let base_type = infer_expr_type(base, bindings, field_types, return_types)?;
            field_types.get(&format!("{base_type}::{field}")).cloned()
        }
        SimpleExpr::Call { callee, .. } => std_constructor_return(callee)
            .map(str::to_string)
            .or_else(|| constructor_type(callee))
            .or_else(|| return_types.free_function(callee).map(str::to_string)),
        SimpleExpr::MethodCall {
            receiver, method, ..
        } => {
            let receiver_type = infer_expr_type(receiver, bindings, field_types, return_types)?;
            // A pass-through method hands back what it was called on, so the
            // receiver's type carries through the call.
            let method_name = last_segment(method);
            if TYPE_PRESERVING_METHODS.contains(&method_name) {
                return Some(receiver_type);
            }
            // Unwrapping peels one `Result`/`Option` layer.
            if UNWRAPPING_METHODS.contains(&method_name) {
                return match unwrap_typing_wrapper(&receiver_type) {
                    Some(inner) => Some(inner),
                    // The receiver is a bare `Option`/`Result` token: it was
                    // bound from a type whose argument the binding table does
                    // not keep, so the unwrapped type is genuinely unknown.
                    // Reporting the wrapper instead would name a std type and
                    // so conclude — wrongly — that the next call leaves the
                    // crate; unknown over-approximates instead.
                    None if is_typing_wrapper(&receiver_type) => None,
                    // Anything else is already unwrapped (return types are
                    // indexed that way) and carries through.
                    None => Some(receiver_type),
                };
            }
            if let Some(returns) = return_types.method(&receiver_type, method_name) {
                return Some(returns.to_string());
            }
            // No local method answers: the receiver is an external type whose
            // method bodies the index never sees. Only the methods known to
            // hand back a builder carry a type through, so the chained
            // `Command::new(..).arg(a).arg(b)` types every hop `Command`.
            // Carrying the receiver through every unknown method instead typed
            // `resp.headers()` as the client it came from, and a later
            // `headers.get(&key)` fired the HTTP-client `get` sink.
            external_method_return(&receiver_type, method_name)
        }
        SimpleExpr::Compose(_) | SimpleExpr::Literal { .. } | SimpleExpr::Unknown => None,
    }
}

/// Type of the expression a method is called on.
///
/// Handles the two shapes the collector produces as plain token text: a bare
/// binding (`store`, `self`) and a field access chain (`self . sink`,
/// `self . inner . cache`). A chain walks the field table one hop at a time, so
/// it resolves only while every hop's owning type is known.
fn resolve_receiver_type(
    receiver: &str,
    receiver_expr: Option<&SimpleExpr>,
    type_bindings: &HashMap<String, String>,
    element_bindings: &HashMap<String, String>,
    field_types: &HashMap<String, String>,
    field_element_types: &HashMap<String, String>,
    return_types: &ReturnTypeIndex,
) -> Option<String> {
    // An indexed receiver (`stores[i]`, `self.handlers[0]`) dispatches on the
    // container's *element*, not the container. The structured form has
    // already collapsed the index onto its base, which would type the receiver
    // as the container — a `Vec`, and thence "leaves the crate" — so the
    // element view runs first, on the text form.
    if receiver.trim_end().ends_with(']')
        && let Some(base) = strip_index_suffix(receiver)
        && let Some(element) = element_of_dotted_path(
            base,
            type_bindings,
            element_bindings,
            field_types,
            field_element_types,
        )
    {
        return Some(element);
    }
    // The structured form can express a call result, which the text form
    // cannot, so it is tried first.
    if let Some(expr) = receiver_expr
        && let Some(inferred) = infer_expr_type(expr, type_bindings, field_types, return_types)
    {
        return Some(inferred);
    }
    let receiver = receiver.trim();
    if let Some(direct) = type_bindings.get(receiver) {
        return Some(direct.clone());
    }
    // Only a pure dotted path of identifiers can be walked; anything with a
    // call, index, or operator in it is out of scope here.
    let mut hops = receiver.split('.').map(str::trim);
    let base = hops.next()?;
    if base.is_empty() {
        return None;
    }
    let mut current = type_bindings.get(base)?.clone();
    for field in hops {
        if field.is_empty() || !field.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return None;
        }
        current = field_types.get(&format!("{current}::{field}"))?.clone();
    }
    Some(current)
}

/// Keeps the candidates whose declaring type matches the receiver's type.
///
/// The id -> qualified-name lookup is passed in rather than searched for. It
/// used to be recovered by scanning the whole local function index per
/// candidate, which made call-graph construction quadratic in the workspace
/// size: on wasm-tools 1.247.0 that single scan was 24 of the 28 seconds a full
/// run took.
fn filter_by_receiver_type(
    candidates: &[u32],
    interner: &FunctionIdInterner<'_>,
    name_facts: &[FunctionNameFacts<'_>],
    receiver_type: &str,
    method: &str,
) -> Vec<u32> {
    let target_token = last_segment(receiver_type);
    let mut kept: Vec<u32> = Vec::new();
    for handle in candidates {
        if let Some(position) = interner.position(*handle)
            && name_facts[position].declares_and_ends_with(target_token, method)
        {
            kept.push(*handle);
        }
    }
    kept
}

#[cfg(test)]
mod impl_form_matching_tests {
    use super::name_facts_of;

    #[test]
    fn an_impl_form_name_declares_the_type_it_implements_for() {
        let name = "context_impl_app::<impl ToJson<ApiCtx> for fakeuuid::Uuid>::to_json";
        let facts = name_facts_of(name);
        assert!(facts.declares_and_ends_with("Uuid", "to_json"));
        assert!(facts.declares_and_ends_with("fakeuuid::Uuid", "to_json"));
        assert!(!facts.declares_and_ends_with("Product", "to_json"));
        assert!(!facts.declares_and_ends_with("Uuid", "pair"));
    }

    #[test]
    fn a_plain_qualified_name_matches_by_segment_as_before() {
        let facts = name_facts_of("context_impl_app::MyUuid::to_json");
        assert!(facts.declares_and_ends_with("MyUuid", "to_json"));
    }
}

/// The implementing type of a qualified name spelled after an impl block
/// (`fakeuuid::Uuid` of
/// `app::<impl ToJson<ApiCtx> for fakeuuid::Uuid>::to_json`), when the name
/// has that shape.
fn qualified_impl_self_type(qname: &str) -> Option<&str> {
    // The impl part is the first top-level `<...>` group that starts with
    // `impl `, followed by the crate path's `::`. The bracket is the
    // needle's last character.
    let open = qname.find("::<impl ")? + "::<".len() - 1;
    let close = matching_angle_close(&qname[open..])?;
    // The close is the index of the group's `>` in the slice from `open`, so
    // the body is what sits between the brackets.
    let body = &qname[open + 1..open + close];
    let body = body.strip_prefix("impl ")?;
    let for_at = top_level_separator(body, " for ")?;
    Some(body[for_at + " for ".len()..].trim())
}

/// Index of the `>` that closes the angle group starting at the beginning of
/// `text`.
fn matching_angle_close(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (index, ch) in text.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// Index of the first `needle` outside any `<` `>` group in `text`.
fn top_level_separator(text: &str, needle: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (index, ch) in text.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 && text[index..].starts_with(needle) => return Some(index),
            _ => {}
        }
    }
    None
}

/// Split a qualified name on `::` that sit outside generic arguments, yielding
/// each segment with its generic arguments and lifetimes removed.
fn split_qualified_segments(qname: &str) -> impl Iterator<Item = &str> {
    let mut segments = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let bytes = qname.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b':' if depth == 0 && qname[index..].starts_with("::") => {
                segments.push(&qname[start..index]);
                index += 2;
                start = index;
                continue;
            }
            _ => {}
        }
        index += 1;
    }
    segments.push(&qname[start..]);
    segments
        .into_iter()
        .map(|segment| match segment.find('<') {
            Some(open) => segment[..open].trim(),
            None => segment.trim(),
        })
        .filter(|segment| !segment.is_empty())
}

/// Best-effort, function-local receiver-type inference (P1.2).
///
/// Walks the function's operations looking for the small set of patterns
/// that unambiguously reveal a variable's type without running typeck:
/// * `let x: T = ...;`                → x:T
/// * `let x = T::new(...);`           → x:T   (T capitalized, simple ident)
/// * `let x = path::Type::new(...);`  → x:Type
/// * `let mut x = ...;` parameters    → x:param_type
///
/// Plus the function's parameter types seed bindings for `&self`/params.
///
/// Returned map keys are variable names (identifiers, not field accesses),
/// values are bare type tokens (e.g. `FileStore`, `Config`) suitable for the
/// resolver's path-segment match in [`filter_by_receiver_type`].
fn infer_type_bindings(
    function: &FunctionRecord,
    field_types: &HashMap<String, String>,
    field_element_types: &HashMap<String, String>,
    return_types: &ReturnTypeIndex,
) -> HashMap<String, String> {
    let mut bindings = HashMap::new();

    // `self` is the impl's own type, known exactly. Without this, every
    // `self.method()` inside an impl fell back to over-approximation even
    // though its receiver type was never in doubt.
    let self_type = function
        .receiver_type
        .as_deref()
        .and_then(bare_type_token)
        .filter(|token| token != "Self");

    // Parameters: name -> declared type (last segment, stripped of & / mut).
    for (name, ty) in function.params.iter().zip(function.param_types.iter()) {
        if name.is_empty() || ty.is_empty() {
            continue;
        }
        // The receiver parameter's type renders as `Self`, which would shadow
        // the impl type resolved above with a token that matches no impl.
        if name == "self" {
            continue;
        }
        if let Some(token) = bare_type_token(ty) {
            // A parameter written `Self` means the impl type.
            let token = match (token.as_str(), self_type.as_deref()) {
                ("Self", Some(self_type)) => self_type.to_string(),
                _ => token,
            };
            bindings.insert(name.clone(), token);
        }
    }

    if let Some(self_type) = self_type {
        bindings.insert("self".to_string(), self_type);
    }

    // An explicit annotation outranks every inference above it.
    for (name, declared) in &function.declared_types {
        bindings.insert(name.clone(), declared.clone());
    }

    // A `for` loop variable takes the element type of what it iterates:
    // `for s in &shapes` over a `Vec<Box<dyn Store>>` makes `s` a `Store`
    // receiver, which is how heterogeneous collections dispatch at all. The
    // iterable's element is resolved the same way an indexed receiver's is;
    // bindings recorded above keep precedence, so an explicit annotation never
    // loses to a loop.
    if !function.loop_iterables.is_empty() {
        let element_bindings = infer_element_bindings(function);
        for (var, iterable) in &function.loop_iterables {
            if bindings.contains_key(var) {
                continue;
            }
            if let Some(element) = element_of_dotted_path(
                iterable,
                &bindings,
                &element_bindings,
                field_types,
                field_element_types,
            ) {
                bindings.insert(var.clone(), element);
            }
        }
    }

    // Walk assignments to harvest `let x: T = ...`, `let x = T::new(...)`, and
    // — via the return-type index — `let x = f()` and `let x = a.b().c()`.
    //
    // Repeated because a binding can depend on one that is itself inferred
    // (`let a = make(); let b = a.next();`), and although the operations are in
    // source order a type can also flow backwards through a later reassignment
    // or around a loop. Each pass settles at least one more link of every chain
    // of dependent assignments, so `n` assignments reach the fixpoint within
    // `n` passes, and a pass that changes nothing ends the walk at once. The
    // bound only matters when reassignments feed types around a cycle that has
    // no fixpoint, where further passes would repeat themselves forever.
    let assignments = function
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::Assign { .. }))
        .count();
    for _ in 0..=assignments {
        let before = bindings.clone();
        for op in &function.operations {
            let Operation::Assign { target, value } = op else {
                continue;
            };
            let Some(var) = bare_ident(target) else {
                continue;
            };
            // A loop variable's binding is the iterable's ELEMENT type
            // (inserted above); the taint assignment recorded for it names
            // the whole iterable, and must not re-type the variable as the
            // container.
            if function.loop_iterables.iter().any(|(v, _)| *v == var) {
                continue;
            }
            let inferred = binding_from_simple_expr(target, value)
                .map(|(_, ty)| ty)
                .or_else(|| infer_expr_type(value, &bindings, field_types, return_types));
            if let Some(ty) = inferred {
                bindings.insert(var, ty);
            }
        }
        if bindings == before {
            break;
        }
    }

    bindings
}

/// Element types of a function's own bindings: parameters and annotated `let`
/// bindings whose written type is a container (`stores: Vec<Box<dyn Store>>`
/// → `stores` dispatches as `Store` when indexed or iterated).
fn infer_element_bindings(function: &FunctionRecord) -> HashMap<String, String> {
    let mut element_bindings = HashMap::new();
    for (name, type_text) in function.params.iter().zip(function.param_types.iter()) {
        if name.is_empty() || name == "self" {
            continue;
        }
        if let Some(element) = container_element_type_of(type_text) {
            element_bindings.insert(name.clone(), element);
        }
    }
    for (name, element) in &function.declared_element_types {
        element_bindings.insert(name.clone(), element.clone());
    }
    element_bindings
}

/// Element type that a dotted receiver path dispatches on, if known.
///
/// A bare name resolves through the function's own element bindings (a
/// parameter or annotated `let` of container type). A dotted path walks the
/// field table hop by hop and takes the *last* hop's element:
/// `self.handlers` on a `Vec<Box<dyn Handler>>` field is a `Handler`. An
/// intermediate hop whose type is a container dead-ends — typing through the
/// element of a mid-path index is not modelled, and guessing would be wrong.
fn element_of_dotted_path(
    path: &str,
    type_bindings: &HashMap<String, String>,
    element_bindings: &HashMap<String, String>,
    field_types: &HashMap<String, String>,
    field_element_types: &HashMap<String, String>,
) -> Option<String> {
    let mut hops = path.split('.').map(str::trim);
    let base = hops.next()?;
    if base.is_empty() || !base.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    let fields: Vec<&str> = hops.collect();
    if fields.is_empty() {
        return element_bindings.get(base).cloned();
    }
    let mut current = type_bindings.get(base)?.clone();
    let (&last, parents) = fields.split_last()?;
    for field in parents {
        if field.is_empty() || !field.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return None;
        }
        current = field_types.get(&format!("{current}::{field}"))?.clone();
    }
    if last.is_empty() || !last.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    field_element_types
        .get(&format!("{current}::{last}"))
        .cloned()
}

/// Drop one trailing index suffix from receiver text: `stores [ i ]` →
/// `stores`. `None` when the text does not end in a balanced `[…]` group.
fn strip_index_suffix(receiver: &str) -> Option<&str> {
    let trimmed = receiver.trim_end();
    if !trimmed.ends_with(']') {
        return None;
    }
    let mut depth = 0i32;
    for (index, ch) in trimmed.char_indices().rev() {
        match ch {
            ']' => depth += 1,
            '[' => {
                depth -= 1;
                if depth == 0 {
                    return Some(trimmed[..index].trim());
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether this receiver dispatches through a vtable: either the receiver text
/// itself spells `dyn`, or it is (rooted at) a binding whose written type did.
///
/// The written-type check matters because `dyn Store` and `impl Store` reduce
/// to the same token; only the former is a trait object, and the latter must
/// keep its static-dispatch treatment.
fn receiver_names_trait_object(
    receiver_text: Option<&str>,
    dyn_bindings: &HashSet<String>,
) -> bool {
    let Some(text) = receiver_text else {
        return false;
    };
    if type_text_is_trait_object(text) {
        return true;
    }
    let base = text
        .trim()
        .split('.')
        .next()
        .map(str::trim)
        .unwrap_or_default();
    !base.is_empty() && dyn_bindings.contains(base)
}

/// The non-object-safe local trait this call site would dispatch through, if
/// it is one: `(trait name, reasons)`.
fn object_safety_violation(
    call: &SimplifiedCall,
    context: &ResolutionContext<'_>,
    type_bindings: &HashMap<String, String>,
    element_bindings: &HashMap<String, String>,
    dyn_bindings: &HashSet<String>,
) -> Option<(String, Vec<String>)> {
    call.method_name.as_ref()?;
    if !receiver_names_trait_object(call.receiver_text.as_deref(), dyn_bindings) {
        return None;
    }
    let receiver_type = resolve_receiver_type(
        call.receiver_text.as_deref()?,
        call.receiver_expr.as_ref(),
        type_bindings,
        element_bindings,
        context.field_types,
        context.field_element_types,
        context.return_types,
    )?;
    let reasons = context.trait_index.non_object_safe.get(&receiver_type)?;
    if reasons.is_empty() {
        return None;
    }
    Some((receiver_type, reasons.clone()))
}

fn binding_from_simple_expr(target: &str, value: &SimpleExpr) -> Option<(String, String)> {
    let var = bare_ident(target)?;
    match value {
        SimpleExpr::Call { callee, .. } => {
            // T::new(...) or path::Type::new(...) — type is the segment before
            // the final `::new`-style constructor.
            if let Some(ty) = constructor_type(callee) {
                return Some((var, ty));
            }
            None
        }
        SimpleExpr::Var(name) => {
            // `let x = y;` propagates y's type if it's a simple type-ident
            // that looks like a capitalized type.
            if let Some(token) = bare_type_token(name) {
                return Some((var, token));
            }
            None
        }
        _ => None,
    }
}

fn bare_ident(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first = trimmed.chars().next()?;
    if !first.is_alphabetic() && first != '_' {
        return None;
    }
    // Reject `x.y` / `x[0]` / `&x` — only plain identifiers count as bindings.
    if trimmed.chars().any(|c| !(c.is_alphanumeric() || c == '_')) {
        return None;
    }
    Some(trimmed.to_string())
}

/// Wrappers a method call sees through by `Deref` coercion.
///
/// `arc.method()` can mean `Arc::method` or, far more often, a method of the
/// pointee, so resolving the receiver type has to look inside these. Containers
/// with methods of their own (`Vec`, `Option`, `HashMap`, ...) are deliberately
/// absent: `vec.push(..)` means `Vec::push`, not a method of the element type.
const DEREF_TRANSPARENT_WRAPPERS: &[&str] = &[
    "Arc",
    "Box",
    "Cow",
    "MappedMutexGuard",
    "MappedRwLockReadGuard",
    "MappedRwLockWriteGuard",
    "MutexGuard",
    "Pin",
    "Rc",
    "Ref",
    "RefMut",
    "RwLockReadGuard",
    "RwLockWriteGuard",
];

/// Standard-library and core types rusi models by name.
///
/// Used as positive evidence that a receiver's impls are *not* local: a method
/// call on a `Vec` cannot land on a local `push`. The list only needs the types
/// that commonly receive method calls; anything absent simply stays unknown,
/// which is the conservative direction.
const KNOWN_STD_TYPES: &[&str] = &[
    "Arc",
    "BTreeMap",
    "BTreeSet",
    "BinaryHeap",
    "Box",
    "Cell",
    "Command",
    "Cow",
    "Duration",
    "File",
    "HashMap",
    "HashSet",
    "Instant",
    "IpAddr",
    "Mutex",
    "OsStr",
    "OsString",
    "Option",
    "Path",
    "PathBuf",
    "RefCell",
    "Result",
    "Rc",
    "RwLock",
    "SocketAddr",
    "String",
    "TcpListener",
    "TcpStream",
    "Vec",
    "VecDeque",
    "str",
];

/// Whether `token` names a type from the standard library.
fn is_std_type(token: &str) -> bool {
    KNOWN_STD_TYPES.contains(&token)
}

/// The type a known standard-library constructor produces, already unwrapped.
fn std_constructor_return(callee: &str) -> Option<&'static str> {
    // Match on the last two path segments so `std::fs::File::open` and `File::open`
    // both hit.
    let segments: Vec<&str> = callee.rsplit("::").take(2).collect();
    if segments.len() < 2 {
        return None;
    }
    let suffix = format!("{}::{}", segments[1], segments[0]);
    STD_CONSTRUCTOR_RETURNS
        .iter()
        .find(|(pattern, _)| *pattern == suffix)
        .map(|(_, returns)| *returns)
}

/// Reduce a type as written to the bare type token a method call dispatches on.
///
/// Strips references and `mut`, then peels `Deref`-transparent wrappers so
/// `&mut Arc<db::Client>` resolves to `Client`. Returns `None` for primitives
/// and anything that does not look like a user-defined type; the resolver only
/// uses this to disambiguate between same-named methods.
fn bare_type_token(ty: &str) -> Option<String> {
    let mut current = ty.trim();
    loop {
        // Peel parentheses (the token stream wraps parenthesized types:
        // `&(dyn Store + Send)` renders as `& (dyn Store + Send)`), then
        // references, then `mut`, `dyn`, and `impl` markers. The loop runs
        // until nothing peels, so the order the markers appear in resolves
        // itself.
        let candidate = strip_matched_parens(current.trim()).unwrap_or_else(|| current.trim());
        let candidate = candidate.trim_start_matches('&').trim();
        let peeled = candidate
            .strip_prefix("mut ")
            .or_else(|| candidate.strip_prefix("dyn "))
            .or_else(|| candidate.strip_prefix("impl "))
            .unwrap_or(candidate)
            .trim();
        if peeled == current {
            break;
        }
        current = peeled;
    }

    // A trait object carries one vtable — the principal trait's. The bounds
    // after `+` are auto traits and lifetimes, which add no vtable entries, so
    // `dyn Error + Send + Sync` dispatches exactly like `dyn Error`. Cut them
    // off; the cut is top-level, so a nested object such as
    // `Box<dyn Fn() -> Box<dyn E + Send>>` keeps its inner bounds intact. The
    // remainder re-enters the reduction, because cutting usually exposes a
    // parenthesized object (`(dyn Store + Send)`) that still needs peeling.
    if let Some(plus) = top_level_plus(current) {
        return bare_type_token(&current[..plus]);
    }

    // A generic application: decide whether to look inside it.
    if let Some(open) = current.find('<')
        && current.trim_end().ends_with('>')
    {
        let head = last_segment_of_path(&current[..open]);
        if DEREF_TRANSPARENT_WRAPPERS.contains(&head) {
            let inner = &current[open + 1..current.trim_end().len() - 1];
            // `Cow<'a, T>` and `Pin<Box<T>>`: the pointee is the last argument
            // that is not a lifetime.
            let argument = split_generic_arguments(inner)
                .into_iter()
                .rev()
                .find(|argument| !argument.trim_start().starts_with('\''))?;
            return bare_type_token(argument);
        }
        current = &current[..open];
    }

    let last = last_segment_of_path(current);
    let first = last.chars().next()?;
    // Capitalized = conventionally a type name. This intentionally misses
    // primitive types (lowercase) — we only need it to disambiguate
    // user-defined types in method dispatch.
    if first.is_uppercase() && last.chars().all(|c| c.is_alphanumeric() || c == '_') {
        Some(last.to_string())
    } else {
        None
    }
}

/// Byte offset of the first `+` outside any bracket, or `None`.
///
/// The token stream text of `Box<dyn Error + Send>` is
/// `Box < dyn Error + Send >`; a `+` between `<` and `>` is a bound of the
/// *inner* object, not of the type being reduced. The `>` of a `->` return
/// arrow is not a bracket, or `Fn() -> Box<dyn E + Send>` would unbalance.
fn top_level_plus(text: &str) -> Option<usize> {
    let mut depth = 0i32;
    for (index, ch) in text.char_indices() {
        match ch {
            '<' | '(' | '[' => depth += 1,
            '>' if !text[..index].ends_with('-') => depth -= 1,
            ')' | ']' => depth -= 1,
            '+' if depth == 0 => return Some(index),
            _ => {}
        }
    }
    None
}

/// The text inside a leading `(…)` group, when the opening parenthesis at the
/// start is the one closed at the end.
fn strip_matched_parens(text: &str) -> Option<&str> {
    if !text.starts_with('(') || !text.ends_with(')') {
        return None;
    }
    let mut depth = 0i32;
    for (index, ch) in text.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    // The opening parenthesis closes here; only a match at
                    // the very end makes the pair strippable.
                    return (index == text.len() - 1).then_some(&text[1..text.len() - 1]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Reduce a container type as written to the token its *element* dispatches on.
///
/// `bare_type_token` stops at the container on purpose — `shapes.push(..)` means
/// `Vec::push`, not a method of the element — so iterating or indexing the
/// container needs this inverse view: `Vec<Box<dyn Store>>`,
/// `HashMap<String, Box<dyn Store>>`, and `&[Box<dyn Store>]` all reduce to
/// `Store`. Requires the top-level type to actually be a container (generic
/// application, slice, or array); a bare `Grid` has no statically visible
/// element, and returning the type itself would mistype every loop variable
/// drawn from it.
fn container_element_type_of(ty: &str) -> Option<String> {
    let mut current = ty.trim();
    loop {
        let peeled = current
            .trim()
            .trim_start_matches('&')
            .trim()
            .strip_prefix("mut ")
            .unwrap_or_else(|| current.trim().trim_start_matches('&').trim())
            .trim();
        if peeled == current {
            break;
        }
        current = peeled;
    }

    // Slices `[T]` and arrays `[T; N]`.
    if current.starts_with('[') && current.trim_end().ends_with(']') {
        let inner = &current[1..current.trim_end().len() - 1];
        let element = match inner.find(';') {
            Some(separator) => &inner[..separator],
            None => inner,
        };
        return bare_type_token(last_tuple_member(element));
    }

    let open = current.find('<')?;
    if !current.trim_end().ends_with('>') {
        return None;
    }
    let head = last_segment_of_path(&current[..open]);
    // Deref-transparent wrappers are containers here too: the element of
    // `Box<dyn Store>` is the trait object itself.
    let is_container =
        CONTAINER_TYPES.contains(&head) || DEREF_TRANSPARENT_WRAPPERS.contains(&head);
    if !is_container {
        return None;
    }
    let inner = &current[open + 1..current.trim_end().len() - 1];
    // A map's element for iteration and indexing is its *value*: the last
    // argument. Lifetimes are not types an element can dispatch on.
    let argument = split_generic_arguments(inner)
        .into_iter()
        .rev()
        .find(|argument| !argument.trim_start().starts_with('\''))?;
    // A collection of pairs (`Vec<(String, Box<dyn Handler>)>`, the id-keyed
    // subscriber-list shape) dispatches on the value half: the last member.
    bare_type_token(last_tuple_member(argument))
}

/// The last top-level member of a tuple type, or the text itself when it is
/// not a tuple: `(String, Box<dyn Store>)` → `Box<dyn Store>`.
fn last_tuple_member(text: &str) -> &str {
    let Some(inner) = strip_matched_parens(text.trim()) else {
        return text;
    };
    split_generic_arguments(inner)
        .split_last()
        .map(|(member, _)| *member)
        .unwrap_or(inner)
}

/// Container types whose elements this analysis can type.
///
/// Not every generic type is a container: `PhantomData<T>` owns no `T`, and a
/// user collection custom-`Deref`ing to a slice is not modelled. The list is
/// the standard library's owning containers plus the pointer wrappers that
/// hold their element whole.
const CONTAINER_TYPES: &[&str] = &[
    "BTreeMap",
    "BTreeSet",
    "BinaryHeap",
    "HashMap",
    "HashSet",
    "LinkedList",
    "Vec",
    "VecDeque",
];

/// The single binding a `for` loop introduces, for typing purposes.
///
/// `for &item in &slice` still names its variable `item`; `for (k, v) in &map`
/// binds the *value* — the dispatching half — as `v`.
fn loop_pattern_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pat_ident) => Some(pat_ident.ident.to_string()),
        Pat::Reference(pat_ref) => loop_pattern_ident(&pat_ref.pat),
        Pat::Type(pat_type) => loop_pattern_ident(&pat_type.pat),
        Pat::Tuple(pat_tuple) => pat_tuple.elems.last().and_then(loop_pattern_ident),
        _ => None,
    }
}

/// Every variable a pattern binds, in source order: `Some(x)`, `Ok((a, b))`,
/// `Point { x, y: py }`, `[first, .., last]`, `&(k, v)`, `a | a`, `n @ 1..=9`.
/// Taint treats each as holding the whole scrutinee's data, the same
/// over-approximation a `vec![..]` binding already makes for its elements.
///
/// `syn` parses a bare `None`, a unit variant or a constant in pattern
/// position as an identifier pattern too; those are UPPERCASE-initial by Rust
/// convention and bind nothing, so they are skipped.
fn pattern_bindings(pat: &Pat) -> Vec<String> {
    fn walk(pat: &Pat, out: &mut Vec<String>) {
        match pat {
            Pat::Ident(pat_ident) => {
                let name = pat_ident.ident.to_string();
                let binds = !name.starts_with(|c: char| c.is_uppercase());
                if binds && !out.contains(&name) {
                    out.push(name);
                }
                if let Some((_, sub)) = &pat_ident.subpat {
                    walk(sub, out);
                }
            }
            Pat::Tuple(tuple) => tuple.elems.iter().for_each(|elem| walk(elem, out)),
            Pat::TupleStruct(tuple) => tuple.elems.iter().for_each(|elem| walk(elem, out)),
            Pat::Struct(pat_struct) => pat_struct
                .fields
                .iter()
                .for_each(|field| walk(&field.pat, out)),
            Pat::Slice(slice) => slice.elems.iter().for_each(|elem| walk(elem, out)),
            Pat::Or(or) => or.cases.iter().for_each(|case| walk(case, out)),
            Pat::Reference(reference) => walk(&reference.pat, out),
            Pat::Type(pat_type) => walk(&pat_type.pat, out),
            Pat::Paren(paren) => walk(&paren.pat, out),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(pat, &mut out);
    out
}

/// The value a destructured name is bound from, for taint only. A name inside
/// a pattern holds part of the scrutinee, not the scrutinee itself —
/// `Command::Get(cmd)` binds a `Get`, not a `Command` — so the binding must
/// carry the data without the scrutinee's type. A one-element `Compose` does
/// exactly that: it evaluates to its element's taint and types as nothing.
fn destructured_value(value: SimpleExpr) -> SimpleExpr {
    SimpleExpr::Compose(vec![value])
}

/// The dotted receiver path a `for` loop's iterable draws from, when it has one.
///
/// Recognized shapes: a plain path (`shapes`, `self.handlers`), optionally
/// behind `&`/parentheses, optionally through the standard iterator
/// constructors (`shapes.iter()`, `self.handlers().into_iter()`). Anything
/// else — `a.chain(b)`, `xs.map(f)`, a range — has no element type this
/// analysis can name, and returning one would mistype the loop variable.
fn for_loop_iterable_path(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Reference(reference) => for_loop_iterable_path(&reference.expr),
        Expr::Paren(paren) => for_loop_iterable_path(&paren.expr),
        Expr::MethodCall(call) => {
            let method = call.method.to_string();
            if matches!(method.as_str(), "iter" | "iter_mut" | "into_iter") {
                dotted_ident_path(&call.receiver)
            } else {
                None
            }
        }
        Expr::Path(_) | Expr::Field(_) => dotted_ident_path(expr),
        _ => None,
    }
}

/// Dotted identifier path of an expression: `shapes`, `self.handlers`.
///
/// Index and call expressions end the walk — `xs[i].inner` stays untyped
/// rather than being typed as if the index were not there.
fn dotted_ident_path(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(path) if path.qself.is_none() && path.path.leading_colon.is_none() => {
            let mut segments = Vec::new();
            for segment in &path.path.segments {
                if !segment.arguments.is_none() {
                    return None;
                }
                segments.push(segment.ident.to_string());
            }
            Some(segments.join("."))
        }
        Expr::Field(field) => match &field.member {
            syn::Member::Named(ident) => {
                Some(format!("{}.{}", dotted_ident_path(&field.base)?, ident))
            }
            syn::Member::Unnamed(_) => None,
        },
        _ => None,
    }
}

/// Methods that hand out a guard or a reference to their receiver's contents,
/// so a write through the result (`*CONFIG.lock().unwrap() = v`) lands in the
/// receiver.
const GUARD_ACCESSOR_METHODS: &[&str] = &[
    "as_mut",
    "borrow_mut",
    "deref_mut",
    "expect",
    "get_mut",
    "lock",
    "unwrap",
    "write",
];

/// The binding a `*target = value` write lands in: `*v` writes `v`, and
/// `*STATE.lock().unwrap()` writes `STATE` through its guard.
fn deref_write_target(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Paren(paren) => deref_write_target(&paren.expr),
        Expr::MethodCall(call)
            if GUARD_ACCESSOR_METHODS.contains(&call.method.to_string().as_str()) =>
        {
            deref_write_target(&call.receiver)
        }
        other => dotted_ident_path(other),
    }
}

/// `+=`, `-=`, `|=` and the other compound assignments, which write their
/// left operand.
fn binary_op_assigns(op: &syn::BinOp) -> bool {
    matches!(
        op,
        syn::BinOp::AddAssign(_)
            | syn::BinOp::SubAssign(_)
            | syn::BinOp::MulAssign(_)
            | syn::BinOp::DivAssign(_)
            | syn::BinOp::RemAssign(_)
            | syn::BinOp::BitXorAssign(_)
            | syn::BinOp::BitAndAssign(_)
            | syn::BinOp::BitOrAssign(_)
            | syn::BinOp::ShlAssign(_)
            | syn::BinOp::ShrAssign(_)
    )
}

/// Last `::` segment of a path, ignoring whitespace the token stream inserts.
fn last_segment_of_path(path: &str) -> &str {
    path.trim()
        .rsplit("::")
        .next()
        .unwrap_or_default()
        .trim()
        .trim_end_matches(|c: char| c == '>' || c.is_whitespace())
        .trim()
}

/// Split generic arguments on top-level commas.
fn split_generic_arguments(inner: &str) -> Vec<&str> {
    let mut arguments = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (index, ch) in inner.char_indices() {
        match ch {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                arguments.push(&inner[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    arguments.push(&inner[start..]);
    arguments
}

fn constructor_type(callee: &str) -> Option<String> {
    let parts: Vec<&str> = callee.split("::").collect();
    if parts.len() < 2 {
        // `MyUuid(id)`: a tuple-struct constructor is a call of the type's
        // own name, spelled the way a type is.
        return bare_type_token(parts.first().copied()?);
    }
    let final_seg = parts.last().copied()?;
    // Convention: `new`, `default`, `from`, `with_` are constructors.
    let is_constructor = matches!(
        final_seg,
        "new" | "default" | "from" | "with_capacity" | "with_rows"
    );
    if !is_constructor {
        return None;
    }
    // Type is the segment immediately before the constructor.
    let candidate = parts[parts.len() - 2];
    bare_type_token(candidate)
}

fn normalize_local_path(callee: &str, package_path: &str) -> String {
    if callee.starts_with("crate::") {
        format!("{}::{}", package_path, callee.trim_start_matches("crate::"))
    } else if callee.contains("::") {
        if callee.starts_with(package_path) {
            callee.to_string()
        } else {
            format!("{package_path}::{callee}")
        }
    } else {
        format!("{package_path}::{callee}")
    }
}

fn last_segment(value: &str) -> &str {
    value.rsplit("::").next().unwrap_or(value)
}

fn inferred_package_path(callee: &str) -> String {
    if callee.contains("::") {
        callee.split("::").next().unwrap_or(callee).to_string()
    } else {
        String::new()
    }
}

#[allow(clippy::too_many_arguments)]
fn build_data_flow(
    mode: &str,
    mut functions: Vec<FunctionRecord>,
    static_initializers: &[StaticInitializer],
    patterns: DataFlowPatternSet,
    field_types: &HashMap<String, String>,
    field_element_types: &HashMap<String, String>,
    trait_index: &TraitImplIndex,
    max_call_candidates: usize,
) -> DataFlowEvidence {
    // Body-less records (a dependency at the lighter tier) are excluded: their
    // empty operation lists would summarize as "taint stops here" and delete
    // real flows through them. A call to one stays unresolved for data-flow
    // purposes, which is the conservative reading.
    let setup_started = std::time::Instant::now();
    functions.retain(|function| function.has_body);
    let functions = functions.as_slice();
    let local_index = build_local_function_index(functions);
    let function_map: HashMap<String, &FunctionRecord> = functions
        .iter()
        .map(|function| (function.declaration.id.clone(), function))
        .collect();
    let return_types = ReturnTypeIndex::build(functions);
    stats::record_phase("dataflow_setup", setup_started.elapsed().as_micros() as u64);
    let indexes = TypeIndexes {
        field_types,
        field_element_types,
        return_types: &return_types,
    };
    let tables = stats::time_phase("dataflow_call_tables", || {
        CallTables::build(
            functions,
            static_initializers,
            &local_index,
            &patterns,
            trait_index,
            &indexes,
            max_call_candidates,
        )
    });
    let summary_rows = stats::time_phase("summary_fixpoint", || {
        infer_summaries(functions, &tables, &indexes)
    });
    let static_source_seeds =
        infer_static_source_seeds(functions, static_initializers, &summary_rows, &tables);
    // Callers outside the fixpoint address summaries by declaration id, so
    // the rows return to the keyed map before the concrete pass reads them.
    let summaries: BTreeMap<String, FunctionSummary> = functions
        .iter()
        .zip(summary_rows)
        .map(|(function, summary)| (function.declaration.id.clone(), summary))
        .collect();
    let partials = stats::time_phase("concrete_pass", || {
        parallel_map_collect(functions, |function| {
            let mut builder = DataFlowBuilder::new(
                mode,
                &patterns,
                &summaries,
                &function_map,
                &indexes,
                &static_source_seeds,
                &tables,
            );
            builder.materialize_function(function);
            builder
        })
    });
    let mut builder = DataFlowBuilder::new(
        mode,
        &patterns,
        &summaries,
        &function_map,
        &indexes,
        &static_source_seeds,
        &tables,
    );
    for partial in partials {
        builder.merge_materialized(partial);
    }
    builder.finish()
}

/// Built-in packs focused on stable-Rust APIs that are both common and
/// semantically meaningful for review-oriented slicing.
pub fn built_in_dataflow_patterns() -> DataFlowPatternSet {
    DataFlowPatternSet {
        sources: vec![
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "std::env::var".to_string(),
                category: "env".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "std::env::var_os".to_string(),
                category: "env".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "env::var".to_string(),
                category: "env".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "std::env::args".to_string(),
                category: "cli".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "env::args".to_string(),
                category: "cli".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "std::env::args_os".to_string(),
                category: "cli".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "env::args_os".to_string(),
                category: "cli".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "std::fs::read_to_string".to_string(),
                category: "file".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "fs::read_to_string".to_string(),
                category: "file".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "std::fs::read".to_string(),
                category: "file".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "fs::read".to_string(),
                category: "file".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            // Method forms of the file reads: `File::open(p).read_to_string
            // (&mut s)` reads through a handle rather than the one-call
            // helpers, and the read lands in a `&mut` out-parameter.
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "read_to_string".to_string(),
                category: "file".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "read_to_end".to_string(),
                category: "file".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            // Whole-environment iteration yields attacker-adjacent values
            // the same way a per-key lookup does.
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "std::env::vars".to_string(),
                category: "env".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "env::vars".to_string(),
                category: "env".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "std::env::vars_os".to_string(),
                category: "env".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "env::vars_os".to_string(),
                category: "env".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "std::io::stdin".to_string(),
                category: "cli".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "stdin".to_string(),
                category: "cli".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            // A file handle opened for reading yields the file's contents
            // through `BufReader::new(f).lines()`, `f.read_line(..)` and the
            // like, exactly as the one-call helpers above do.
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "std::fs::File::open".to_string(),
                category: "file".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "source".to_string(),
                pattern: "File::open".to_string(),
                category: "file".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            },
        ],
        sinks: vec![
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::process::Command::new".to_string(),
                category: "process-exec".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "Command::new".to_string(),
                category: "process-exec".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            // Receiver-typed sinks. `Command::new(x)` was already a sink, but
            // `Command::new("sh").arg(tainted)` — the more common injection
            // shape — was not, because the tainted value never reaches the
            // constructor. Matching on the bare method name alone would fire on
            // every builder in the workspace that happens to have an `arg`, so
            // these are restricted to the receiver's resolved type. Argument 0
            // of a method call is the receiver, so the first real argument is 1.
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "arg".to_string(),
                category: "process-exec".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("Command".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "args".to_string(),
                category: "process-exec".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("Command".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "env".to_string(),
                category: "process-exec".to_string(),
                relevant_arguments: vec![1, 2],
                receiver_type: Some("Command".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "write_all".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("File".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "write_all".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("TcpStream".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::write".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::write".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::remove_file".to_string(),
                category: "filesystem-delete".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::remove_file".to_string(),
                category: "filesystem-delete".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            // Path-taking filesystem calls, matching the compiler backend's
            // models: creating, opening, copying, linking, deleting and
            // re-permissioning at a tainted path is the traversal sink, and
            // so is reading from one.
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::File::create".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "File::create".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::create_dir".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::create_dir".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::create_dir_all".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::create_dir_all".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::copy".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::copy".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::rename".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::rename".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::hard_link".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::hard_link".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::os::unix::fs::symlink".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "unix::fs::symlink".to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::remove_dir".to_string(),
                category: "filesystem-delete".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::remove_dir".to_string(),
                category: "filesystem-delete".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::remove_dir_all".to_string(),
                category: "filesystem-delete".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::remove_dir_all".to_string(),
                category: "filesystem-delete".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::set_permissions".to_string(),
                category: "filesystem-permission".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::set_permissions".to_string(),
                category: "filesystem-permission".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::File::open".to_string(),
                category: "filesystem-read".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "File::open".to_string(),
                category: "filesystem-read".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::read_to_string".to_string(),
                category: "filesystem-read".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::read_to_string".to_string(),
                category: "filesystem-read".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::read".to_string(),
                category: "filesystem-read".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::read".to_string(),
                category: "filesystem-read".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::fs::read_dir".to_string(),
                category: "filesystem-read".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fs::read_dir".to_string(),
                category: "filesystem-read".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            // `OpenOptions::new().write(true).open(path)`: the builder chain is
            // typed `OpenOptions` hop by hop, and argument 1 is the path.
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "open".to_string(),
                category: "filesystem-open".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("OpenOptions".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "std::net::TcpStream::connect".to_string(),
                category: "network-connect".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "TcpStream::connect".to_string(),
                category: "network-connect".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fetch_one".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fetch_all".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fetch_optional".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "fetch".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "load".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "load_iter".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "get_result".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "get_results".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "first".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "query".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "query_one".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "query_opt".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "query_map".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "query_row".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "query_and_then".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "query_drop".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "query_first".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "query_iter".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "simple_query".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "batch_execute".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "execute".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "execute_batch".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "execute_unprepared".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "prepare".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "prepare_cached".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "exec".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "exec_drop".to_string(),
                category: "sql-query".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "reqwest::blocking::get".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "reqwest::get".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "get".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![1],
                // A bare verb matches every same-named method in the crate
                // (`HashMap::get(&key)` above all), so the sink fires only on
                // a receiver actually typed as an HTTP client: `Client`
                // (reqwest, hyper) or `Agent` (ureq). Two entries carry the
                // two names; an unresolved receiver fires neither — the
                // restriction's documented trade.
                receiver_type: Some("Client".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "get".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("Agent".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "post".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("Client".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "post".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("Agent".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "put".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("Client".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "put".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("Agent".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "patch".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("Client".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "patch".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("Agent".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "delete".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("Client".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "delete".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![1],
                receiver_type: Some("Agent".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "request".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![2],
                receiver_type: Some("Client".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "request".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![2],
                receiver_type: Some("Agent".to_string()),
            },
            // `send` finishes a request builder: the builder is the tainted
            // part (`client.get(u).query(&[("q", t)]).send()`). Unrestricted,
            // it fired on every channel sender carrying a tainted message
            // (`tx.send(response)`), the `HashMap::get` false positive again.
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "send".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![0],
                receiver_type: Some("RequestBuilder".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "surf::get".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "surf::post".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "ureq::get".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "ureq::post".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "isahc::get".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "isahc::post".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "hyper::Client::get".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "hyper::Client::request".to_string(),
                category: "network-request".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            // `write!`/`writeln!` are sinks only by their writer: argument 0,
            // typed as the receiver. A file or socket is one; the far more
            // common `String` buffer and `fmt::Formatter` (every `Display`
            // impl) are not, and an untyped writer fires nothing. The values
            // follow the writer; the writer itself is not relevant, because a
            // file opened at a tainted path is already the open call's sink.
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: WRITE_MACRO_CALLEE.to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: (1..=16).collect(),
                receiver_type: Some("File".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: WRITE_MACRO_CALLEE.to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: (1..=16).collect(),
                receiver_type: Some("BufWriter".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: WRITE_MACRO_CALLEE.to_string(),
                category: "filesystem-write".to_string(),
                relevant_arguments: (1..=16).collect(),
                receiver_type: Some("LineWriter".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: WRITE_MACRO_CALLEE.to_string(),
                category: "network-request".to_string(),
                relevant_arguments: (1..=16).collect(),
                receiver_type: Some("TcpStream".to_string()),
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "format!#html".to_string(),
                category: "html-response".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "Response::with".to_string(),
                category: "html-response".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "warp::reply::html".to_string(),
                category: "html-response".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "HttpResponse::body".to_string(),
                category: "html-response".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "Response::body".to_string(),
                category: "html-response".to_string(),
                relevant_arguments: vec![1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "Html".to_string(),
                category: "html-response".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "sink".to_string(),
                pattern: "RawHtml".to_string(),
                category: "html-response".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
        ],
        passthroughs: vec![
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "Ok".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "Some".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "unwrap_or_else".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "unwrap_or".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "unwrap".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "unwrap_or_default".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "expect".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "nth".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "next".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "map".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "and_then".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_string".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_owned".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "into_owned".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "into".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "clone".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "trim".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "into_inner".to_string(),
                category: "extractor-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "as_str".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "as_ref".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "query".to_string(),
                category: "http-request-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "path".to_string(),
                category: "http-request-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "uri".to_string(),
                category: "http-request-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "param".to_string(),
                category: "http-request-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "query_string".to_string(),
                category: "http-request-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "match_info".to_string(),
                category: "http-request-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "format!".to_string(),
                category: "string-format".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "format!#html".to_string(),
                category: "string-format".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: SQL_TEMPLATE_CALLEE.to_string(),
                category: "string-format".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "CString::new".to_string(),
                category: "ffi-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "sqlx::query".to_string(),
                category: "sql-builder".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "sqlx::query_as".to_string(),
                category: "sql-builder".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "sqlx::query_scalar".to_string(),
                category: "sql-builder".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "diesel::dsl::sql_query".to_string(),
                category: "sql-builder".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "sql_query".to_string(),
                category: "sql-builder".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "sea_orm::Statement::from_sql_and_values".to_string(),
                category: "sql-builder".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "sea_query::Query::from_string".to_string(),
                category: "sql-builder".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "std::ffi::CString::new".to_string(),
                category: "ffi-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "as_ptr".to_string(),
                category: "ffi-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "deref".to_string(),
                category: "ffi-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "into_raw".to_string(),
                category: "ffi-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "offset".to_string(),
                category: "pointer-arithmetic".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "add".to_string(),
                category: "pointer-arithmetic".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "sub".to_string(),
                category: "pointer-arithmetic".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "wrapping_add".to_string(),
                category: "pointer-arithmetic".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "wrapping_offset".to_string(),
                category: "pointer-arithmetic".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "lock".to_string(),
                category: "lock-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "borrow".to_string(),
                category: "lock-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "borrow_mut".to_string(),
                category: "lock-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "get_mut".to_string(),
                category: "lock-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "read".to_string(),
                category: "lock-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "write".to_string(),
                category: "lock-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "Arc::new".to_string(),
                category: "smart-pointer".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "Rc::new".to_string(),
                category: "smart-pointer".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "Mutex::new".to_string(),
                category: "smart-pointer".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "RefCell::new".to_string(),
                category: "smart-pointer".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "send".to_string(),
                category: "channel-io".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "recv".to_string(),
                category: "channel-io".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "as_bytes".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "as_os_str".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_string_lossy".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "encode_b64".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "url".to_string(),
                category: "http-request-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_token_stream".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "collect".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "filter".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "fold".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0, 1],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "flat_map".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_lowercase".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_uppercase".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_ascii_lowercase".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_ascii_uppercase".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            // Standard-library text and container methods that hand their
            // receiver's data back out. Omitting one is not a missed
            // convenience: taint stops dead at the call, so every sink
            // downstream of it goes unreported. Kept in step with the
            // standard library for that reason.
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "split_once".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "rsplit_once".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "splitn".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "rsplitn".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "split".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "rsplit".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "split_terminator".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "split_whitespace".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "lines".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "chars".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "bytes".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "strip_prefix".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "strip_suffix".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "strip_circumfix".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "trim_start".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "trim_end".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "trim_matches".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "trim_start_matches".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "trim_end_matches".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "trim_ascii".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "trim_ascii_start".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "trim_ascii_end".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "replace".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "replacen".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "repeat".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "escape_debug".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "escape_default".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "join".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "concat".to_string(),
                category: "string-transform".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_str".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "into_string".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "into_bytes".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "into_vec".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_vec".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_path_buf".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "to_os_string".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "as_path".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "as_slice".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "as_mut_slice".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "as_deref".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "as_deref_mut".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "as_encoded_bytes".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "into_boxed_str".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "leak".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "get".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "first".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "last".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "iter".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "into_iter".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            // Element and adapter accessors that hand back the receiver's
            // contents (`map`, `filter`, `collect`, `to_vec`, `flat_map` and
            // `join` are modelled above). The removals take an element out of
            // a container a receiver-mutating method filled.
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "skip".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "take".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "cloned".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "copied".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "pop".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "pop_front".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "pop_back".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "front".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "back".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "remove".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "swap_remove".to_string(),
                category: "collection-accessor".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "PathBuf::from".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "Path::new".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            // Option/Result plumbing, iterator adapters and path/string
            // conversions that hand their input back out. Each one missing
            // stopped taint dead: `env::var(..).ok()`, `.map_err(..)?`,
            // `s.chars().rev().collect()`, `p.with_extension(..)`.
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "ok".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "ok_or".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "ok_or_else".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "map_err".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "map_or".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "map_or_else".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "or".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "or_else".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "unwrap_unchecked".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "get_or_init".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "get_or_try_init".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "get_or_insert_with".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "entry".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "or_insert".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "or_insert_with".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "or_insert_with_key".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "then".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "then_some".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "display".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "String::from".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "str::from_utf8".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "String::from_utf8".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "String::from_utf8_lossy".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "OsString::from".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "OsStr::new".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "Box::new".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "Cow::from".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "Vec::from".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "LazyLock::new".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "LazyCell::new".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "Lazy::new".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "Cell::new".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "BufReader::new".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "with_extension".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "with_file_name".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "file_name".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "file_stem".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "extension".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "parent".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "components".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "canonicalize".to_string(),
                category: "value-wrapper".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "rev".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "enumerate".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "zip".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "chain".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "flatten".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "filter_map".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "find".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "find_map".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "peekable".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "step_by".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "take_while".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "skip_while".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "map_while".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "inspect".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "windows".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "chunks".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "chunks_exact".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "into_keys".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "into_values".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "keys".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "values".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "values_mut".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "drain".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "max".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "min".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "max_by".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "min_by".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "max_by_key".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "min_by_key".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
            DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: "reduce".to_string(),
                category: "iterator-adapter".to_string(),
                relevant_arguments: vec![0],
                receiver_type: None,
            },
        ],
    }
}

/// Methods that store a value into a once-initialized global: `set` takes the
/// value, `get_or_init`/`get_or_try_init` take a closure whose result is
/// stored (the collector records such a closure argument as a call of the
/// closure's record, so its returned sources evaluate like a value).
const STATIC_STORE_METHODS: &[&str] = &["set", "get_or_init", "get_or_try_init"];

/// One source a global carrier was seeded with.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StaticSeed {
    category: String,
    /// `NAME.set`, `NAME.get_or_init`, ..: how the source got in.
    via: String,
    /// The storing call, in the storing function's file.
    position: Position,
}

/// Sources poured into global carriers anywhere in the analysis, keyed by
/// the carrier's name. A static written by `NAME.set(<source>)` or
/// `NAME.get_or_init(|| <source>)` — the `OnceLock`/`OnceCell` idiom —
/// carries that source to every later `NAME.get()` read, in whatever function
/// does the reading: statics have no scope, so the seed is workspace-wide.
/// Only an UPPERCASE-initial receiver counts, the naming convention a global
/// owes; a lowercase local that happens to own a `set` method is left alone.
///
/// The stored value is evaluated against the storing function's own bindings
/// as they stand at the store, so `let k = env::var(..); TOKEN.set(k)` seeds
/// `TOKEN` as surely as the inline form does.
fn infer_static_source_seeds(
    functions: &[FunctionRecord],
    static_initializers: &[StaticInitializer],
    summaries: &[FunctionSummary],
    tables: &CallTables,
) -> HashMap<String, Vec<StaticSeed>> {
    let mut seeds: HashMap<String, Vec<StaticSeed>> = HashMap::new();
    let mut record =
        |name: &str, via: String, position: &Position, origins: BTreeSet<AbstractOrigin>| {
            for origin in origins {
                if let AbstractOrigin::Source(category) = origin {
                    let category = tables.categories.name(category).to_string();
                    let seed = StaticSeed {
                        category,
                        via: via.clone(),
                        position: position.clone(),
                    };
                    let entry = seeds.entry(name.to_string()).or_default();
                    if !entry.contains(&seed) {
                        entry.push(seed);
                    }
                }
            }
        };
    // `static NAME: T = <initializer>`: the initializer runs in no function,
    // so it is evaluated on its own, closures included (their records return
    // what the global holds).
    for initializer in static_initializers {
        let origins = eval_abstract_expr(
            &initializer.value,
            &FunctionEnv::new(),
            summaries,
            &initializer.package_path,
            None,
            tables,
        );
        record(
            &initializer.name,
            format!("static {}", initializer.name),
            &initializer.position,
            origins,
        );
    }
    for function in functions {
        let eval = |value: &SimpleExpr, env: &FunctionEnv<BTreeSet<AbstractOrigin>>| {
            eval_abstract_expr(
                value,
                env,
                summaries,
                &function.package_path,
                Some(function.declaration.id.as_str()),
                tables,
            )
        };
        let located = |value: &SimpleExpr| {
            let mut position =
                first_call_position(value).unwrap_or_else(|| function.declaration.position.clone());
            if position.filename.is_empty() {
                position.filename = function.file_path.clone();
            }
            position
        };
        let mut env: FunctionEnv<BTreeSet<AbstractOrigin>> = FunctionEnv::new();
        for operation in &function.operations {
            let expr = match operation {
                Operation::Assign { target, value } | Operation::AssignDeref { target, value } => {
                    let taint = eval(value, &env);
                    // `unsafe { NAME = v }` on a `static mut`, and a write
                    // through a global's guard (`*NAME.lock().unwrap() = v`).
                    if is_global_name(target) {
                        let via = if matches!(operation, Operation::AssignDeref { .. }) {
                            format!("*{target} =")
                        } else {
                            format!("{target} =")
                        };
                        record(target, via, &located(value), taint.clone());
                    }
                    env.insert(target.clone(), taint);
                    continue;
                }
                Operation::AssignField {
                    target,
                    field,
                    value,
                } => {
                    let taint = eval(value, &env);
                    env.insert(format!("{target}.{field}"), taint);
                    continue;
                }
                Operation::Expr(expr) | Operation::Return(expr) => expr,
            };
            let Some((name, method, value, position)) = static_store(expr) else {
                continue;
            };
            let mut position = position.clone();
            if position.filename.is_empty() {
                position.filename = function.file_path.clone();
            }
            record(
                name,
                format!("{name}.{method}"),
                &position,
                eval(&value, &env),
            );
        }
    }
    seeds
}

/// Whether a binding name is a global's: UPPERCASE-initial, the naming
/// convention a `static` owes, and not a field path.
fn is_global_name(name: &str) -> bool {
    !name.contains('.') && name.chars().next().is_some_and(char::is_uppercase)
}

/// The first call position inside an expression, for placing a seed.
fn first_call_position(expr: &SimpleExpr) -> Option<Position> {
    match expr {
        SimpleExpr::Call { position, .. } | SimpleExpr::MethodCall { position, .. }
            if position.line > 0 =>
        {
            Some(position.clone())
        }
        SimpleExpr::Call { args, .. } => args.iter().find_map(first_call_position),
        SimpleExpr::MethodCall { receiver, args, .. } => {
            first_call_position(receiver).or_else(|| args.iter().find_map(first_call_position))
        }
        SimpleExpr::Compose(items) => items.iter().find_map(first_call_position),
        SimpleExpr::Field { base, .. } | SimpleExpr::Reference { expr: base, .. } => {
            first_call_position(base)
        }
        SimpleExpr::Var(_) | SimpleExpr::Literal { .. } | SimpleExpr::Unknown => None,
    }
}

/// The global a receiver expression reaches through guard accessors:
/// `NAME`, `NAME.lock().unwrap()`, `NAME.write().expect(..)`.
fn global_behind_guards(expr: &SimpleExpr) -> Option<&str> {
    match expr {
        SimpleExpr::Var(name) if is_global_name(name) => Some(name),
        SimpleExpr::MethodCall {
            receiver, method, ..
        } if GUARD_ACCESSOR_METHODS.contains(&last_segment(method)) => {
            global_behind_guards(receiver)
        }
        SimpleExpr::Call { callee, args, .. }
            if GUARD_ACCESSOR_METHODS.contains(&callee.as_str()) && !args.is_empty() =>
        {
            global_behind_guards(&args[0])
        }
        SimpleExpr::Reference { expr, .. } => global_behind_guards(expr),
        _ => None,
    }
}

/// `(carrier, store method, stored value, call position)` when `expr` stores
/// into an UPPERCASE global, from either record shape of a method call: the
/// MethodCall statement form and the collector's call form with the receiver
/// at argument 0. Stores are the once-cell setters (`NAME.set(v)`,
/// `NAME.get_or_init(|| v)`) and container writes through the global or its
/// guard (`NAME.lock().unwrap().push_str(&v)`).
fn static_store(expr: &SimpleExpr) -> Option<(&str, &str, SimpleExpr, &Position)> {
    let stored = |args: &[SimpleExpr]| match args {
        [single] => single.clone(),
        many => SimpleExpr::Compose(many.to_vec()),
    };
    match expr {
        SimpleExpr::MethodCall {
            method,
            receiver,
            args,
            position,
        } => {
            let method = last_segment(method);
            if STATIC_STORE_METHODS.contains(&method) && args.len() == 1 {
                match receiver.as_ref() {
                    SimpleExpr::Var(name) if is_global_name(name) => {
                        Some((name, method, args[0].clone(), position))
                    }
                    _ => None,
                }
            } else if RECEIVER_MUTATING_METHODS.contains(&method) && !args.is_empty() {
                global_behind_guards(receiver).map(|name| (name, method, stored(args), position))
            } else {
                None
            }
        }
        SimpleExpr::Call {
            callee,
            args,
            position,
        } => {
            if STATIC_STORE_METHODS.contains(&callee.as_str()) && args.len() == 2 {
                match &args[0] {
                    SimpleExpr::Var(name) if is_global_name(name) => {
                        Some((name, callee.as_str(), args[1].clone(), position))
                    }
                    _ => None,
                }
            } else if RECEIVER_MUTATING_METHODS.contains(&callee.as_str()) && args.len() >= 2 {
                global_behind_guards(&args[0])
                    .map(|name| (name, callee.as_str(), stored(&args[1..]), position))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Where a function first names `name` as a call's receiver or argument: the
/// read of a global carrier (`NAME.get()`), for placing its seed.
fn first_named_use(operations: &[Operation], name: &str) -> Option<Position> {
    fn in_expr(expr: &SimpleExpr, name: &str) -> Option<Position> {
        let names = |candidate: &SimpleExpr| {
            let mut vars = BTreeSet::new();
            collect_expr_vars(candidate, &mut vars);
            vars.contains(name)
        };
        match expr {
            SimpleExpr::Call { args, position, .. } => args
                .iter()
                .find_map(|arg| in_expr(arg, name))
                .or_else(|| args.iter().any(names).then(|| position.clone())),
            SimpleExpr::MethodCall {
                receiver,
                args,
                position,
                ..
            } => in_expr(receiver, name)
                .or_else(|| args.iter().find_map(|arg| in_expr(arg, name)))
                .or_else(|| (names(receiver) || args.iter().any(names)).then(|| position.clone())),
            SimpleExpr::Compose(items) => items.iter().find_map(|item| in_expr(item, name)),
            SimpleExpr::Field { base, .. } | SimpleExpr::Reference { expr: base, .. } => {
                in_expr(base, name)
            }
            SimpleExpr::Var(_) | SimpleExpr::Literal { .. } | SimpleExpr::Unknown => None,
        }
    }
    operations.iter().find_map(|operation| match operation {
        Operation::Assign { value, .. }
        | Operation::AssignField { value, .. }
        | Operation::AssignDeref { value, .. }
        | Operation::Expr(value)
        | Operation::Return(value) => in_expr(value, name),
    })
}

/// Summarizes every function to a fixpoint over the call graph.
///
/// Functions are evaluated callees first, a whole call-graph level at a time
/// and in parallel within a level (`WaveWorklist`): a call chain of any
/// depth settles in one pass, and only recursion cycles are revisited. Each
/// evaluation records the summaries it read; when a summary grows, exactly
/// those readers are marked dirty again. Summaries only ever grow (see
/// [`FunctionSummary::join`]), so no round limit is needed.
fn infer_summaries(
    functions: &[FunctionRecord],
    tables: &CallTables,
    indexes: &TypeIndexes<'_>,
) -> Vec<FunctionSummary> {
    infer_summaries_counted(functions, tables, indexes).0
}

/// [`infer_summaries`], also returning how many function evaluations the
/// fixpoint took.
fn infer_summaries_counted(
    functions: &[FunctionRecord],
    tables: &CallTables,
    indexes: &TypeIndexes<'_>,
) -> (Vec<FunctionSummary>, usize) {
    let mut summaries: Vec<FunctionSummary> = functions
        .iter()
        .map(|_| FunctionSummary::default())
        .collect();
    let call_order = callee_first_order(functions.len(), |index| {
        summary_dependencies(&functions[index], tables)
            .into_iter()
            .map(|position| position as usize)
            .collect::<Vec<_>>()
    });
    let mut waves = WaveWorklist::new(&call_order);
    let mut dependents = Dependents::new(functions.len());
    while let Some(wave) = waves.pop_wave() {
        let evaluated = parallel_map_collect(&wave, |&index| {
            let reads = TrackedIndexReads::new(&summaries);
            let summary = summarize_function(&functions[index], &reads, tables, indexes);
            (index, summary, reads.into_reads())
        });
        for (index, summary, reads) in evaluated {
            dependents.record(index, reads);
            if summaries[index].join(summary) {
                for reader in dependents.readers(index) {
                    waves.mark_dirty(reader);
                }
            }
        }
    }
    let evaluations = waves.evaluations();
    stats::work()
        .summary_evaluations
        .fetch_add(evaluations as u64, std::sync::atomic::Ordering::Relaxed);
    (summaries, evaluations)
}

/// The functions whose summaries `function`'s summary may read: every call
/// target its operations name. Only the order of evaluation depends on
/// this; the reads themselves are recorded.
fn summary_dependencies(function: &FunctionRecord, tables: &CallTables) -> BTreeSet<u32> {
    fn visit(
        expr: &SimpleExpr,
        function: &FunctionRecord,
        tables: &CallTables,
        out: &mut BTreeSet<u32>,
    ) {
        let package_path = function.package_path.as_str();
        let caller = Some(function.declaration.id.as_str());
        match expr {
            SimpleExpr::Call { callee, args, .. } => {
                out.extend(tables.resolve_target_all(callee, package_path, caller));
                for arg in args {
                    visit(arg, function, tables, out);
                }
            }
            SimpleExpr::MethodCall {
                receiver,
                method,
                args,
                ..
            } => {
                out.extend(tables.resolve_target_all(method, package_path, caller));
                visit(receiver, function, tables, out);
                for arg in args {
                    visit(arg, function, tables, out);
                }
            }
            SimpleExpr::Compose(items) => {
                for item in items {
                    visit(item, function, tables, out);
                }
            }
            SimpleExpr::Field { base, .. } | SimpleExpr::Reference { expr: base, .. } => {
                visit(base, function, tables, out)
            }
            SimpleExpr::Var(_) | SimpleExpr::Literal { .. } | SimpleExpr::Unknown => {}
        }
    }
    let mut dependencies = BTreeSet::new();
    for operation in &function.operations {
        match operation {
            Operation::Assign { value, .. }
            | Operation::AssignField { value, .. }
            | Operation::AssignDeref { value, .. }
            | Operation::Expr(value)
            | Operation::Return(value) => visit(value, function, tables, &mut dependencies),
        }
    }
    dependencies
}

/// Unions `origins` into `head`'s entry for `key` and reports whether it
/// grew. A grown entry is recorded as changed, so when `head` is itself an
/// enclosing loop's trip body, that loop's join sees the growth.
fn join_origins_at(
    head: &mut FunctionEnv<BTreeSet<AbstractOrigin>>,
    key: &str,
    origins: &BTreeSet<AbstractOrigin>,
) -> bool {
    if origins.is_empty() {
        return false;
    }
    let Some(entry) = head.values.get_mut(key) else {
        head.insert(key.to_string(), origins.clone());
        return true;
    };
    let before = entry.len();
    entry.extend(origins.iter().cloned());
    let grew = entry.len() != before;
    if grew {
        head.mark_dirty(key);
    }
    grew
}

/// Adds to `head`'s entry for `key` the witnesses of origins it did not
/// carry yet. The entry keeps the witness it already holds for an origin, so
/// another trip around a loop never trades it for a longer one. A grown entry
/// is recorded as changed, as in [`join_origins_at`].
fn join_witnesses_at(
    head: &mut FunctionEnv<ConcreteTaint>,
    key: &str,
    taint: &ConcreteTaint,
) -> bool {
    let mut grew = false;
    for path in &taint.paths {
        let entry = head.get_or_insert_default(key);
        if !entry
            .paths
            .iter()
            .any(|existing| existing.origin_key == path.origin_key)
        {
            entry.paths.push(path.clone());
            grew = true;
        }
    }
    if grew {
        head.mark_dirty(key);
    }
    grew
}

/// Loop-head join for the summary pass: unions each name's origins.
fn join_abstract_env(
    head: &mut FunctionEnv<BTreeSet<AbstractOrigin>>,
    body: &FunctionEnv<BTreeSet<AbstractOrigin>>,
) -> bool {
    stats::work().join_entries_visited_summary.fetch_add(
        body.entry_count() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
    let mut changed = false;
    for (name, origins) in body.iter() {
        changed |= join_origins_at(head, name, origins);
    }
    changed
}

/// Loop-head join for the concrete pass: adds the witnesses of origins a
/// name did not carry yet, so the join only grows while new origins arrive.
fn join_concrete_env(
    head: &mut FunctionEnv<ConcreteTaint>,
    body: &FunctionEnv<ConcreteTaint>,
) -> bool {
    stats::work().join_entries_visited_concrete.fetch_add(
        body.entry_count() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
    let mut changed = false;
    for (name, taint) in body.iter() {
        changed |= join_witnesses_at(head, name, taint);
    }
    changed
}

/// The settling join for the summary pass: visits only the keys the trip
/// changed. Everything else in the body is the head's own value unchanged
/// since the clone the trip started from, so joining it would add nothing.
fn join_abstract_env_dirty(
    head: &mut FunctionEnv<BTreeSet<AbstractOrigin>>,
    body: &FunctionEnv<BTreeSet<AbstractOrigin>>,
) -> bool {
    stats::work().join_entries_visited_summary.fetch_add(
        body.dirty_keys.len() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
    let mut changed = false;
    for key in &body.dirty_keys {
        if let Some(origins) = body.values.get(key) {
            changed |= join_origins_at(head, key, origins);
        }
    }
    changed
}

/// The settling join for the concrete pass, through the trip's changed keys.
fn join_concrete_env_dirty(
    head: &mut FunctionEnv<ConcreteTaint>,
    body: &FunctionEnv<ConcreteTaint>,
) -> bool {
    stats::work().join_entries_visited_concrete.fetch_add(
        body.dirty_keys.len() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
    let mut changed = false;
    for key in &body.dirty_keys {
        if let Some(taint) = body.values.get(key) {
            changed |= join_witnesses_at(head, key, taint);
        }
    }
    changed
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum AbstractOrigin {
    Param(usize),
    /// A source category, interned for the run. Ids are assigned in sorted
    /// string order, so a set of origins iterates exactly as it did when an
    /// origin carried the category text.
    Source(u32),
}

/// The run's interned source categories.
///
/// An origin sits in every environment entry of every fixpoint trip, and
/// interning keeps those copies a number instead of a category text. The
/// universe is closed: a category becomes an origin only from a source
/// pattern's category, from a collector-assigned parameter category, or
/// from the forwarded-header rules, and a category a callee summary
/// carries was itself read out of an origin. The text returns at the
/// boundaries, when a summary is written and when a seed is recorded.
#[derive(Debug, Clone, Default)]
struct Categories {
    /// Id -> category text, in sorted string order.
    names: Vec<String>,
    ids: HashMap<String, u32>,
}

impl Categories {
    fn build(functions: &[FunctionRecord], patterns: &DataFlowPatternSet) -> Self {
        let mut names: BTreeSet<String> = patterns
            .sources
            .iter()
            .map(|pattern| pattern.category.clone())
            .collect();
        names.insert("proxy-derived".to_string());
        for function in functions {
            names.extend(function.param_source_categories.values().cloned());
        }
        let ids = names
            .iter()
            .enumerate()
            .map(|(id, name)| (name.clone(), id as u32))
            .collect();
        Self {
            names: names.into_iter().collect(),
            ids,
        }
    }

    /// The id of `name`, assigned in sorted string order.
    fn id(&self, name: &str) -> u32 {
        *self
            .ids
            .get(name)
            .expect("a source category outside the interned universe")
    }

    /// The text of `id`.
    fn name(&self, id: u32) -> &str {
        self.names[id as usize].as_str()
    }
}

fn summarize_function(
    function: &FunctionRecord,
    summaries: &(impl IndexedTable<FunctionSummary> + ?Sized),
    tables: &CallTables,
    indexes: &TypeIndexes<'_>,
) -> FunctionSummary {
    summarize_in_context(function, summaries, tables, indexes, None)
}

/// [`summarize_function`], with the receiver parameter's type supplied by a
/// caller. A context never recovers a pending receiver itself (contexts do
/// not nest), which is what keeps the re-summary graph one level deep; see
/// the context-sensitive summaries note in docs/ANALYSIS_ARCHITECTURE.md.
#[allow(clippy::too_many_arguments)]
fn summarize_in_context(
    function: &FunctionRecord,
    summaries: &(impl IndexedTable<FunctionSummary> + ?Sized),
    tables: &CallTables,
    indexes: &TypeIndexes<'_>,
    receiver_context: Option<&str>,
) -> FunctionSummary {
    // Same type bindings the concrete pass uses, so a receiver-typed sink
    // pattern (`Command::arg`) is visible here too. Without them a wrapper
    // function whose whole body is `cmd.arg(value)` summarized as reaching no
    // sink, and taint flowing into it through a parameter was lost.
    let mut type_bindings = infer_type_bindings(
        function,
        indexes.field_types,
        indexes.field_element_types,
        indexes.return_types,
    );
    if let Some(receiver_type) = receiver_context
        && let Some(receiver_param) = function.params.first()
    {
        type_bindings.insert(receiver_param.clone(), receiver_type.to_string());
    }
    let mut env: FunctionEnv<BTreeSet<AbstractOrigin>> = FunctionEnv::new();
    for (idx, param) in function.params.iter().enumerate() {
        let mut origins = BTreeSet::from([AbstractOrigin::Param(idx)]);
        if let Some(category) = function.param_source_categories.get(&idx) {
            origins.insert(AbstractOrigin::Source(tables.categories.id(category)));
        }
        env.insert(param.clone(), origins);
    }

    let mut summary = FunctionSummary {
        self_receiver: function.params.first().is_some_and(|param| param == "self"),
        ..FunctionSummary::default()
    };
    // Contextual re-summaries this evaluation computed, keyed on the callee
    // position and the one type that was missing. See the free-call branch
    // below.
    let mut contextual_memo: HashMap<(u32, String), FunctionSummary> = HashMap::new();
    let loops = loop_forest(&function.loop_regions);
    // The summary only ever collects, and each state a fixpoint walk sees is
    // contained in the one the emitting walk sees at the same operation, so
    // collecting on every walk adds nothing the emitting walk would not.
    run_operations(
        &function.operations,
        &loops,
        &mut env,
        &mut |operation, env, _emit| match operation {
            Operation::Assign { target, value } => {
                let value_taint = eval_abstract_expr(
                    value,
                    env,
                    summaries,
                    &function.package_path,
                    Some(function.declaration.id.as_str()),
                    tables,
                );
                env.insert(target.clone(), value_taint);
            }
            Operation::AssignField {
                target,
                field,
                value,
            } => {
                let value_taint = eval_abstract_expr(
                    value,
                    env,
                    summaries,
                    &function.package_path,
                    Some(function.declaration.id.as_str()),
                    tables,
                );
                record_summary_field_write(
                    function,
                    target,
                    field,
                    &value_taint,
                    &mut summary,
                    &tables.categories,
                );
                let key = format!("{}.{}", target, field);
                env.insert(key, value_taint);
            }
            Operation::AssignDeref { target, value } => {
                let value_taint = eval_abstract_expr(
                    value,
                    env,
                    summaries,
                    &function.package_path,
                    Some(function.declaration.id.as_str()),
                    tables,
                );
                env.insert(target.clone(), value_taint.clone());
                // A write through a parameter's dereference is visible in
                // the CALLER's variable; the summary records what pours in
                // so call sites can taint the `&mut` argument.
                if let Some(index) = function.params.iter().position(|p| p == target) {
                    for origin in &value_taint {
                        match origin {
                            AbstractOrigin::Source(category) => {
                                summary
                                    .param_written_sources
                                    .entry(index)
                                    .or_default()
                                    .insert(tables.categories.name(*category).to_string());
                            }
                            AbstractOrigin::Param(from) => {
                                summary
                                    .param_written_params
                                    .entry(index)
                                    .or_default()
                                    .insert(*from);
                            }
                        }
                    }
                }
            }
            Operation::Expr(expr) | Operation::Return(expr) => {
                let value_taint = eval_abstract_expr(
                    expr,
                    env,
                    summaries,
                    &function.package_path,
                    Some(function.declaration.id.as_str()),
                    tables,
                );
                if matches!(operation, Operation::Return(_)) {
                    for origin in &value_taint {
                        match origin {
                            AbstractOrigin::Param(index) => {
                                summary.param_to_return.insert(*index);
                            }
                            AbstractOrigin::Source(category) => {
                                summary
                                    .returns_source_categories
                                    .insert(tables.categories.name(*category).to_string());
                            }
                        }
                    }
                }
                // A method call is a sink candidate too. Its receiver is
                // argument 0, matching how the concrete pass and the pattern
                // set's `relevant_arguments` index them.
                let call_parts = match expr {
                    SimpleExpr::Call { callee, args, .. } => {
                        // A method call the collector recorded in call form
                        // carries its receiver as argument 0 (the chained
                        // `Command::new(x).arg(t)` shape never exists as a
                        // top-level MethodCall). A bare callee names one, so
                        // the receiver is typed from argument 0 — the same
                        // inference the MethodCall arm runs. Qualified
                        // callees are free functions and keep no receiver.
                        let receiver_type = if !callee.contains("::") && !args.is_empty() {
                            infer_expr_type(
                                &args[0],
                                &type_bindings,
                                indexes.field_types,
                                indexes.return_types,
                            )
                        } else {
                            None
                        };
                        Some((callee.clone(), args.clone(), receiver_type))
                    }
                    SimpleExpr::MethodCall {
                        method,
                        receiver,
                        args,
                        ..
                    } => {
                        let all_args = std::iter::once(receiver.as_ref())
                            .chain(args.iter())
                            .cloned()
                            .collect::<Vec<_>>();
                        let receiver_type = infer_expr_type(
                            receiver,
                            &type_bindings,
                            indexes.field_types,
                            indexes.return_types,
                        );
                        Some((method.clone(), all_args, receiver_type))
                    }
                    _ => None,
                };
                if let Some((callee, args, receiver_type)) = call_parts {
                    let callee = &callee;
                    let args = args.as_slice();
                    if let Some(sink_match) =
                        tables.sink_match(callee, args, receiver_type.as_deref())
                    {
                        for index in &sink_match.relevant_arguments {
                            if let Some(arg) = args.get(*index) {
                                let arg_taint = eval_abstract_expr(
                                    arg,
                                    env,
                                    summaries,
                                    &function.package_path,
                                    Some(function.declaration.id.as_str()),
                                    tables,
                                );
                                for origin in arg_taint {
                                    if let AbstractOrigin::Param(param_index) = origin {
                                        summary
                                            .param_to_sink
                                            .entry(sink_match.category.clone())
                                            .or_default()
                                            .insert(param_index);
                                    }
                                }
                            }
                        }
                    } else if tables.sink_blocked_on_receiver(
                        callee,
                        args,
                        receiver_type.as_deref(),
                    ) {
                        // The pattern matches by name and context; only the
                        // receiver's type was missing. A caller that knows it
                        // can have this function re-summarized in that
                        // context.
                        summary.receiver_type_pending = true;
                    }

                    // The writes the concrete pass models, so a helper's
                    // summary carries them to its callers: a container method
                    // storing into its receiver, a source call filling a
                    // `&mut` argument, and a callee writing through a `&mut`
                    // parameter.
                    if let SimpleExpr::Call { .. } = expr {
                        apply_summary_call_writes(
                            function,
                            callee,
                            args,
                            env,
                            &mut summary,
                            summaries,
                            tables,
                        );
                    }

                    // Free calls only: a method's parameter indexes are shifted
                    // by the receiver, and resolving a bare method name here
                    // would propagate through any same-named function.
                    if matches!(expr, SimpleExpr::Call { .. })
                        && let Some(callee_summary) = joined_callee_summary_indexed(
                            tables,
                            callee,
                            &function.package_path,
                            Some(function.declaration.id.as_str()),
                            summaries,
                        )
                    {
                        for (sink_category, parameter_indexes) in callee_summary.param_to_sink {
                            for parameter_index in parameter_indexes {
                                if let Some(arg) = args.get(parameter_index) {
                                    let arg_taint = eval_abstract_expr(
                                        arg,
                                        env,
                                        summaries,
                                        &function.package_path,
                                        Some(function.declaration.id.as_str()),
                                        tables,
                                    );
                                    for origin in arg_taint {
                                        if let AbstractOrigin::Param(param_index) = origin {
                                            summary
                                                .param_to_sink
                                                .entry(sink_category.clone())
                                                .or_default()
                                                .insert(param_index);
                                        }
                                    }
                                }
                            }
                        }
                        // The callee could not decide a receiver-typed sink
                        // because the receiver's type was a parameter. Here,
                        // at the call site, the caller's bindings may name
                        // it: re-summarize the callee with that one type
                        // supplied, memoized on callee position and type,
                        // which is the whole key because nothing else about
                        // the caller reaches the callee's body. Contexts do
                        // not nest, so this is skipped inside a contextual
                        // evaluation.
                        if callee_summary.receiver_type_pending
                            && receiver_context.is_none()
                            && let Some(receiver_arg) = args.first()
                            && let Some(receiver_type) = infer_expr_type(
                                receiver_arg,
                                &type_bindings,
                                indexes.field_types,
                                indexes.return_types,
                            )
                        {
                            // Any impl the call reaches may have been the
                            // pending one; re-summarize each in the receiver
                            // type the caller knows.
                            let contextual = tables
                                .resolve_target_all(
                                    callee,
                                    &function.package_path,
                                    Some(function.declaration.id.as_str()),
                                )
                                .into_iter()
                                .map(|resolved| {
                                    let key = (resolved, receiver_type.clone());
                                    if let Some(cached) = contextual_memo.get(&key) {
                                        return cached.clone();
                                    }
                                    let computed = summarize_in_context(
                                        &tables.functions[resolved as usize],
                                        summaries,
                                        tables,
                                        indexes,
                                        Some(receiver_type.as_str()),
                                    );
                                    contextual_memo.insert(key, computed.clone());
                                    computed
                                })
                                .reduce(|mut acc, computed| {
                                    acc.join(computed);
                                    acc
                                });
                            let Some(contextual) = contextual else {
                                return;
                            };
                            for (sink_category, parameter_indexes) in contextual.param_to_sink {
                                for parameter_index in parameter_indexes {
                                    if let Some(arg) = args.get(parameter_index) {
                                        let arg_taint = eval_abstract_expr(
                                            arg,
                                            env,
                                            summaries,
                                            &function.package_path,
                                            Some(function.declaration.id.as_str()),
                                            tables,
                                        );
                                        for origin in arg_taint {
                                            if let AbstractOrigin::Param(param_index) = origin {
                                                summary
                                                    .param_to_sink
                                                    .entry(sink_category.clone())
                                                    .or_default()
                                                    .insert(param_index);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        join_abstract_env,
        join_abstract_env_dirty,
        stats::AnalysisPass::Summary,
    );
    summary
}

/// The caller binding a `&mut` argument writes into: `&mut x`, or a parameter
/// that is itself a `&mut` reference passed on (`fn outer(v: &mut String) {
/// load(v) }`), which Rust reborrows without a `&mut` at the call.
fn written_binding<'e>(arg: &'e SimpleExpr, function: &FunctionRecord) -> Option<&'e str> {
    match arg {
        SimpleExpr::Reference {
            expr,
            mutable: true,
        } => match expr.as_ref() {
            SimpleExpr::Var(name) => Some(name.as_str()),
            _ => None,
        },
        SimpleExpr::Var(name) => function
            .params
            .iter()
            .position(|param| param == name)
            .filter(|index| {
                function
                    .param_types
                    .get(*index)
                    .is_some_and(|ty| ty.replace(' ', "").starts_with("&mut"))
            })
            .map(|_| name.as_str()),
        _ => None,
    }
}

/// Records origins poured into `binding` by a call, both in the abstract
/// environment and, when `binding` is one of the function's own `&mut`
/// parameters, in its summary: the write then reaches this function's callers
/// too.
fn record_summary_write(
    function: &FunctionRecord,
    binding: &str,
    origins: &BTreeSet<AbstractOrigin>,
    env: &mut FunctionEnv<BTreeSet<AbstractOrigin>>,
    summary: &mut FunctionSummary,
    categories: &Categories,
) {
    if origins.is_empty() {
        return;
    }
    env.extend_origins(binding, origins.iter().cloned());
    let Some(index) = function.params.iter().position(|param| param == binding) else {
        return;
    };
    for origin in origins {
        match origin {
            AbstractOrigin::Source(category) => {
                summary
                    .param_written_sources
                    .entry(index)
                    .or_default()
                    .insert(categories.name(*category).to_string());
            }
            AbstractOrigin::Param(from) if *from != index => {
                summary
                    .param_written_params
                    .entry(index)
                    .or_default()
                    .insert(*from);
            }
            AbstractOrigin::Param(_) => {}
        }
    }
}

/// Index of `binding` among the function's parameters when a write to one of
/// its fields is visible to the caller: a `&mut self`/`&mut T` parameter.
fn field_writable_param(function: &FunctionRecord, binding: &str) -> Option<usize> {
    let index = function.params.iter().position(|param| param == binding)?;
    function
        .param_types
        .get(index)
        .is_some_and(|ty| ty.replace(' ', "").starts_with("&mut"))
        .then_some(index)
}

/// Records origins poured into `binding.field`, in the summary when `binding`
/// is one of the function's own caller-visible parameters.
fn record_summary_field_write(
    function: &FunctionRecord,
    binding: &str,
    field: &str,
    origins: &BTreeSet<AbstractOrigin>,
    summary: &mut FunctionSummary,
    categories: &Categories,
) {
    let Some(index) = field_writable_param(function, binding) else {
        return;
    };
    for origin in origins {
        let key = (index, field.to_string());
        match origin {
            AbstractOrigin::Source(category) => {
                summary
                    .param_field_written_sources
                    .entry(key)
                    .or_default()
                    .insert(categories.name(*category).to_string());
            }
            AbstractOrigin::Param(from) if *from != index => {
                summary
                    .param_field_written_params
                    .entry(key)
                    .or_default()
                    .insert(*from);
            }
            AbstractOrigin::Param(_) => {}
        }
    }
}

/// The caller binding a callee's write to parameter `index` lands in: the
/// method call's receiver for a `self` parameter (`c.load()` writes `c`), or
/// the `&mut` argument otherwise.
fn summary_write_binding<'e>(
    args: &'e [SimpleExpr],
    index: usize,
    summary: &FunctionSummary,
    function: &FunctionRecord,
) -> Option<&'e str> {
    let arg = args.get(index)?;
    if index == 0 && summary.self_receiver {
        return match arg {
            SimpleExpr::Var(name) => Some(name.as_str()),
            SimpleExpr::Reference { expr, .. } => match expr.as_ref() {
                SimpleExpr::Var(name) => Some(name.as_str()),
                _ => None,
            },
            _ => None,
        };
    }
    written_binding(arg, function)
}

/// A container-write receiver as `(binding, field)`: `v` is `(v, None)` and
/// `self.items` is `(self, Some(items))`.
fn container_write_receiver(receiver: &SimpleExpr) -> Option<(&str, Option<&str>)> {
    match receiver {
        SimpleExpr::Var(name) => Some((name.as_str(), None)),
        SimpleExpr::Field { base, field } => match base.as_ref() {
            SimpleExpr::Var(name) => Some((name.as_str(), Some(field.as_str()))),
            _ => None,
        },
        _ => None,
    }
}

/// The abstract counterpart of the concrete pass's call-site writes: what a
/// call stores into its receiver or into its `&mut` arguments.
fn apply_summary_call_writes(
    function: &FunctionRecord,
    callee: &str,
    args: &[SimpleExpr],
    env: &mut FunctionEnv<BTreeSet<AbstractOrigin>>,
    summary: &mut FunctionSummary,
    summaries: &(impl IndexedTable<FunctionSummary> + ?Sized),
    tables: &CallTables,
) {
    let eval = |expr: &SimpleExpr, env: &FunctionEnv<BTreeSet<AbstractOrigin>>| {
        eval_abstract_expr(
            expr,
            env,
            summaries,
            &function.package_path,
            Some(function.declaration.id.as_str()),
            tables,
        )
    };
    if RECEIVER_MUTATING_METHODS.contains(&callee)
        && let Some((receiver, field)) = args.first().and_then(container_write_receiver)
    {
        let mut stored = BTreeSet::new();
        for arg in args.iter().skip(1) {
            stored.extend(eval(arg, env));
        }
        match field {
            None => record_summary_write(
                function,
                receiver,
                &stored,
                env,
                summary,
                &tables.categories,
            ),
            Some(field) => {
                record_summary_field_write(
                    function,
                    receiver,
                    field,
                    &stored,
                    summary,
                    &tables.categories,
                );
                env.extend_origins(&format!("{receiver}.{field}"), stored);
            }
        }
    }
    if let Some(source_match) = tables.source_match(callee) {
        let origins = BTreeSet::from([AbstractOrigin::Source(
            tables.categories.id(&source_match.category),
        )]);
        for arg in args {
            if let SimpleExpr::Reference { mutable: true, .. } = arg
                && let Some(binding) = written_binding(arg, function)
            {
                record_summary_write(
                    function,
                    binding,
                    &origins,
                    env,
                    summary,
                    &tables.categories,
                );
            }
        }
    }
    let Some(callee_summary) = joined_callee_summary_indexed(
        tables,
        callee,
        &function.package_path,
        Some(function.declaration.id.as_str()),
        summaries,
    ) else {
        return;
    };
    for (index, categories) in &callee_summary.param_written_sources {
        if let Some(binding) = args
            .get(*index)
            .and_then(|arg| written_binding(arg, function))
        {
            let origins = categories
                .iter()
                .map(|category| AbstractOrigin::Source(tables.categories.id(category)))
                .collect();
            record_summary_write(
                function,
                binding,
                &origins,
                env,
                summary,
                &tables.categories,
            );
        }
    }
    for (index, froms) in &callee_summary.param_written_params {
        if let Some(binding) = args
            .get(*index)
            .and_then(|arg| written_binding(arg, function))
        {
            let mut origins = BTreeSet::new();
            for from in froms {
                if let Some(arg) = args.get(*from) {
                    origins.extend(eval(arg, env));
                }
            }
            record_summary_write(
                function,
                binding,
                &origins,
                env,
                summary,
                &tables.categories,
            );
        }
    }
    let mut field_writes: Vec<(String, String, BTreeSet<AbstractOrigin>)> = Vec::new();
    for ((index, field), categories) in &callee_summary.param_field_written_sources {
        if let Some(binding) = summary_write_binding(args, *index, &callee_summary, function) {
            let origins = categories
                .iter()
                .map(|category| AbstractOrigin::Source(tables.categories.id(category)))
                .collect();
            field_writes.push((binding.to_string(), field.clone(), origins));
        }
    }
    for ((index, field), froms) in &callee_summary.param_field_written_params {
        if let Some(binding) = summary_write_binding(args, *index, &callee_summary, function) {
            let mut origins = BTreeSet::new();
            for from in froms {
                if let Some(arg) = args.get(*from) {
                    origins.extend(eval(arg, env));
                }
            }
            field_writes.push((binding.to_string(), field.clone(), origins));
        }
    }
    for (binding, field, origins) in field_writes {
        if origins.is_empty() {
            continue;
        }
        record_summary_field_write(
            function,
            &binding,
            &field,
            &origins,
            summary,
            &tables.categories,
        );
        env.extend_origins(&format!("{binding}.{field}"), origins);
    }
}

fn eval_abstract_expr(
    expr: &SimpleExpr,
    env: &FunctionEnv<BTreeSet<AbstractOrigin>>,
    summaries: &(impl IndexedTable<FunctionSummary> + ?Sized),
    package_path: &str,
    caller_decl: Option<&str>,
    tables: &CallTables,
) -> BTreeSet<AbstractOrigin> {
    match expr {
        SimpleExpr::Var(name) => {
            // P3.5: whole-object read. Sound-leaning with respect to
            // per-field writes — a read of `x` sees taint from any
            // `x.<field>` access path so writes to fields continue to
            // flow through subsequent whole-object reads. The
            // asymmetric direction (field reads do NOT inherit sibling
            // field taints) is handled in the `SimpleExpr::Field` arm.
            stats::record_env_scan(stats::AnalysisPass::Summary, env.read_cost(name));
            let mut taint = BTreeSet::new();
            for origins in env.read_with_fields(name) {
                taint.extend(origins.iter().cloned());
            }
            taint
        }
        SimpleExpr::Call { callee, args, .. } => {
            if let Some(source_match) = tables.source_match(callee) {
                return BTreeSet::from([AbstractOrigin::Source(
                    tables.categories.id(&source_match.category),
                )]);
            }
            if tables.is_sanitizer(callee) {
                return BTreeSet::new();
            }
            if tables.is_passthrough(callee) {
                let mut taint = BTreeSet::new();
                for arg in args {
                    taint.extend(eval_abstract_expr(
                        arg,
                        env,
                        summaries,
                        package_path,
                        caller_decl,
                        tables,
                    ));
                }
                return taint;
            }

            let mut taint = BTreeSet::new();
            if let Some(summary) =
                joined_callee_summary_indexed(tables, callee, package_path, caller_decl, summaries)
            {
                for category in &summary.returns_source_categories {
                    taint.insert(AbstractOrigin::Source(tables.categories.id(category)));
                }
                for param_index in summary.param_to_return {
                    if let Some(arg) = args.get(param_index) {
                        taint.extend(eval_abstract_expr(
                            arg,
                            env,
                            summaries,
                            package_path,
                            caller_decl,
                            tables,
                        ));
                    }
                }
            }
            taint
        }
        SimpleExpr::Compose(items) => {
            let mut taint = BTreeSet::new();
            for item in items {
                taint.extend(eval_abstract_expr(
                    item,
                    env,
                    summaries,
                    package_path,
                    caller_decl,
                    tables,
                ));
            }
            taint
        }
        SimpleExpr::Field { base, field } => {
            // P3.5: access-path-aware field read. Reads of `x.a` consult
            // the `x.a` access-path key first, then fall back to the
            // whole-object taint on `x` (sound-leaning — a whole-object
            // write still flows to field reads). Critically, sibling
            // fields (`x.b`) are NOT consulted, so writes to one field
            // do not pollute reads of another.
            if let SimpleExpr::Var(name) = base.as_ref() {
                let key = format!("{}.{}", name, field);
                let mut taint = env.get(&key).cloned().unwrap_or_default();
                if let Some(whole) = env.get(name) {
                    taint.extend(whole.iter().cloned());
                }
                taint
            } else {
                // Nested or non-var base (e.g. `x.y.a`): fall back to
                // whole-base read. Nested access paths are tracked at
                // P3.1 (compiler side); stable keeps the conservative
                // join here.
                eval_abstract_expr(base, env, summaries, package_path, caller_decl, tables)
            }
        }
        SimpleExpr::MethodCall {
            method,
            receiver,
            args,
            ..
        } => {
            let callee = method.clone();
            let all_args = std::iter::once(receiver.as_ref())
                .chain(args.iter())
                .cloned()
                .collect::<Vec<_>>();
            if forwarded_method_source(&callee, receiver, args).is_some() {
                return BTreeSet::from([AbstractOrigin::Source(
                    tables.categories.id("proxy-derived"),
                )]);
            }
            if let Some(source_match) = tables.source_match(&callee) {
                return BTreeSet::from([AbstractOrigin::Source(
                    tables.categories.id(&source_match.category),
                )]);
            }
            if tables.is_sanitizer(&callee) {
                return BTreeSet::new();
            }
            if tables.is_passthrough(&callee) {
                let mut taint = BTreeSet::new();
                for arg in &all_args {
                    taint.extend(eval_abstract_expr(
                        arg,
                        env,
                        summaries,
                        package_path,
                        caller_decl,
                        tables,
                    ));
                }
                return taint;
            }
            let mut taint = BTreeSet::new();
            if let Some(summary) =
                joined_callee_summary_indexed(tables, &callee, package_path, caller_decl, summaries)
            {
                for category in &summary.returns_source_categories {
                    taint.insert(AbstractOrigin::Source(tables.categories.id(category)));
                }
                for param_index in summary.param_to_return {
                    if let Some(arg) = all_args.get(param_index) {
                        taint.extend(eval_abstract_expr(
                            arg,
                            env,
                            summaries,
                            package_path,
                            caller_decl,
                            tables,
                        ));
                    }
                }
            }
            taint
        }
        SimpleExpr::Reference { expr, .. } => {
            // P4.1: a reference evaluates to its pointee's taint. The
            // mutable flag is consulted by the out-param propagation
            // heuristic in the concrete pass; here it does not change
            // the read semantics.
            eval_abstract_expr(expr, env, summaries, package_path, caller_decl, tables)
        }
        SimpleExpr::Literal { .. } | SimpleExpr::Unknown => BTreeSet::new(),
    }
}

/// The workspace-wide type indexes the passes consult, grouped so builder
/// signatures stay readable.
struct TypeIndexes<'a> {
    /// `"<TypeToken>::<field>" -> field's type token`, so a receiver-typed
    /// pattern can be evaluated: a pattern restricted to `Command::arg` must
    /// know what `cmd` is.
    field_types: &'a HashMap<String, String>,
    /// `"<TypeToken>::<field>" -> field's element type token`, for container
    /// fields whose elements dispatch (`handlers: Vec<Box<dyn Handler>>`).
    field_element_types: &'a HashMap<String, String>,
    return_types: &'a ReturnTypeIndex,
}

struct DataFlowBuilder<'a> {
    mode: &'a str,
    // Borrowed rather than owned: the parallel data-flow pass constructs one
    // builder per function, and cloning the whole pattern set + per-function
    // summary map into every builder was an O(n²) allocation that dominated
    // peak memory on large whole-program targets (RC-4/RC-5). Sharing immutable
    // references keeps a single copy across all workers.
    patterns: &'a DataFlowPatternSet,
    summaries: &'a BTreeMap<String, FunctionSummary>,
    function_map: &'a HashMap<String, &'a FunctionRecord>,
    indexes: &'a TypeIndexes<'a>,
    /// Sources poured into global carriers anywhere in the analysis
    /// (`TOKEN.set(env::var(..))`), keyed by the static's name: reads of the
    /// same name carry them in every function.
    static_source_seeds: &'a HashMap<String, Vec<StaticSeed>>,
    /// Per-run call resolution and pattern matches, built once before the
    /// fixpoint (see [`CallTables`]).
    tables: &'a CallTables<'a>,
    /// Contextual re-summaries computed while materializing the current
    /// function, keyed on callee position and the receiver type that was
    /// missing from the callee's own summary.
    contextual_memo: HashMap<(u32, String), FunctionSummary>,
    /// Type bindings of the function currently being materialized.
    current_bindings: HashMap<String, String>,
    nodes: IndexMap<String, DataFlowNode>,
    edges: IndexMap<String, DataFlowEdge>,
    slices: IndexMap<String, DataFlowSlice>,
    missing_passthrough_call_counts: HashMap<String, usize>,
    /// Whether the operation being materialized is on the walk that emits
    /// (see [`run_operations`]). The walks that bring a loop to its fixpoint
    /// only compute states: they record no node, edge, slice or count, so
    /// every one of those comes from the fixpoint, once per operation.
    emitting: bool,
}

impl<'a> DataFlowBuilder<'a> {
    fn new(
        mode: &'a str,
        patterns: &'a DataFlowPatternSet,
        summaries: &'a BTreeMap<String, FunctionSummary>,
        function_map: &'a HashMap<String, &'a FunctionRecord>,
        indexes: &'a TypeIndexes<'a>,
        static_source_seeds: &'a HashMap<String, Vec<StaticSeed>>,
        tables: &'a CallTables<'a>,
    ) -> Self {
        Self {
            mode,
            patterns,
            summaries,
            function_map,
            indexes,
            static_source_seeds,
            tables,
            contextual_memo: HashMap::new(),
            current_bindings: HashMap::new(),
            nodes: IndexMap::new(),
            edges: IndexMap::new(),
            slices: IndexMap::new(),
            missing_passthrough_call_counts: HashMap::new(),
            emitting: true,
        }
    }

    fn record_node(&mut self, node: &DataFlowNode) {
        if self.emitting {
            self.nodes.insert(node.id.clone(), node.clone());
        }
    }

    fn record_edge(&mut self, edge: &DataFlowEdge) {
        if self.emitting {
            self.edges.insert(edge.id.clone(), edge.clone());
        }
    }

    fn materialize_function(&mut self, function: &FunctionRecord) {
        self.current_bindings = infer_type_bindings(
            function,
            self.indexes.field_types,
            self.indexes.field_element_types,
            self.indexes.return_types,
        );
        self.contextual_memo.clear();
        let mut env: FunctionEnv<ConcreteTaint> = FunctionEnv::new();
        for (idx, param) in function.params.iter().enumerate() {
            let category = function
                .param_source_categories
                .get(&idx)
                .cloned()
                .unwrap_or_else(|| format!("param-{}", idx));
            let path = self.new_source_path(
                function,
                param,
                &category,
                function.declaration.position.clone(),
                Some(idx),
            );
            env.insert(param.clone(), ConcreteTaint { paths: vec![path] });
        }
        // A global carrier seeded anywhere in the analysis is tainted from the
        // start of every function that reads it: a static has no scope, and
        // the write may happen in a function analyzed later. The source node
        // sits at this function's read and records where the seed was stored;
        // a function that never names the carrier gets no node at all.
        let mut seeded_names: Vec<&String> = self.static_source_seeds.keys().collect();
        seeded_names.sort();
        for name in seeded_names {
            let Some(mut read_at) = first_named_use(&function.operations, name) else {
                continue;
            };
            if read_at.filename.is_empty() {
                read_at.filename = function.file_path.clone();
            }
            let mut taint = env.get(name).cloned().unwrap_or_default();
            for seed in &self.static_source_seeds[name] {
                let mut path = self.new_source_path(
                    function,
                    &seed.via,
                    &seed.category,
                    read_at.clone(),
                    None,
                );
                // On the path's own copy too: slices carry their step nodes,
                // and merging partial builders re-inserts nodes from them.
                let seeded_at = format!(
                    "{}:{}:{}",
                    seed.position.filename, seed.position.line, seed.position.column
                );
                path.steps[0]
                    .node
                    .properties
                    .insert("seededAt".to_string(), seeded_at.clone());
                if let Some(node) = self.nodes.get_mut(&path.steps[0].node.id) {
                    node.properties.insert("seededAt".to_string(), seeded_at);
                }
                taint.paths.push(path);
            }
            let bounded = taint.bounded();
            if !bounded.paths.is_empty() {
                env.insert(name.clone(), bounded);
            }
        }
        let loops = loop_forest(&function.loop_regions);
        run_operations(
            &function.operations,
            &loops,
            &mut env,
            &mut |operation, env, emit| self.materialize_operation(function, operation, env, emit),
            join_concrete_env,
            join_concrete_env_dirty,
            stats::AnalysisPass::Concrete,
        );
        self.emitting = true;
    }

    /// One operation of the concrete pass. `emit` is unset on the walks that
    /// only bring a loop to its fixpoint.
    fn materialize_operation(
        &mut self,
        function: &FunctionRecord,
        operation: &Operation,
        env: &mut FunctionEnv<ConcreteTaint>,
        emit: bool,
    ) {
        self.emitting = emit;
        match operation {
            Operation::Assign { target, value } => {
                let mut taint = self.eval_concrete_expr(function, value, env);
                if !taint.paths.is_empty() {
                    let mut pos = function.declaration.position.clone();
                    if pos.filename.is_empty() {
                        pos.filename = function.file_path.clone();
                    }
                    let node_id = stable_id(
                        "df-node",
                        &[
                            &function.declaration.id,
                            target,
                            "local",
                            &pos.line.to_string(),
                            &pos.column.to_string(),
                        ],
                    );
                    let target_node = DataFlowNode {
                        id: node_id.clone(),
                        kind: "local".to_string(),
                        name: target.clone(),
                        package_path: function.package_path.clone(),
                        purl: String::new(),
                        function: function.declaration.qualified_name.clone(),
                        position: pos.clone(),
                        source: false,
                        sink: false,
                        category: String::new(),
                        parameter_index: None,
                        type_name: None,
                        properties: IndexMap::new(),
                        expanded_from: function.expanded_from.clone(),
                    };
                    self.record_node(&target_node);
                    for path in &mut taint.paths {
                        if let Some(last_step) = path.steps.last() {
                            let edge_id =
                                stable_id("df-edge", &[&last_step.node.id, &node_id, "assign"]);
                            let edge = DataFlowEdge {
                                id: edge_id.clone(),
                                source_id: last_step.node.id.clone(),
                                target_id: node_id.clone(),
                                kind: "assign".to_string(),
                                properties: IndexMap::new(),
                            };
                            self.record_edge(&edge);
                            path.steps.push(TaintStep {
                                node: target_node.clone(),
                                edge: Some(edge),
                            });
                        } else {
                            path.steps.push(TaintStep {
                                node: target_node.clone(),
                                edge: None,
                            });
                        }
                    }
                    env.insert(target.clone(), taint);
                }
            }
            Operation::AssignField {
                target,
                field,
                value,
            } => {
                let taint = self.eval_concrete_expr(function, value, env);
                if !taint.paths.is_empty() {
                    let key = format!("{}.{}", target, field);
                    env.insert(key, taint);
                }
            }
            Operation::AssignDeref { target, value } => {
                let taint = self.eval_concrete_expr(function, value, env);
                if !taint.paths.is_empty() {
                    env.insert(target.clone(), taint);
                }
            }
            Operation::Expr(expr) | Operation::Return(expr) => {
                let (callee, args, position, receiver_type) = match expr {
                    SimpleExpr::Call {
                        callee,
                        args,
                        position,
                    } => {
                        // See the abstract pass: a bare callee is a
                        // method call recorded in call form, its receiver
                        // sitting at argument 0.
                        let receiver_type = if !callee.contains("::") && !args.is_empty() {
                            infer_expr_type(
                                &args[0],
                                &self.current_bindings,
                                self.indexes.field_types,
                                self.indexes.return_types,
                            )
                        } else {
                            None
                        };
                        (
                            callee.clone(),
                            args.clone(),
                            position.clone(),
                            receiver_type,
                        )
                    }
                    SimpleExpr::MethodCall {
                        method,
                        receiver,
                        args,
                        position,
                    } => {
                        let all_args = std::iter::once(receiver.as_ref())
                            .chain(args.iter())
                            .cloned()
                            .collect::<Vec<_>>();
                        let receiver_type = infer_expr_type(
                            receiver,
                            &self.current_bindings,
                            self.indexes.field_types,
                            self.indexes.return_types,
                        );
                        (method.clone(), all_args, position.clone(), receiver_type)
                    }
                    _ => return,
                };
                let callee = &callee;
                let args = &args;
                let position = &position;
                {
                    if let Some(sink_match) =
                        self.tables
                            .sink_match(callee, args, receiver_type.as_deref())
                    {
                        for index in &sink_match.relevant_arguments {
                            if let Some(arg) = args.get(*index) {
                                let taint = self.eval_concrete_expr(function, arg, env);
                                self.emit_sink_slices(
                                    function,
                                    &taint,
                                    callee,
                                    &sink_match.category,
                                    position,
                                );
                            }
                        }
                    } else if let Some(sink_match) = self
                        .tables
                        .unconfident_sql_match(callee, receiver_type.as_deref())
                    {
                        // No syntax says SQL; the value may: only
                        // witnesses built from a SQL-looking template
                        // count (`let q = format!("DELETE .. {}", t);
                        // conn.query_drop(q)`).
                        for index in &sink_match.relevant_arguments {
                            if let Some(arg) = args.get(*index) {
                                let mut taint = self.eval_concrete_expr(function, arg, env);
                                taint.paths.retain(|path| {
                                    path.steps
                                        .iter()
                                        .any(|step| step.node.name == SQL_TEMPLATE_CALLEE)
                                });
                                self.emit_sink_slices(
                                    function,
                                    &taint,
                                    callee,
                                    &sink_match.category,
                                    position,
                                );
                            }
                        }
                    }
                    // A source-pattern call that fills a `&mut`
                    // out-parameter (`handle.read_to_string(&mut buf)`)
                    // seeds that parameter with the source's taint: the
                    // value the callee read is the untrusted input and it
                    // lands in the caller's variable, not in the call's
                    // (discarded) result.
                    if let Some(source_match) = self.tables.source_match(callee) {
                        for arg in args {
                            if let SimpleExpr::Reference {
                                expr,
                                mutable: true,
                            } = arg
                                && let SimpleExpr::Var(var_name) = expr.as_ref()
                            {
                                let path = self.new_source_path(
                                    function,
                                    callee,
                                    &source_match.category,
                                    position.clone(),
                                    None,
                                );
                                let mut taint = env.get(var_name).cloned().unwrap_or_default();
                                taint.paths.push(path);
                                env.insert(var_name.clone(), taint.bounded());
                            }
                        }
                    }
                    // A receiver-mutating container method
                    // (`v.push(x)`, `m.insert(k, x)`) stores its
                    // arguments INTO the receiver: the stored value is
                    // reachable through later reads of the container, so
                    // the receiver binding carries the stored taint.
                    if RECEIVER_MUTATING_METHODS.contains(&callee.as_str())
                        && let Some((name, field)) = args.first().and_then(container_write_receiver)
                    {
                        let mut stored = ConcreteTaint::default();
                        for arg in args.iter().skip(1) {
                            stored
                                .paths
                                .extend(self.eval_concrete_expr(function, arg, env).paths);
                        }
                        if !stored.paths.is_empty() {
                            // `self.items.push(v)` writes the `self.items`
                            // access path, the key a later field read
                            // consults.
                            let key = match field {
                                Some(field) => format!("{name}.{field}"),
                                None => name.to_string(),
                            };
                            let mut taint = env.get(&key).cloned().unwrap_or_default();
                            taint.paths.extend(stored.paths);
                            env.insert(key, taint.bounded());
                        }
                    }
                    // P4.1 out-parameter mutation: only propagate
                    // taint into arguments that are *mutable
                    // references* (`&mut x`). The previous heuristic
                    // unioned every call's taint onto every Var arg,
                    // which manufactured cross-arg FPs whenever a
                    // tainted value happened to share a callsite
                    // with an unrelated sink-shaped argument.
                    // Mutability is detected via the preserved
                    // SimpleExpr::Reference{mutable:true} marker.
                    let mut union_taint = ConcreteTaint::default();
                    for arg in args {
                        union_taint
                            .paths
                            .extend(self.eval_concrete_expr(function, arg, env).paths);
                    }
                    let union_taint = union_taint.bounded();
                    if !union_taint.paths.is_empty() {
                        for arg in args {
                            if let SimpleExpr::Reference {
                                expr,
                                mutable: true,
                            } = arg
                                && let SimpleExpr::Var(var_name) = expr.as_ref()
                            {
                                // Confirmed &mut arg: the callee may
                                // write into it. Conservative union.
                                if var_name != "tx" && var_name != "rx" {
                                    let mut target_taint =
                                        env.get(var_name).cloned().unwrap_or_default();
                                    target_taint.paths.extend(union_taint.paths.clone());
                                    env.insert(var_name.clone(), target_taint.bounded());
                                }
                            }
                        }
                    }

                    // P4.2 channel send/recv: per-channel taint slot
                    // keyed by the paired receiver identity. Falls
                    // back to a global slot only when no pairing is
                    // known (e.g. channel constructed outside this
                    // function). The previous global `__channel_taint`
                    // slot let an unrelated `rx.recv()` pick up taint
                    // from a different channel's `tx.send()`.
                    if callee.ends_with("send")
                        && let Some(val_arg) = args.get(1)
                    {
                        let val_taint = self.eval_concrete_expr(function, val_arg, env);
                        if !val_taint.paths.is_empty() {
                            // Channel identity: prefer the paired
                            // receiver name when we know it, so
                            // `rx.recv()` can find this taint
                            // without consulting the global slot.
                            let channel_key = match args.first() {
                                Some(SimpleExpr::Var(tx_name)) => {
                                    match function
                                        .channel_pairs
                                        .iter()
                                        .find(|(tx, _)| tx == tx_name)
                                    {
                                        Some((_, rx_name)) => {
                                            format!("__channel:{rx_name}")
                                        }
                                        None => format!("__channel:{tx_name}"),
                                    }
                                }
                                _ => "__channel_taint".to_string(),
                            };
                            let mut channel_taint =
                                env.get(&channel_key).cloned().unwrap_or_default();
                            channel_taint.paths.extend(val_taint.paths);
                            env.insert(channel_key, channel_taint.bounded());
                        }
                    }

                    if let Some(summary) = joined_callee_summary_keyed(
                        self.tables,
                        callee,
                        &function.package_path,
                        Some(function.declaration.id.as_str()),
                        self.summaries,
                    ) {
                        for (sink_category, parameter_indexes) in &summary.param_to_sink {
                            for parameter_index in parameter_indexes {
                                if let Some(arg) = args.get(*parameter_index) {
                                    let taint = self.eval_concrete_expr(function, arg, env);
                                    self.emit_sink_slices(
                                        function,
                                        &taint,
                                        callee,
                                        sink_category,
                                        position,
                                    );
                                }
                            }
                        }
                        // The same receiver recovery the summary pass makes:
                        // the callee could not decide a receiver-typed sink
                        // on its own, and this site knows the type. The memo
                        // bounds the re-summaries per materialized function.
                        if summary.receiver_type_pending
                            && let Some(receiver_arg) = args.first()
                            && let Some(receiver_type) = infer_expr_type(
                                receiver_arg,
                                &self.current_bindings,
                                self.indexes.field_types,
                                self.indexes.return_types,
                            )
                        {
                            // Any impl the call reaches may have been the
                            // pending one; re-summarize each in the receiver
                            // type this site knows.
                            let contextual = self
                                .tables
                                .resolve_target_all(
                                    callee,
                                    &function.package_path,
                                    Some(function.declaration.id.as_str()),
                                )
                                .into_iter()
                                .map(|resolved| {
                                    let key = (resolved, receiver_type.clone());
                                    if let Some(cached) = self.contextual_memo.get(&key) {
                                        return cached.clone();
                                    }
                                    let rows = KeyedRows {
                                        functions: self.tables.functions,
                                        map: self.summaries,
                                    };
                                    let computed = summarize_in_context(
                                        &self.tables.functions[resolved as usize],
                                        &rows,
                                        self.tables,
                                        self.indexes,
                                        Some(receiver_type.as_str()),
                                    );
                                    self.contextual_memo.insert(key, computed.clone());
                                    computed
                                })
                                .reduce(|mut acc, computed| {
                                    acc.join(computed);
                                    acc
                                });
                            let contextual = contextual.unwrap_or_default();
                            for (sink_category, parameter_indexes) in &contextual.param_to_sink {
                                for parameter_index in parameter_indexes {
                                    if let Some(arg) = args.get(*parameter_index) {
                                        let taint = self.eval_concrete_expr(function, arg, env);
                                        self.emit_sink_slices(
                                            function,
                                            &taint,
                                            callee,
                                            sink_category,
                                            position,
                                        );
                                    }
                                }
                            }
                        }
                        // The callee writes through a `&mut` parameter
                        // (`fn load(v: &mut String) { *v = env::var(..)
                        // }`): the caller's variable at that position
                        // carries what the summary says was poured in.
                        let callee_name = &self.tables.target_label(
                            callee,
                            &function.package_path,
                            &function.declaration.id,
                        );
                        let mut out_param_writes: Vec<(String, ConcreteTaint)> = Vec::new();
                        for (param_index, categories) in &summary.param_written_sources {
                            let Some(var_name) = args
                                .get(*param_index)
                                .and_then(|arg| written_binding(arg, function))
                            else {
                                continue;
                            };
                            let mut taint = env.get(var_name).cloned().unwrap_or_default();
                            for category in categories {
                                taint.paths.push(self.new_source_path(
                                    function,
                                    callee_name,
                                    category,
                                    position.clone(),
                                    None,
                                ));
                            }
                            out_param_writes.push((var_name.to_string(), taint.bounded()));
                        }
                        for (writee, sources) in &summary.param_written_params {
                            let Some(var_name) = args
                                .get(*writee)
                                .and_then(|arg| written_binding(arg, function))
                            else {
                                continue;
                            };
                            let mut taint = env.get(var_name).cloned().unwrap_or_default();
                            for from in sources {
                                if let Some(arg) = args.get(*from) {
                                    taint
                                        .paths
                                        .extend(self.eval_concrete_expr(function, arg, env).paths);
                                }
                            }
                            out_param_writes.push((var_name.to_string(), taint.bounded()));
                        }
                        // Field writes through a `&mut` parameter or the
                        // `self` receiver (`c.load()` filling `c.path`).
                        for ((param_index, field), categories) in
                            &summary.param_field_written_sources
                        {
                            let Some(var_name) =
                                summary_write_binding(args, *param_index, &summary, function)
                            else {
                                continue;
                            };
                            let key = format!("{var_name}.{field}");
                            let mut taint = env.get(&key).cloned().unwrap_or_default();
                            for category in categories {
                                taint.paths.push(self.new_source_path(
                                    function,
                                    callee_name,
                                    category,
                                    position.clone(),
                                    None,
                                ));
                            }
                            out_param_writes.push((key, taint.bounded()));
                        }
                        for ((param_index, field), froms) in &summary.param_field_written_params {
                            let Some(var_name) =
                                summary_write_binding(args, *param_index, &summary, function)
                            else {
                                continue;
                            };
                            let key = format!("{var_name}.{field}");
                            let mut taint = env.get(&key).cloned().unwrap_or_default();
                            for from in froms {
                                if let Some(arg) = args.get(*from) {
                                    taint
                                        .paths
                                        .extend(self.eval_concrete_expr(function, arg, env).paths);
                                }
                            }
                            out_param_writes.push((key, taint.bounded()));
                        }
                        for (var_name, taint) in out_param_writes {
                            if !taint.paths.is_empty() {
                                env.insert(var_name, taint);
                            }
                        }
                    }
                }
            }
        }
    }

    /// Evaluate `expr`'s taint and bound the resulting witness set (RC-1).
    /// Every recursive sub-evaluation flows through here, so each intermediate
    /// taint set stays capped and propagation never blows up combinatorially.
    fn eval_concrete_expr(
        &mut self,
        function: &FunctionRecord,
        expr: &SimpleExpr,
        env: &FunctionEnv<ConcreteTaint>,
    ) -> ConcreteTaint {
        self.eval_concrete_expr_inner(function, expr, env).bounded()
    }

    fn eval_concrete_expr_inner(
        &mut self,
        function: &FunctionRecord,
        expr: &SimpleExpr,
        env: &FunctionEnv<ConcreteTaint>,
    ) -> ConcreteTaint {
        match expr {
            SimpleExpr::Var(name) => {
                // P3.5: whole-object read — include per-field writes so a
                // subsequent sink on the whole object still slices.
                stats::record_env_scan(stats::AnalysisPass::Concrete, env.read_cost(name));
                let mut taint = ConcreteTaint { paths: vec![] };
                for value in env.read_with_fields(name) {
                    taint.paths.extend(value.paths.iter().cloned());
                }
                taint.bounded()
            }
            SimpleExpr::Call {
                callee,
                args,
                position,
            } => {
                if callee.ends_with("recv")
                    && let Some(taint) = env.get("__channel_taint")
                {
                    return taint.clone();
                }
                if let Some(source_match) = self.tables.source_match(callee) {
                    let path = self.new_source_path(
                        function,
                        callee,
                        &source_match.category,
                        position.clone(),
                        None,
                    );
                    return ConcreteTaint { paths: vec![path] };
                }
                if is_sanitizer_call(callee) {
                    return ConcreteTaint { paths: vec![] };
                }
                if self.tables.is_passthrough(callee) {
                    let mut paths = Vec::new();
                    for arg in args {
                        let arg_taint = self.eval_concrete_expr(function, arg, env);
                        for mut path in arg_taint.paths {
                            let mut pos = position.clone();
                            if pos.filename.is_empty() {
                                pos.filename = function.file_path.clone();
                            }
                            let node_id = stable_id(
                                "df-node",
                                &[
                                    &function.declaration.id,
                                    callee,
                                    "passthrough",
                                    &pos.line.to_string(),
                                    &pos.column.to_string(),
                                ],
                            );
                            let passthrough_node = DataFlowNode {
                                id: node_id.clone(),
                                kind: "passthrough".to_string(),
                                name: callee.to_string(),
                                package_path: function.package_path.clone(),
                                purl: String::new(),
                                function: function.declaration.qualified_name.clone(),
                                position: pos.clone(),
                                source: false,
                                sink: false,
                                category: String::new(),
                                parameter_index: None,
                                type_name: None,
                                properties: IndexMap::new(),
                                expanded_from: function.expanded_from.clone(),
                            };
                            self.record_node(&passthrough_node);
                            if let Some(last_step) = path.steps.last() {
                                let edge_id = stable_id(
                                    "df-edge",
                                    &[&last_step.node.id, &node_id, "passthrough"],
                                );
                                let edge = DataFlowEdge {
                                    id: edge_id.clone(),
                                    source_id: last_step.node.id.clone(),
                                    target_id: node_id.clone(),
                                    kind: "passthrough".to_string(),
                                    properties: IndexMap::new(),
                                };
                                self.record_edge(&edge);
                                path.steps.push(TaintStep {
                                    node: passthrough_node,
                                    edge: Some(edge),
                                });
                            }
                            paths.push(path);
                        }
                    }
                    return ConcreteTaint { paths };
                }
                if let Some(summary) = joined_callee_summary_keyed(
                    self.tables,
                    callee,
                    &function.package_path,
                    Some(function.declaration.id.as_str()),
                    self.summaries,
                ) {
                    let mut paths = Vec::new();
                    for category in &summary.returns_source_categories {
                        let callee_name = &self.tables.target_label(
                            callee,
                            &function.package_path,
                            &function.declaration.id,
                        );
                        paths.push(self.new_source_path(
                            function,
                            callee_name,
                            category,
                            position.clone(),
                            None,
                        ));
                    }
                    for param_index in &summary.param_to_return {
                        if let Some(arg) = args.get(*param_index) {
                            let arg_taint = self.eval_concrete_expr(function, arg, env);
                            for mut path in arg_taint.paths {
                                let callee_name = &self.tables.target_label(
                                    callee,
                                    &function.package_path,
                                    &function.declaration.id,
                                );
                                let mut pos = position.clone();
                                if pos.filename.is_empty() {
                                    pos.filename = function.file_path.clone();
                                }
                                let node_id = stable_id(
                                    "df-node",
                                    &[
                                        &function.declaration.id,
                                        callee_name,
                                        &format!("param-to-return-{}", param_index),
                                        &pos.line.to_string(),
                                        &pos.column.to_string(),
                                    ],
                                );
                                let call_node = DataFlowNode {
                                    id: node_id.clone(),
                                    kind: "call_return".to_string(),
                                    name: callee_name.to_string(),
                                    package_path: function.package_path.clone(),
                                    purl: String::new(),
                                    function: function.declaration.qualified_name.clone(),
                                    position: pos.clone(),
                                    source: false,
                                    sink: false,
                                    category: String::new(),
                                    parameter_index: Some(*param_index),
                                    type_name: None,
                                    properties: IndexMap::new(),
                                    expanded_from: function.expanded_from.clone(),
                                };
                                self.record_node(&call_node);
                                if let Some(last_step) = path.steps.last() {
                                    let edge_id = stable_id(
                                        "df-edge",
                                        &[&last_step.node.id, &node_id, "call_return"],
                                    );
                                    let edge = DataFlowEdge {
                                        id: edge_id.clone(),
                                        source_id: last_step.node.id.clone(),
                                        target_id: node_id.clone(),
                                        kind: "call_return".to_string(),
                                        properties: IndexMap::new(),
                                    };
                                    self.record_edge(&edge);
                                    path.steps.push(TaintStep {
                                        node: call_node,
                                        edge: Some(edge),
                                    });
                                }
                                paths.push(path);
                            }
                        }
                    }
                    return ConcreteTaint { paths };
                }
                // Record missing passthrough if args have taint
                let mut arg_taint_count = 0usize;
                for arg in args {
                    let arg_paths = self.eval_concrete_expr(function, arg, env).paths;
                    arg_taint_count += arg_paths.len();
                }
                if arg_taint_count > 0 && self.emitting {
                    let entry = self
                        .missing_passthrough_call_counts
                        .entry(callee.clone())
                        .or_default();
                    *entry += 1;
                }
                ConcreteTaint { paths: vec![] }
            }
            SimpleExpr::MethodCall {
                method,
                receiver,
                args,
                position,
            } => {
                if method.ends_with("recv") {
                    // P4.2: look up the per-channel taint slot keyed by
                    // the receiver variable (e.g. `__channel:rx`). Falls
                    // back to the global slot for non-Var receivers so we
                    // don't lose flows through `arc.lock().recv()`-style
                    // chains.
                    let channel_key = match receiver.as_ref() {
                        SimpleExpr::Var(name) => format!("__channel:{name}"),
                        _ => "__channel_taint".to_string(),
                    };
                    if let Some(taint) = env.get(&channel_key) {
                        return taint.clone();
                    }
                }
                if let Some((kind, header)) = forwarded_method_source(method, receiver, args) {
                    let mut properties = IndexMap::new();
                    properties.insert("taint-kind".to_string(), kind.to_string());
                    if let Some(header) = header {
                        properties.insert("header".to_string(), header.to_string());
                    }
                    let path = self.new_source_path_with_properties(
                        function,
                        method,
                        "proxy-derived",
                        position.clone(),
                        None,
                        properties,
                    );
                    return ConcreteTaint { paths: vec![path] };
                }
                if let Some(source_match) = self.tables.source_match(method) {
                    let path = self.new_source_path(
                        function,
                        method,
                        &source_match.category,
                        position.clone(),
                        None,
                    );
                    return ConcreteTaint { paths: vec![path] };
                }
                if is_sanitizer_call(method) {
                    return ConcreteTaint { paths: vec![] };
                }
                let all_args = std::iter::once(receiver.as_ref())
                    .chain(args.iter())
                    .cloned()
                    .collect::<Vec<_>>();
                if self.tables.is_passthrough(method) {
                    let mut paths = Vec::new();
                    for arg in &all_args {
                        let arg_taint = self.eval_concrete_expr(function, arg, env);
                        paths.extend(arg_taint.paths);
                    }
                    return ConcreteTaint { paths };
                }
                if let Some(summary) = joined_callee_summary_keyed(
                    self.tables,
                    method,
                    &function.package_path,
                    Some(function.declaration.id.as_str()),
                    self.summaries,
                ) {
                    let mut paths = Vec::new();
                    for category in &summary.returns_source_categories {
                        let callee_name = &self.tables.target_label(
                            method,
                            &function.package_path,
                            &function.declaration.id,
                        );
                        paths.push(self.new_source_path(
                            function,
                            callee_name,
                            category,
                            position.clone(),
                            None,
                        ));
                    }
                    for param_index in &summary.param_to_return {
                        if let Some(arg) = all_args.get(*param_index) {
                            let arg_taint = self.eval_concrete_expr(function, arg, env);
                            paths.extend(arg_taint.paths);
                        }
                    }
                    return ConcreteTaint { paths };
                }
                let mut arg_taint_count = 0usize;
                for arg in &all_args {
                    let arg_paths = self.eval_concrete_expr(function, arg, env).paths;
                    arg_taint_count += arg_paths.len();
                }
                if arg_taint_count > 0 && self.emitting {
                    let entry = self
                        .missing_passthrough_call_counts
                        .entry(method.clone())
                        .or_default();
                    *entry += 1;
                }
                ConcreteTaint { paths: vec![] }
            }
            SimpleExpr::Compose(items) => {
                let mut paths = Vec::new();
                for item in items {
                    paths.extend(self.eval_concrete_expr(function, item, env).paths);
                }
                ConcreteTaint { paths }
            }
            SimpleExpr::Field { base, field } => {
                // P3.5: access-path-aware field read. `x.a` consults the
                // `x.a` access-path key first, then falls back to whole-
                // object taint on `x` (sound-leaning). Sibling fields
                // (`x.b`) are NOT consulted — that's the whole point.
                if let SimpleExpr::Var(name) = base.as_ref() {
                    let key = format!("{}.{}", name, field);
                    let mut taint = env
                        .get(&key)
                        .cloned()
                        .unwrap_or(ConcreteTaint { paths: vec![] });
                    if let Some(whole) = env.get(name) {
                        taint.paths.extend(whole.paths.iter().cloned());
                    }
                    taint.bounded()
                } else {
                    self.eval_concrete_expr(function, base, env)
                }
            }
            SimpleExpr::Reference { expr, .. } => self.eval_concrete_expr(function, expr, env),
            SimpleExpr::Literal { .. } | SimpleExpr::Unknown => ConcreteTaint { paths: vec![] },
        }
    }

    fn new_source_path(
        &mut self,
        function: &FunctionRecord,
        name: &str,
        category: &str,
        position: Position,
        parameter_index: Option<usize>,
    ) -> TaintPath {
        self.new_source_path_with_properties(
            function,
            name,
            category,
            position,
            parameter_index,
            IndexMap::new(),
        )
    }

    /// As [`new_source_path`], with properties carried onto the source node.
    /// The forwarded-header rules record the taint kind there, and the
    /// lower-cased header name for a direct literal read.
    fn new_source_path_with_properties(
        &mut self,
        function: &FunctionRecord,
        name: &str,
        category: &str,
        position: Position,
        parameter_index: Option<usize>,
        properties: IndexMap<String, String>,
    ) -> TaintPath {
        let mut pos = position.clone();
        if pos.filename.is_empty() {
            pos.filename = function.file_path.clone();
        }
        let node_id = stable_id(
            "df-node",
            &[
                &function.declaration.id,
                name,
                category,
                &pos.line.to_string(),
                &pos.column.to_string(),
            ],
        );
        let node = DataFlowNode {
            id: node_id.clone(),
            kind: "source".to_string(),
            name: name.to_string(),
            package_path: function.package_path.clone(),
            purl: String::new(),
            function: function.declaration.qualified_name.clone(),
            position: pos.clone(),
            source: true,
            sink: false,
            category: category.to_string(),
            parameter_index,
            type_name: None,
            properties,
            expanded_from: function.expanded_from.clone(),
        };
        self.record_node(&node);
        TaintPath {
            origin_key: format!("{}:{}:{}", function.declaration.id, name, category),
            category: category.to_string(),
            steps: vec![TaintStep { node, edge: None }],
        }
    }

    fn emit_sink_slices(
        &mut self,
        function: &FunctionRecord,
        taint: &ConcreteTaint,
        sink_name: &str,
        sink_category: &str,
        position: &Position,
    ) {
        if taint.paths.is_empty() || !self.emitting {
            return;
        }
        let mut pos = position.clone();
        if pos.filename.is_empty() {
            pos.filename = function.file_path.clone();
        }
        let sink_node_id = stable_id(
            "df-node",
            &[
                &function.declaration.id,
                sink_name,
                sink_category,
                &pos.line.to_string(),
                &pos.column.to_string(),
            ],
        );
        let sink_node = DataFlowNode {
            id: sink_node_id.clone(),
            kind: "sink".to_string(),
            name: sink_name.to_string(),
            package_path: function.package_path.clone(),
            purl: String::new(),
            function: function.declaration.qualified_name.clone(),
            position: pos.clone(),
            source: false,
            sink: true,
            category: sink_category.to_string(),
            parameter_index: None,
            type_name: None,
            properties: IndexMap::new(),
            expanded_from: function.expanded_from.clone(),
        };
        self.record_node(&sink_node);

        for path in &taint.paths {
            let mut final_path = path.clone();
            if let Some(last_step) = final_path.steps.last() {
                let edge_id = stable_id(
                    "df-edge",
                    &[&last_step.node.id, &sink_node_id, sink_category],
                );
                let edge = DataFlowEdge {
                    id: edge_id.clone(),
                    source_id: last_step.node.id.clone(),
                    target_id: sink_node_id.clone(),
                    kind: "taint".to_string(),
                    properties: IndexMap::new(),
                };
                final_path.steps.push(TaintStep {
                    node: sink_node.clone(),
                    edge: Some(edge),
                });
            } else {
                final_path.steps.push(TaintStep {
                    node: sink_node.clone(),
                    edge: None,
                });
            }

            // Register all nodes and edges in the final path to self.nodes and self.edges
            for step in &final_path.steps {
                self.record_node(&step.node);
                if let Some(edge) = &step.edge {
                    self.record_edge(edge);
                }
            }

            let slice_id = stable_id(
                "df-slice",
                &[&final_path.origin_key, &sink_node_id, sink_category],
            );
            let first_node = &final_path.steps[0].node;
            let node_ids = final_path
                .steps
                .iter()
                .map(|s| s.node.id.clone())
                .collect::<Vec<_>>();
            let edge_ids = final_path
                .steps
                .iter()
                .filter_map(|s| s.edge.as_ref().map(|e| e.id.clone()))
                .collect::<Vec<_>>();
            let path_length = edge_ids.len();

            self.slices
                .entry(slice_id.clone())
                .or_insert_with(|| DataFlowSlice {
                    id: slice_id,
                    source_id: first_node.id.clone(),
                    sink_id: sink_node_id.clone(),
                    source_name: first_node.name.clone(),
                    sink_name: sink_name.to_string(),
                    source_function: first_node.function.clone(),
                    sink_function: function.declaration.qualified_name.clone(),
                    source_package_path: first_node.package_path.clone(),
                    sink_package_path: function.package_path.clone(),
                    source_purl: String::new(),
                    target_purl: String::new(),
                    purls: Vec::new(),
                    source_category: final_path.category.clone(),
                    sink_category: sink_category.to_string(),
                    node_ids,
                    edge_ids,
                    path_length,
                    source_parameter_index: first_node.parameter_index,
                    sink_parameter_index: None,
                    source_type_name: None,
                    sink_type_name: None,
                    rule_name: format!("{}-to-{}", final_path.category, sink_category),
                    description: format!(
                        "{} data can flow from {} to {}",
                        final_path.category, first_node.name, sink_name
                    ),
                    properties: IndexMap::new(),
                });
        }
    }

    fn finish(self) -> DataFlowEvidence {
        let mut summaries = Vec::new();
        for (function_id, summary) in self.summaries {
            let function = self
                .function_map
                .get(function_id)
                .map(|record| record.declaration.qualified_name.clone())
                .unwrap_or_default();
            let package_path = self
                .function_map
                .get(function_id)
                .map(|record| record.package_path.clone())
                .unwrap_or_default();
            summaries.push(DataFlowMethodSummary {
                function_id: function_id.clone(),
                function,
                package_path,
                purl: String::new(),
                parameter_names: self
                    .function_map
                    .get(function_id)
                    .map(|record| record.params.clone())
                    .unwrap_or_default(),
                parameter_types: self
                    .function_map
                    .get(function_id)
                    .map(|record| record.param_types.clone())
                    .unwrap_or_default(),
                return_type: self
                    .function_map
                    .get(function_id)
                    .map(|record| record.return_type.clone())
                    .unwrap_or_else(|| "()".to_string()),
                param_to_return: summary.param_to_return.iter().copied().collect(),
                param_to_sink: summary
                    .param_to_sink
                    .iter()
                    .map(|(key, value)| (key.clone(), value.iter().copied().collect()))
                    .collect(),
                source_returns: summary.returns_source_categories.iter().cloned().collect(),
                properties: IndexMap::new(),
            });
        }
        summaries.sort_by(|left, right| left.function_id.cmp(&right.function_id));

        let nodes = self.nodes.into_values().collect::<Vec<_>>();
        let edges = self.edges.into_values().collect::<Vec<_>>();
        let slices = self.slices.into_values().collect::<Vec<_>>();
        let mut result = DataFlowEvidence {
            mode: self.mode.to_string(),
            patterns: self.patterns.clone(),
            stats: DataFlowStats {
                source_count: nodes.iter().filter(|node| node.source).count(),
                sink_count: nodes.iter().filter(|node| node.sink).count(),
                slice_count: slices.len(),
                node_count: nodes.len(),
                edge_count: edges.len(),
                summary_count: summaries.len(),
            },
            nodes,
            edges,
            slices,
            summaries,
            diagnostics: Vec::new(),
        };
        if !self.missing_passthrough_call_counts.is_empty() {
            let mut entries: Vec<_> = self.missing_passthrough_call_counts.iter().collect();
            // Sort by count descending, breaking ties by callee name so both the
            // selected top-20 and their order are deterministic across runs
            // (the source map is a HashMap with non-deterministic iteration).
            entries.sort_by(|(callee_a, count_a), (callee_b, count_b)| {
                count_b.cmp(count_a).then_with(|| callee_a.cmp(callee_b))
            });
            for (callee, count) in entries.iter().take(20) {
                result.diagnostics.push(Diagnostic {
                    kind: "missing-passthrough".to_string(),
                    message: format!(
                        "taint may be lost at '{}' (observed {} times); consider adding it as a passthrough pattern",
                        callee, count
                    ),
                    package_path: None,
                    file_path: None,
                    position: None,
                });
            }
        }
        result
    }

    fn merge_materialized(&mut self, other: DataFlowBuilder<'a>) {
        for (key, value) in other.nodes {
            self.nodes.entry(key).or_insert(value);
        }
        for (key, value) in other.edges {
            self.edges.entry(key).or_insert(value);
        }
        for (key, value) in other.slices {
            self.slices.entry(key).or_insert(value);
        }
        for (callee, count) in other.missing_passthrough_call_counts {
            *self
                .missing_passthrough_call_counts
                .entry(callee)
                .or_default() += count;
        }
    }
}

/// The forwarded-header family a literal-constrained read recognises, matching
/// chen's ForwardedHeaders.FORWARDED_HEADERS: the RFC 7239 header, its
/// de-facto X-Forwarded-* family, and the two single-value client-IP spellings
/// proxies emit.
const FORWARDED_HEADER_LITERALS: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
    "client-ip",
];

/// The canonical, lower-cased form of a header literal when it names one of
/// the forwarded headers, compared case-insensitively.
fn canonical_forwarded_header(text: &str) -> Option<&'static str> {
    let trimmed = text.trim();
    FORWARDED_HEADER_LITERALS
        .iter()
        .find(|header| header.eq_ignore_ascii_case(trimmed))
        .copied()
}

/// Reports whether the receiver of a method call is itself a call of `method`
/// (`req.connection_info().host()`) or a field of that name
/// (`parts.headers.get(..)`): the receiving chain is what pins a
/// not-very-distinctive method name to the framework object it is read on.
fn receiver_from(receiver: &SimpleExpr, method: &str, field: &str) -> bool {
    match receiver {
        SimpleExpr::MethodCall { method: name, .. } if name == method => true,
        SimpleExpr::Field { field: name, .. } if name == field => true,
        _ => false,
    }
}

/// A forwarded-header value read through a method call. The bare method name
/// is not distinctive enough for a pattern: `host` and `scheme` exist on many
/// types and `get` exists on every map. Each rule therefore keys on the
/// receiving chain as well, which is also what keeps the same method name on
/// an unrelated receiver quiet:
///
/// - `connection_info().realip_remote_addr()`, `.host()` and `.scheme()` read
///   what actix resolves from Forwarded and X-Forwarded-* (actix-web
///   src/info.rs: realip_remote_addr consults Forwarded then X-Forwarded-For,
///   host consults Forwarded then X-Forwarded-Host, scheme consults Forwarded
///   then X-Forwarded-Proto).
/// - `headers().get("x-forwarded-for")` and `get_all(..)` read the header
///   itself, but only when a string literal names one of the forwarded
///   headers: a `headers().get(name)` whose name the analysis cannot see is
///   not a forwarded-header read.
///
/// Returns the taint kind, and the canonical header name for a direct read.
/// `HttpRequest::peer_addr()` and `axum::extract::ConnectInfo` are the socket
/// view, which no middleware rewrites, and are deliberately not listed.
fn forwarded_method_source(
    method: &str,
    receiver: &SimpleExpr,
    args: &[SimpleExpr],
) -> Option<(&'static str, Option<&'static str>)> {
    match method {
        "realip_remote_addr" | "host" | "scheme"
            if receiver_from(receiver, "connection_info", "connection_info") =>
        {
            let kind = match method {
                "realip_remote_addr" => "client-ip",
                "host" => "host",
                _ => "scheme",
            };
            Some((kind, None))
        }
        "get" | "get_all" if receiver_from(receiver, "headers", "headers") => {
            let header = match args.first() {
                Some(SimpleExpr::Literal { text }) => canonical_forwarded_header(text)?,
                _ => return None,
            };
            Some(("forwarded-header", Some(header)))
        }
        _ => None,
    }
}

/// Per-run answers to what a call resolves to and matches, for everything
/// that does not depend on the fixpoint state: which local function a
/// callee text names in this workspace, and which source, sanitizer,
/// passthrough, and sink patterns it matches.
///
/// Both passes ask these questions on every evaluation of every call, and
/// answering one means normalizing the callee path, walking up to five hash
/// tables in `resolve_call_target`, and scanning every pattern. The tables
/// are built once, before the summary fixpoint starts, from every callee
/// text the workspace writes, so each text is resolved and matched once.
/// The fixpoint evaluates in parallel, so nothing here fills lazily; a text
/// the build never saw is resolved or matched directly on each lookup.
struct CallTables<'a> {
    /// Package path -> callee text -> position of the local function the
    /// call resolves to, `None` when the call is external.
    targets: HashMap<String, HashMap<String, Option<u32>>>,
    /// Callee text -> source category of the first matching source pattern.
    sources: HashMap<String, Option<String>>,
    /// Callee texts that match a passthrough pattern.
    passthroughs: HashSet<String>,
    /// Callee text -> the sink patterns matching it by name, in pattern
    /// order. The receiver-type and context checks read the argument list
    /// and the receiver type, so they stay per call site.
    sink_candidates: HashMap<String, Vec<usize>>,
    /// Callee texts matching a sanitizer pattern.
    sanitizers: HashSet<String>,
    functions: &'a [FunctionRecord],
    local_index: &'a HashMap<String, Vec<String>>,
    patterns: &'a DataFlowPatternSet,
    /// Function position by declaration id, for the direct resolution of a
    /// callee the build never saw.
    position: HashMap<&'a str, u32>,
    /// (caller declaration id, callee text) -> the trait-impl methods the
    /// caller's calls of that text resolve to, by position: a fully
    /// qualified call by the self type and trait arguments it wrote, a
    /// method call by its receiver's type, trait bound or trait-object
    /// arguments (see [`build_site_targets`]). Keyed per caller, so the same
    /// text in two functions keeps two answers.
    site_targets: HashMap<(String, String), Vec<u32>>,
    /// The run's interned source categories (see [`Categories`]).
    categories: Categories,
}

/// Every callee text an expression names, in its own walk order.
fn collect_callee_texts(expr: &SimpleExpr, out: &mut Vec<String>) {
    match expr {
        SimpleExpr::Call { callee, args, .. } => {
            out.push(callee.clone());
            for arg in args {
                collect_callee_texts(arg, out);
            }
        }
        SimpleExpr::MethodCall {
            receiver,
            method,
            args,
            ..
        } => {
            out.push(method.clone());
            collect_callee_texts(receiver, out);
            for arg in args {
                collect_callee_texts(arg, out);
            }
        }
        SimpleExpr::Compose(items) => {
            for item in items {
                collect_callee_texts(item, out);
            }
        }
        SimpleExpr::Field { base, .. } | SimpleExpr::Reference { expr: base, .. } => {
            collect_callee_texts(base, out)
        }
        SimpleExpr::Var(_) | SimpleExpr::Literal { .. } | SimpleExpr::Unknown => {}
    }
}

/// The summaries of everything a call resolves to, joined: a call site with
/// several possible impls may reach any of them, so its caller sees the
/// union, the way the call graph emits one edge per impl.
fn joined_callee_summary_indexed(
    tables: &CallTables<'_>,
    callee: &str,
    package_path: &str,
    caller_decl: Option<&str>,
    summaries: &(impl IndexedTable<FunctionSummary> + ?Sized),
) -> Option<FunctionSummary> {
    let mut joined: Option<FunctionSummary> = None;
    for resolved in tables.resolve_target_all(callee, package_path, caller_decl) {
        if let Some(summary) = summaries.lookup_index(resolved as usize).cloned() {
            joined = Some(match joined {
                None => summary,
                Some(mut acc) => {
                    acc.join(summary);
                    acc
                }
            });
        }
    }
    joined
}

/// [`joined_callee_summary_indexed`], over the keyed summary map the
/// concrete pass reads.
fn joined_callee_summary_keyed(
    tables: &CallTables<'_>,
    callee: &str,
    package_path: &str,
    caller_decl: Option<&str>,
    summaries: &BTreeMap<String, FunctionSummary>,
) -> Option<FunctionSummary> {
    let mut joined: Option<FunctionSummary> = None;
    for resolved in tables.resolve_target_all(callee, package_path, caller_decl) {
        if let Some(summary) = summaries.get(tables.target_id(resolved)).cloned() {
            joined = Some(match joined {
                None => summary,
                Some(mut acc) => {
                    acc.join(summary);
                    acc
                }
            });
        }
    }
    joined
}

/// Whether a call is one the trait-impl index answers per call site: a
/// fully qualified trait call, or a method call whose bare name some trait
/// impl defines.
fn is_site_resolved_call(call: &SimplifiedCall, trait_index: &TraitImplIndex) -> bool {
    if call.qualified_trait_call.is_some() {
        return true;
    }
    call.receiver_text.is_some()
        && !call.callee_text.contains("::")
        && call
            .method_name
            .as_deref()
            .is_some_and(|method| trait_index.method_to_impls.contains_key(method))
}

/// Resolves every call [`is_site_resolved_call`] accepts against the
/// trait-impl index, per caller, the question the call graph answers for the
/// same call. Only functions with such a call compute type bindings. Each
/// answer is capped at `max_call_candidates` (0 means no cap), and a call
/// the index cannot answer gets no entry, which leaves it to the plain name
/// lookup.
fn build_site_targets<'a>(
    functions: &[FunctionRecord],
    position: &HashMap<&str, u32>,
    trait_index: &'a TraitImplIndex,
    indexes: &TypeIndexes<'_>,
    max_call_candidates: usize,
) -> HashMap<(String, String), Vec<u32>> {
    let mut site_targets: HashMap<(String, String), Vec<u32>> = HashMap::new();
    let mut impl_lists: HashMap<&'a str, MethodImplLists<'a>> = HashMap::new();
    for function in functions {
        if !function
            .direct_calls
            .iter()
            .any(|call| is_site_resolved_call(call, trait_index))
        {
            continue;
        }
        let type_bindings = infer_type_bindings(
            function,
            indexes.field_types,
            indexes.field_element_types,
            indexes.return_types,
        );
        let element_bindings = infer_element_bindings(function);
        let dyn_type_texts = trait_object_binding_types(function);
        for call in &function.direct_calls {
            if !is_site_resolved_call(call, trait_index) {
                continue;
            }
            let (key, ids) = if let Some(parts) = &call.qualified_trait_call {
                let mut parts = parts.clone();
                if parts.self_type.is_none() {
                    parts.self_type = call.receiver_expr.as_ref().and_then(|receiver| {
                        infer_expr_type(
                            receiver,
                            &type_bindings,
                            indexes.field_types,
                            indexes.return_types,
                        )
                    });
                }
                (
                    call.callee_text.clone(),
                    resolve_qualified_trait_target_ids(
                        &parts,
                        trait_index,
                        &function.generic_params,
                    ),
                )
            } else {
                let (Some(method), Some(receiver)) =
                    (call.method_name.as_deref(), call.receiver_text.as_deref())
                else {
                    continue;
                };
                let Some(receiver_type) = resolve_receiver_type(
                    receiver,
                    call.receiver_expr.as_ref(),
                    &type_bindings,
                    &element_bindings,
                    indexes.field_types,
                    indexes.field_element_types,
                    indexes.return_types,
                ) else {
                    continue;
                };
                let written_dyn = receiver
                    .split('.')
                    .next()
                    .and_then(|base| dyn_type_texts.get(base))
                    .and_then(|type_text| written_trait_object_type(type_text));
                (
                    method.to_string(),
                    method_call_impl_targets(
                        method,
                        &receiver_type,
                        written_dyn.as_ref().map(|(_, args)| args.as_slice()),
                        function,
                        trait_index,
                        &mut impl_lists,
                    ),
                )
            };
            let mut positions: Vec<u32> = ids
                .iter()
                .filter_map(|id| position.get(id.as_str()).copied())
                .collect();
            positions.sort_unstable();
            positions.dedup();
            if max_call_candidates > 0 {
                positions.truncate(max_call_candidates);
            }
            if positions.is_empty() {
                continue;
            }
            let entry = site_targets
                .entry((function.declaration.id.clone(), key))
                .or_default();
            entry.extend(positions);
            entry.sort_unstable();
            entry.dedup();
        }
    }
    site_targets
}

/// The trait-impl methods named `method` that a call on a receiver of
/// `receiver_type` may reach: for a generic parameter, the impls of the
/// traits it is bounded by; for a trait (a trait object or `impl Trait`),
/// that trait's impls whose arguments fit the object's written ones; for
/// any other type, the impls for that type. Empty when none fits.
fn method_call_impl_targets<'a>(
    method: &str,
    receiver_type: &str,
    written_dyn_args: Option<&[String]>,
    function: &FunctionRecord,
    trait_index: &'a TraitImplIndex,
    impl_lists: &mut HashMap<&'a str, MethodImplLists<'a>>,
) -> Vec<String> {
    let Some((method, ids)) = trait_index.method_to_impls.get_key_value(method) else {
        return Vec::new();
    };
    let lists = impl_lists
        .entry(method.as_str())
        .or_insert_with(|| MethodImplLists::build(ids, trait_index));
    let token = last_segment(receiver_type);
    let bounds: Vec<&String> = function
        .generic_bounds
        .iter()
        .filter(|(param, _)| param == token)
        .flat_map(|(_, bounds)| bounds)
        .collect();
    let is_trait = trait_index.trait_to_impl_methods.contains_key(token);
    // A receiver bound to a trait object is bound to the arguments written
    // on it too, whatever type its initializer had.
    let fits_object = |facts: &ImplMethodFacts| {
        written_dyn_args.is_none_or(|written| {
            trait_arguments_compatible(
                written,
                &facts.trait_args,
                &facts.impl_generic_params,
                &function.generic_params,
            )
        })
    };
    let fits = |facts: &ImplMethodFacts| {
        if !fits_object(facts) {
            return false;
        }
        if !bounds.is_empty() {
            return bounds.iter().any(|bound| {
                trait_name_of_written(bound) == facts.trait_name
                    && trait_arguments_compatible(
                        &trait_argument_texts(bound),
                        &facts.trait_args,
                        &facts.impl_generic_params,
                        &function.generic_params,
                    )
            });
        }
        if is_trait {
            return facts.trait_name == token;
        }
        bare_type_token(&facts.impl_type).as_deref() == Some(token)
    };
    // Every impl that `fits` has the trait name or the self type token the
    // branch above compares, so only the impls under those keys are tested.
    let mut candidates: Vec<&String> = Vec::new();
    if !bounds.is_empty() {
        for bound in &bounds {
            if let Some(list) = lists.by_trait.get(trait_name_of_written(bound).as_str()) {
                candidates.extend(list);
            }
        }
    } else if is_trait {
        if let Some(list) = lists.by_trait.get(token) {
            candidates.extend(list);
        }
    } else if let Some(list) = lists.by_self_type.get(token) {
        candidates.extend(list);
    }
    let mut out: Vec<String> = candidates
        .into_iter()
        .filter(|id| trait_index.method_impls.get(*id).is_some_and(fits))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The impl methods of one method name, grouped by what
/// [`method_call_impl_targets`] compares them on: the trait they implement
/// and the bare token of the type they implement it for. A method name such
/// as `fmt` or `from` has thousands of impls, so a call site reads only the
/// group it can match instead of testing every impl.
struct MethodImplLists<'a> {
    by_trait: HashMap<&'a str, Vec<&'a String>>,
    by_self_type: HashMap<String, Vec<&'a String>>,
}

impl<'a> MethodImplLists<'a> {
    fn build(ids: &'a [String], trait_index: &'a TraitImplIndex) -> Self {
        let mut by_trait: HashMap<&str, Vec<&String>> = HashMap::new();
        let mut by_self_type: HashMap<String, Vec<&String>> = HashMap::new();
        for id in ids {
            let Some(facts) = trait_index.method_impls.get(id) else {
                continue;
            };
            by_trait
                .entry(facts.trait_name.as_str())
                .or_default()
                .push(id);
            if let Some(token) = bare_type_token(&facts.impl_type) {
                by_self_type.entry(token).or_default().push(id);
            }
        }
        Self {
            by_trait,
            by_self_type,
        }
    }
}

impl<'a> CallTables<'a> {
    #[allow(clippy::too_many_arguments)]
    fn build(
        functions: &'a [FunctionRecord],
        static_initializers: &[StaticInitializer],
        local_index: &'a HashMap<String, Vec<String>>,
        patterns: &'a DataFlowPatternSet,
        trait_index: &TraitImplIndex,
        indexes: &TypeIndexes<'_>,
        max_call_candidates: usize,
    ) -> Self {
        let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();
        let mut texts = BTreeSet::new();
        let mut collect = |package_path: &str, value: &SimpleExpr| {
            let mut callees = Vec::new();
            collect_callee_texts(value, &mut callees);
            for callee in callees {
                pairs.insert((package_path.to_string(), callee.clone()));
                texts.insert(normalize_pattern_text(&callee));
            }
        };
        for function in functions {
            for operation in &function.operations {
                match operation {
                    Operation::Assign { value, .. }
                    | Operation::AssignField { value, .. }
                    | Operation::AssignDeref { value, .. }
                    | Operation::Expr(value)
                    | Operation::Return(value) => collect(&function.package_path, value),
                }
            }
        }
        for initializer in static_initializers {
            collect(&initializer.package_path, &initializer.value);
        }

        let position: HashMap<&str, u32> = functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.declaration.id.as_str(), index as u32))
            .collect();
        let mut targets: HashMap<String, HashMap<String, Option<u32>>> = HashMap::new();
        for (package_path, callee) in pairs {
            let resolved = resolve_call_target(&callee, &package_path, local_index, None)
                .and_then(|id| position.get(id.as_str()).copied());
            targets
                .entry(package_path)
                .or_default()
                .insert(callee, resolved);
        }

        // Matching a text reads only the text and the pattern set, so the
        // texts are matched in parallel and entered in order.
        let text_list: Vec<&String> = texts.iter().collect();
        let matches = parallel_map_collect(&text_list, |text| {
            let source =
                find_source_pattern(text, &patterns.sources).map(|matched| matched.category);
            let passthrough = has_passthrough_pattern(text, &patterns.passthroughs);
            stats::work()
                .find_sink_pattern_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let sinks: Vec<usize> = patterns
                .sinks
                .iter()
                .enumerate()
                .filter(|(_, pattern)| pattern_matches_callee(text, &pattern.pattern))
                .map(|(index, _)| index)
                .collect();
            (source, passthrough, sinks, is_sanitizer_call(text))
        });
        let mut sources = HashMap::new();
        let mut passthroughs = HashSet::new();
        let mut sink_candidates = HashMap::new();
        let mut sanitizers = HashSet::new();
        for (text, (source, passthrough, sinks, sanitizer)) in text_list.into_iter().zip(matches) {
            sources.insert(text.clone(), source);
            if passthrough {
                passthroughs.insert(text.clone());
            }
            if !sinks.is_empty() {
                sink_candidates.insert(text.clone(), sinks);
            }
            if sanitizer {
                sanitizers.insert(text.clone());
            }
        }

        let site_targets = build_site_targets(
            functions,
            &position,
            trait_index,
            indexes,
            max_call_candidates,
        );

        Self {
            targets,
            sources,
            passthroughs,
            sink_candidates,
            sanitizers,
            functions,
            local_index,
            patterns,
            position,
            site_targets,
            categories: Categories::build(functions, patterns),
        }
    }

    /// The local function `callee` names in `package_path`, if any.
    fn resolve_target(&self, callee: &str, package_path: &str) -> Option<u32> {
        match self
            .targets
            .get(package_path)
            .and_then(|table| table.get(callee))
        {
            Some(Some(position)) => Some(*position),
            Some(None) => None,
            // A callee the build never saw cannot come from the operations it
            // walked; resolve it directly rather than silently dropping it.
            None => resolve_call_target(callee, package_path, self.local_index, None)
                .and_then(|id| self.position.get(id.as_str()).copied()),
        }
    }

    /// Every local function a call of `callee` in `caller` may reach: the
    /// call-site resolution when the caller has one for this text, otherwise
    /// the single target [`Self::resolve_target`] names.
    fn resolve_target_all(
        &self,
        callee: &str,
        package_path: &str,
        caller_decl: Option<&str>,
    ) -> Vec<u32> {
        if let Some(caller_decl) = caller_decl
            && let Some(positions) = self
                .site_targets
                .get(&(caller_decl.to_string(), callee.to_string()))
        {
            return positions.clone();
        }
        self.resolve_target(callee, package_path)
            .into_iter()
            .collect()
    }

    /// The name a taint path records for a call of `callee` in `caller`: the
    /// target's qualified name when the call resolves to one function, the
    /// callee text as written when it may reach several.
    fn target_label(&self, callee: &str, package_path: &str, caller_decl: &str) -> String {
        match self
            .resolve_target_all(callee, package_path, Some(caller_decl))
            .as_slice()
        {
            [single] => self.target_qualified(*single).to_string(),
            _ => callee.to_string(),
        }
    }

    /// The declaration id of the function at `position`, the join key the
    /// callers outside the fixpoint still address summaries by.
    fn target_id(&self, position: u32) -> &'a str {
        self.functions[position as usize].declaration.id.as_str()
    }

    /// The qualified name of the function at `position`.
    fn target_qualified(&self, position: u32) -> &'a str {
        self.functions[position as usize]
            .declaration
            .qualified_name
            .as_str()
    }

    /// Whether the build matched `normalized` against the patterns. Every
    /// callee text the operations write was matched; any other text is
    /// matched on demand by the lookups below, so a lookup never answers
    /// "no match" just because the build did not see the text.
    fn matched(&self, normalized: &str) -> bool {
        self.sources.contains_key(normalized)
    }

    /// The category of the first source pattern `callee` matches.
    fn source_match(&self, callee: &str) -> Option<SourcePatternMatch> {
        let normalized = normalized_callee(callee)?;
        match self.sources.get(normalized.as_ref()) {
            Some(category) => category.as_ref().map(|category| SourcePatternMatch {
                category: category.clone(),
            }),
            None => find_source_pattern(normalized.as_ref(), &self.patterns.sources),
        }
    }

    /// Whether `callee` matches a passthrough pattern.
    fn is_passthrough(&self, callee: &str) -> bool {
        normalized_callee(callee).is_some_and(|normalized| {
            if self.matched(normalized.as_ref()) {
                self.passthroughs.contains(normalized.as_ref())
            } else {
                has_passthrough_pattern(normalized.as_ref(), &self.patterns.passthroughs)
            }
        })
    }

    /// Whether `callee` matches a sanitizer pattern.
    fn is_sanitizer(&self, callee: &str) -> bool {
        normalized_callee(callee).is_some_and(|normalized| {
            if self.matched(normalized.as_ref()) {
                self.sanitizers.contains(normalized.as_ref())
            } else {
                is_sanitizer_call(normalized.as_ref())
            }
        })
    }

    /// The sink patterns `normalized` matches by name, in pattern order.
    fn sink_candidates_for(&self, normalized: &str) -> std::borrow::Cow<'_, [usize]> {
        if self.matched(normalized) {
            return std::borrow::Cow::Borrowed(
                self.sink_candidates
                    .get(normalized)
                    .map(Vec::as_slice)
                    .unwrap_or_default(),
            );
        }
        std::borrow::Cow::Owned(
            self.patterns
                .sinks
                .iter()
                .enumerate()
                .filter(|(_, pattern)| pattern_matches_callee(normalized, &pattern.pattern))
                .map(|(index, _)| index)
                .collect(),
        )
    }

    /// The first sink pattern `callee` matches with its receiver type and
    /// its arguments' context, the checks that read the call site.
    fn sink_match(
        &self,
        callee: &str,
        args: &[SimpleExpr],
        receiver_type: Option<&str>,
    ) -> Option<SinkPatternMatch> {
        let normalized = normalized_callee(callee)?;
        for index in self.sink_candidates_for(normalized.as_ref()).iter() {
            let pattern = &self.patterns.sinks[*index];
            if receiver_type_matches(pattern, receiver_type)
                && sink_pattern_context_confident(normalized.as_ref(), args, pattern)
            {
                return Some(SinkPatternMatch {
                    category: pattern.category.clone(),
                    relevant_arguments: pattern.relevant_arguments.clone(),
                });
            }
        }
        None
    }

    /// Whether a sink pattern matches `callee` by name and context but its
    /// receiver-type restriction is the one thing that kept it from firing,
    /// because the receiver's type was not resolved at this call site.
    fn sink_blocked_on_receiver(
        &self,
        callee: &str,
        args: &[SimpleExpr],
        receiver_type: Option<&str>,
    ) -> bool {
        if receiver_type.is_some() {
            // The type was resolved and excluded the pattern: that is a
            // decision, not a gap.
            return false;
        }
        let Some(normalized) = normalized_callee(callee) else {
            return false;
        };
        self.sink_candidates_for(normalized.as_ref())
            .iter()
            .any(|index| {
                let pattern = &self.patterns.sinks[*index];
                pattern.receiver_type.is_some()
                    && sink_pattern_context_confident(normalized.as_ref(), args, pattern)
            })
    }

    /// The SQL sink pattern `callee` matches on name and receiver but not on
    /// context (see [`SQL_TEMPLATE_CALLEE`]).
    fn unconfident_sql_match(
        &self,
        callee: &str,
        receiver_type: Option<&str>,
    ) -> Option<SinkPatternMatch> {
        let normalized = normalized_callee(callee)?;
        for index in self.sink_candidates_for(normalized.as_ref()).iter() {
            let pattern = &self.patterns.sinks[*index];
            if pattern.category == "sql-query" && receiver_type_matches(pattern, receiver_type) {
                return Some(SinkPatternMatch {
                    category: pattern.category.clone(),
                    relevant_arguments: pattern.relevant_arguments.clone(),
                });
            }
        }
        None
    }
}

/// The callee text with its spaces removed, without allocating when there
/// are none to remove.
fn normalized_callee(callee: &str) -> Option<std::borrow::Cow<'_, str>> {
    if callee.is_empty() {
        return None;
    }
    Some(if callee.contains(' ') {
        std::borrow::Cow::Owned(callee.replace(' ', ""))
    } else {
        std::borrow::Cow::Borrowed(callee)
    })
}

fn find_source_pattern(callee: &str, patterns: &[DataFlowPattern]) -> Option<SourcePatternMatch> {
    stats::work()
        .find_source_pattern_calls
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let normalized = normalize_pattern_text(callee);
    patterns
        .iter()
        .find(|pattern| pattern_matches_callee(&normalized, &pattern.pattern))
        .map(|pattern| SourcePatternMatch {
            category: pattern.category.clone(),
        })
}

/// Whether a pattern's receiver-type restriction is satisfied.
///
/// A pattern without one matches on the callee alone, as before. A pattern with
/// one matches only when the receiver's type was actually resolved to it —
/// never when the type is unknown, because a sink that fires on an unresolved
/// receiver is exactly the false positive the restriction exists to prevent.
fn receiver_type_matches(pattern: &DataFlowPattern, receiver_type: Option<&str>) -> bool {
    match pattern.receiver_type.as_deref() {
        None => true,
        Some(required) => receiver_type == Some(required),
    }
}

/// The pseudo-callee a `format!` lowers to when its template reads as SQL.
/// A query sink whose context names no database (`conn.query_drop(q)`, with
/// `conn` untyped) still fires for a value built from such a template: the
/// witness path passes through this node, which is the injection shape.
const SQL_TEMPLATE_CALLEE: &str = "format!#sql";

fn sink_pattern_context_confident(
    normalized_callee: &str,
    args: &[SimpleExpr],
    pattern: &DataFlowPattern,
) -> bool {
    if pattern.category != "sql-query" {
        return true;
    }
    if sqlish_symbol(normalized_callee) {
        return true;
    }
    let candidate = normalize_pattern_text(&pattern.pattern);
    if normalized_callee == candidate && normalized_callee.contains("::") {
        return true;
    }
    args.iter().any(simple_expr_looks_sqlish)
}

fn sqlish_symbol(symbol: &str) -> bool {
    let normalized = normalize_pattern_text(symbol).to_ascii_lowercase();
    [
        "sqlx::",
        "diesel::",
        "tokio_postgres",
        "tokio-postgres",
        "postgres",
        "rusqlite",
        "mysql_async",
        "mysql::",
        "tiberius",
        "sea_orm",
        "sea_query",
        "sql_query",
    ]
    .iter()
    .any(|token| normalized.contains(token))
}

fn simple_expr_looks_sqlish(expr: &SimpleExpr) -> bool {
    match expr {
        SimpleExpr::Var(name) => {
            let lower = name.to_ascii_lowercase();
            ["sql", "query", "stmt", "statement"]
                .iter()
                .any(|needle| lower.contains(needle))
        }
        SimpleExpr::Call { callee, args, .. } => {
            let normalized = normalize_pattern_text(callee);
            normalized == SQL_TEMPLATE_CALLEE
                || sqlish_symbol(&normalized)
                || matches!(
                    last_segment(&normalized),
                    "query"
                        | "query_as"
                        | "query_scalar"
                        | "sql_query"
                        | "prepare"
                        | "prepare_cached"
                )
                || args.iter().any(simple_expr_looks_sqlish)
        }
        SimpleExpr::Compose(items) => items.iter().any(simple_expr_looks_sqlish),
        SimpleExpr::Field { base, .. } => simple_expr_looks_sqlish(base),
        SimpleExpr::MethodCall { receiver, args, .. } => {
            simple_expr_looks_sqlish(receiver) || args.iter().any(simple_expr_looks_sqlish)
        }
        SimpleExpr::Reference { expr, .. } => simple_expr_looks_sqlish(expr),
        SimpleExpr::Literal { .. } | SimpleExpr::Unknown => false,
    }
}

fn has_passthrough_pattern(callee: &str, patterns: &[DataFlowPattern]) -> bool {
    let normalized = normalize_pattern_text(callee);
    patterns
        .iter()
        .any(|pattern| pattern_matches_callee(&normalized, &pattern.pattern))
}

/// Path-segment-aware pattern matching (P4.4).
///
/// Replaces the previous `==` or `ends_with` matcher, which produced
/// collisions like `ends_with("send")` matching `listen`/`suspend`, or
/// `ends_with("open")` matching `reopen`/`uncover`. The new matcher splits
/// both callee and pattern on `::` and compares trailing segments:
///   * Single-segment pattern (e.g. `bind`, `recv`): matches iff the
///     callee's *last* `::`-segment equals the pattern. So `bind` matches
///     `sqlx::query::bind` and the bare `bind`, but NOT `push_bind` or
///     `ammonia::clean` (different last segment).
///   * Multi-segment pattern (e.g. `std::env::var`): matches iff the
///     callee's trailing N segments equal the pattern's segments. So
///     `std::env::var` matches `crate::std::env::var` but NOT
///     `my::env::var::user` (different last-3 segments).
///   * Exact-match fallback for patterns containing no separator but
///     appearing as substrings of the callee string is intentionally
///     NOT supported — the segment boundary is the contract.
fn pattern_matches_callee(normalized_callee: &str, pattern: &str) -> bool {
    let pat = normalize_pattern_text(pattern);
    if normalized_callee == pat {
        return true;
    }
    let callee_segs: Vec<&str> = normalized_callee.split("::").collect();
    let pat_segs: Vec<&str> = pat.split("::").collect();
    if pat_segs.len() > callee_segs.len() {
        return false;
    }
    // Compare trailing segments: callee's last pat_segs.len() segments
    // must equal pat_segs in order.
    let offset = callee_segs.len() - pat_segs.len();
    callee_segs[offset..] == pat_segs[..]
}

fn normalize_pattern_text(value: &str) -> String {
    value.replace(' ', "")
}

fn enrich_graph_component_purls(report: &mut Report) {
    let package_purls = package_purl_index(&report.packages);

    for package in &mut report.packages {
        package.purl = resolve_package_purl(&package.package_path, &package_purls);
    }
    for file in &mut report.files {
        file.purl = resolve_package_purl(&file.package_path, &package_purls);
        // The flattened top-level collections below are the canonical, enriched
        // copies; drop the per-file duplicates so the report carries each item
        // exactly once (file association is preserved via each item's
        // `file_path`/`position.filename`).
        file.imports.clear();
        file.declarations.clear();
        file.usages.clear();
        file.security_signals.clear();
    }
    for import in &mut report.imports {
        import.purl = resolve_package_purl(&import.package_path, &package_purls);
    }
    for declaration in &mut report.declarations {
        declaration.purl = resolve_package_purl(&declaration.package_path, &package_purls);
    }
    for usage in &mut report.usages {
        // A macro-call usage whose target could not be named (more than one
        // `#[macro_use] extern crate` could supply the name) carries its
        // candidate list instead of a purl, so nothing attributes it to a
        // crate it may not belong to.
        if usage.kind == "macro-call" && usage.properties.contains_key("candidates") {
            continue;
        }
        usage.purl = resolve_package_purl(&usage.package_path, &package_purls);
    }
    for signal in &mut report.security_signals {
        signal.purl = resolve_package_purl(&signal.package_path, &package_purls);
    }

    if let Some(call_graph) = &mut report.call_graph {
        for node in &mut call_graph.nodes {
            node.purl = resolve_package_purl(&node.package_path, &package_purls);
            if node.purl.is_empty() {
                // A synthetic external node has no package of its own; infer the
                // owning crate from its qualified name so consumers can still
                // attribute the call.
                node.purl = resolve_package_purl(
                    &inferred_package_path(&node.qualified_name),
                    &package_purls,
                );
            }
        }
        // Edges deliberately carry no purls: both endpoints' purls live on the
        // nodes the edge references. A `macro` edge is the one exception: it
        // names a dependency crate's macro, and consumers attribute the call
        // from the edge itself, so the target's purl is repeated on the edge.
        let node_purls: HashMap<&str, &str> = call_graph
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node.purl.as_str()))
            .collect();
        for edge in &mut call_graph.edges {
            if edge.call_type == "macro"
                && edge.target_purl.is_empty()
                && let Some(purl) = node_purls.get(edge.target_id.as_str())
            {
                edge.target_purl = (*purl).to_string();
            }
        }
    }

    if let Some(data_flow) = &mut report.data_flow {
        for node in &mut data_flow.nodes {
            node.purl = resolve_package_purl(&node.package_path, &package_purls);
        }
        for summary in &mut data_flow.summaries {
            summary.purl = resolve_package_purl(&summary.package_path, &package_purls);
        }
        for slice in &mut data_flow.slices {
            slice.source_purl = resolve_package_purl(&slice.source_package_path, &package_purls);
            slice.target_purl = resolve_package_purl(&slice.sink_package_path, &package_purls);
            slice.purls = combined_purls(&slice.source_purl, &slice.target_purl);
        }
    }
}

fn package_purl_index(packages: &[PackageEvidence]) -> HashMap<String, String> {
    let mut index = HashMap::new();
    for package in packages {
        let purl = build_cargo_purl(&package.name, Some(package.module.version.as_str()));
        for key in [
            package.package_path.clone(),
            package.name.clone(),
            package.name.replace('-', "_"),
            package.module.name.clone(),
            package.module.name.replace('-', "_"),
        ] {
            if !key.is_empty() {
                index.entry(key).or_insert_with(|| purl.clone());
            }
        }
    }
    index
}

fn resolve_package_purl(package_path: &str, package_purls: &HashMap<String, String>) -> String {
    let key = package_path
        .split("::")
        .next()
        .unwrap_or(package_path)
        .trim();
    // A qualified self (`<Type as Trait>` or `<impl Trait for Type>`) is not
    // a crate segment, and neither is a bare standard-library type whose
    // path lost its `std::` root (`String::from_utf8_lossy`). Both name no
    // crate this report can attribute, so they carry no purl rather than
    // `pkg:cargo/String` or the percent-encoded leftover of `<std`.
    if key.starts_with('<') || KNOWN_STD_TYPES.contains(&key) {
        return String::new();
    }
    if key.is_empty() {
        return String::new();
    }
    if let Some(purl) = package_purls.get(key) {
        return purl.clone();
    }
    let normalized = key.replace('_', "-");
    if matches!(
        normalized.as_str(),
        "std" | "core" | "alloc" | "proc-macro" | "proc_macro" | "test"
    ) {
        String::new()
    } else {
        build_cargo_purl(&normalized, None)
    }
}

#[cfg(test)]
mod package_purl_tests {
    use super::resolve_package_purl;

    fn empty_purls() -> std::collections::HashMap<String, String> {
        std::collections::HashMap::new()
    }

    #[test]
    fn a_workspace_crate_carries_its_purl() {
        assert_eq!(
            resolve_package_purl("dep_helper_lib::run_command", &empty_purls()),
            "pkg:cargo/dep-helper-lib"
        );
    }

    #[test]
    fn a_standard_library_root_carries_no_purl() {
        assert_eq!(
            resolve_package_purl("std::process::Command::new", &empty_purls()),
            ""
        );
    }

    #[test]
    fn a_bare_standard_library_type_carries_no_purl() {
        // A standard-library type named without its `std::` root is not a
        // crate.
        assert_eq!(
            resolve_package_purl("String::from_utf8_lossy", &empty_purls()),
            ""
        );
        assert_eq!(resolve_package_purl("Vec::push", &empty_purls()), "");
    }

    #[test]
    fn a_qualified_self_is_not_a_crate() {
        // The compiler backend prints a deref through a standard-library type
        // as a qualified self, whose first segment names no crate.
        assert_eq!(
            resolve_package_purl(
                "<std::vec::Vec<u8> as std::ops::Deref>::deref",
                &empty_purls()
            ),
            ""
        );
        assert_eq!(
            resolve_package_purl(
                "<std::string::String as std::ops::Deref>::deref",
                &empty_purls()
            ),
            ""
        );
    }

    #[test]
    fn a_known_purl_wins_over_the_inference() {
        let purls = [(
            "context_impl_tojson".to_string(),
            "pkg:cargo/context-impl-tojson@0.1.0".to_string(),
        )]
        .into_iter()
        .collect();
        assert_eq!(
            resolve_package_purl("context_impl_tojson::ToJson::to_json", &purls),
            "pkg:cargo/context-impl-tojson@0.1.0"
        );
    }
}

fn build_cargo_purl(package_name: &str, version: Option<&str>) -> String {
    let encoded_name = percent_encode_purl_segment(package_name);
    match version.filter(|value| !value.is_empty()) {
        Some(version) => format!(
            "pkg:cargo/{encoded_name}@{}",
            percent_encode_purl_segment(version)
        ),
        None => format!("pkg:cargo/{encoded_name}"),
    }
}

fn percent_encode_purl_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        let ch = byte as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '~') {
            encoded.push(ch);
        } else {
            encoded.push('%');
            encoded.push_str(&format!("{byte:02X}"));
        }
    }
    encoded
}

fn combined_purls(source_purl: &str, target_purl: &str) -> Vec<String> {
    let mut purls = BTreeSet::new();
    if !source_purl.is_empty() {
        purls.insert(source_purl.to_string());
    }
    if !target_purl.is_empty() {
        purls.insert(target_purl.to_string());
    }
    purls.into_iter().collect()
}

fn normalize_report(report: &mut Report) {
    enrich_graph_component_purls(report);
    report
        .modules
        .sort_by(|left, right| left.name.cmp(&right.name));
    report
        .packages
        .sort_by(|left, right| left.id.cmp(&right.id));
    report
        .files
        .sort_by(|left, right| left.path.cmp(&right.path));
    report
        .imports
        .sort_by(|left, right| left.path.cmp(&right.path));
    report
        .declarations
        .sort_by(|left, right| left.id.cmp(&right.id));
    report.usages.sort_by(|left, right| left.id.cmp(&right.id));
    report
        .security_signals
        .sort_by(|left, right| left.id.cmp(&right.id));
    report
        .api_endpoints
        .sort_by(|left, right| left.id.cmp(&right.id));
    if let Some(crypto) = &mut report.crypto {
        crypto
            .libraries
            .sort_by(|left, right| left.id.cmp(&right.id));
        crypto
            .components
            .sort_by(|left, right| left.id.cmp(&right.id));
        crypto
            .materials
            .sort_by(|left, right| left.id.cmp(&right.id));
        crypto
            .findings
            .sort_by(|left, right| left.id.cmp(&right.id));
    }
    report
        .diagnostics
        .sort_by(|left, right| left.message.cmp(&right.message));
    if let Some(call_graph) = &mut report.call_graph {
        call_graph
            .nodes
            .sort_by(|left, right| left.id.cmp(&right.id));
        call_graph
            .edges
            .sort_by(|left, right| left.id.cmp(&right.id));
        call_graph
            .diagnostics
            .sort_by(|left, right| left.message.cmp(&right.message));
        call_graph.stats = GraphStats {
            node_count: call_graph.nodes.len(),
            edge_count: call_graph.edges.len(),
        };
    }
    if let Some(data_flow) = &mut report.data_flow {
        data_flow
            .nodes
            .sort_by(|left, right| left.id.cmp(&right.id));
        data_flow
            .edges
            .sort_by(|left, right| left.id.cmp(&right.id));
        data_flow
            .slices
            .sort_by(|left, right| left.id.cmp(&right.id));
        data_flow
            .summaries
            .sort_by(|left, right| left.function_id.cmp(&right.function_id));
        data_flow
            .diagnostics
            .sort_by(|left, right| left.message.cmp(&right.message));
        // Patterns (especially auto-discovered passthroughs) are collected via
        // hash-based sets; sort them so report output is byte-reproducible.
        sort_data_flow_patterns(&mut data_flow.patterns);
        data_flow.stats = DataFlowStats {
            source_count: data_flow.nodes.iter().filter(|node| node.source).count(),
            sink_count: data_flow.nodes.iter().filter(|node| node.sink).count(),
            slice_count: data_flow.slices.len(),
            node_count: data_flow.nodes.len(),
            edge_count: data_flow.edges.len(),
            summary_count: data_flow.summaries.len(),
        };
    }
}

/// Deterministically order a pattern set by (category, target, pattern,
/// relevant_arguments). Pattern collections include hash-derived,
/// auto-discovered entries whose insertion order varies between runs.
fn sort_data_flow_patterns(patterns: &mut DataFlowPatternSet) {
    let key = |pattern: &DataFlowPattern| {
        (
            pattern.category.clone(),
            pattern.target.clone(),
            pattern.pattern.clone(),
            pattern.relevant_arguments.clone(),
        )
    };
    patterns.sources.sort_by_key(&key);
    patterns.sinks.sort_by_key(&key);
    patterns.passthroughs.sort_by_key(&key);
}

fn compute_stats(report: &Report) -> Stats {
    Stats {
        package_count: report.packages.len(),
        file_count: report.files.len(),
        import_count: report.imports.len(),
        declaration_count: report.declarations.len(),
        usage_count: report.usages.len(),
        security_signal_count: report.security_signals.len(),
        crypto_library_count: report
            .crypto
            .as_ref()
            .map(|crypto| crypto.libraries.len())
            .unwrap_or(0),
        crypto_component_count: report
            .crypto
            .as_ref()
            .map(|crypto| crypto.components.len())
            .unwrap_or(0),
        crypto_material_count: report
            .crypto
            .as_ref()
            .map(|crypto| crypto.materials.len())
            .unwrap_or(0),
        crypto_finding_count: report
            .crypto
            .as_ref()
            .map(|crypto| crypto.findings.len())
            .unwrap_or(0),
        call_graph_node_count: report
            .call_graph
            .as_ref()
            .map(|graph| graph.nodes.len())
            .unwrap_or(0),
        call_graph_edge_count: report
            .call_graph
            .as_ref()
            .map(|graph| graph.edges.len())
            .unwrap_or(0),
        data_flow_node_count: report
            .data_flow
            .as_ref()
            .map(|flow| flow.nodes.len())
            .unwrap_or(0),
        data_flow_edge_count: report
            .data_flow
            .as_ref()
            .map(|flow| flow.edges.len())
            .unwrap_or(0),
        data_flow_slice_count: report
            .data_flow
            .as_ref()
            .map(|flow| flow.slices.len())
            .unwrap_or(0),
        api_endpoint_count: report.api_endpoints.len(),
    }
}

#[cfg(test)]
mod tests {
    use indexmap::IndexMap;
    use std::collections::{BTreeSet, HashMap};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use pretty_assertions::assert_eq;

    use rusi_schema::{
        CallGraph, CryptoComponent, CryptoEvidence, DataFlowPattern, DataFlowPatternSet,
        Declaration, Diagnostic, FileEvidence, LibraryUsage, Position, SecuritySignal,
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
            dir: root.clone(),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "none".to_string(),
            max_call_candidates: 8,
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
            dir: root.clone(),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "none".to_string(),
            max_call_candidates: 0,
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
            dir: root.clone(),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "none".to_string(),
            max_call_candidates: 8,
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
            report.declarations.iter().any(
                |declaration| declaration.qualified_name == "cfg_modtree_app::handlers::handle"
            )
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

    fn resolved_edges(
        report: &rusi_schema::Report,
        method: &str,
    ) -> Vec<rusi_schema::CallGraphEdge> {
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

    #[test]
    fn a_dependency_call_is_external_until_dependencies_are_analyzed() {
        let report = analyze(AnalyzeOptionsInput {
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
            dir: fixture_path("deps-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_dependencies: true,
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
            dir: fixture_path("deps-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_dependencies: true,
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
            dir: fixture_path("deps-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: crate::DATAFLOW_SECURITY_DEPS.to_string(),
            include_dependencies: true,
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

    #[test]
    fn dependency_bins_and_tests_are_not_analyzed() {
        let report = analyze(AnalyzeOptionsInput {
            dir: fixture_path("deps-app"),
            call_graph_mode: "none".to_string(),
            data_flow_mode: "none".to_string(),
            include_dependencies: true,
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
            dir: root.clone(),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            ..AnalyzeOptionsInput::default()
        })
        .expect("analysis succeeds");

        let data_flow = report.data_flow.expect("dataflow emitted");
        assert!(
            data_flow.slices.iter().any(
                |slice| slice.source_category == "env" && slice.sink_category == "process-exec"
            ),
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
                &std::collections::HashMap::from([("held".to_string(), "Option".to_string())]),
                &std::collections::HashMap::new(),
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
                &std::collections::HashMap::from([("held".to_string(), "Client".to_string())]),
                &std::collections::HashMap::new(),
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
    let mut map: HashMap<String, String> = HashMap::new();
    map.insert(key.clone(), "v".to_string());
    map.get(&key).cloned()
}
"#,
        );
        let report = analyze(AnalyzeOptionsInput {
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
            .filter(|slice| {
                slice.source_category == "env" && slice.sink_category == "filesystem-write"
            })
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
            dir: root.clone(),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            ..AnalyzeOptionsInput::default()
        })
        .expect("analysis succeeds");
        let data_flow = report.data_flow.expect("dataflow emitted");
        let has_env = data_flow.slices.iter().any(|slice| {
            slice.source_category == "env" && slice.sink_category == "filesystem-write"
        });
        let has_file = data_flow.slices.iter().any(|slice| {
            slice.source_category == "file" && slice.sink_category == "filesystem-write"
        });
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
                .any(|slice| slice.source_category == "env"
                    && slice.sink_category == "filesystem-write"),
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
            dir: fixture_path("dyn-dispatch-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "none".to_string(),
            ..AnalyzeOptionsInput::default()
        })
        .expect("analysis succeeds");

        let graph = report.call_graph.as_ref().expect("callgraph emitted");
        let mut edge_ids = std::collections::HashSet::new();
        for edge in &graph.edges {
            assert!(
                edge_ids.insert(edge.id.as_str()),
                "duplicate call-graph edge id {}",
                edge.id
            );
        }
        let mut declaration_ids = std::collections::HashSet::new();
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
            std::collections::HashMap::new();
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
            ("serde_json::json!", "pkg:cargo/serde-json"),
            ("anyhow::bail!", "pkg:cargo/anyhow"),
            ("log::info!", "pkg:cargo/log"),
            ("log::warn!", "pkg:cargo/log"),
            ("log::trace!", "pkg:cargo/log"),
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
                .any(|edge| edge.call_type == "macro"
                    && edge.callee_text.as_deref() == Some("event")),
            "no edge is guessed for an ambiguous invocation"
        );
        let _ = fs::remove_dir_all(&root);
    }

    fn static_report(root: &std::path::Path) -> rusi_schema::Report {
        analyze(AnalyzeOptionsInput {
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
            callees_of_function(&report, "macro_zoo_app::deep")
                .contains("macro_zoo_app::helper::enc")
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
            callees_of_function(&report, "macro_zoo_app::extra")
                .contains("macro_zoo_app::helper::enc")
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
            !text.contains("__rhyg") && !text.contains("__hygiene"),
            "no renamed name appears in the report"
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
        assert_eq!(work_budget_messages(&report, "of the analysis"), 1);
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
        assert!(data_flow.slices.iter().any(
            |slice| slice.source_category == "cli" && slice.sink_category == "filesystem-write"
        ));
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
                .any(|component| component.algorithm == "AES-GCM")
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
                .any(|component| component.algorithm == "Ring-AEAD")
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
                include_dependencies: false,
                max_call_candidates: crate::DEFAULT_MAX_CALL_CANDIDATES,
                dir: fixture_path("basic-app"),
                backend: BACKEND_COMPILER.to_string(),
                analysis_scope: AnalysisScope::Default,
                call_graph_mode: "static".to_string(),
                data_flow_mode: "security".to_string(),
                custom_data_flow_patterns: None,
                include_tests: false,
                debug: false,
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
            include_dependencies: false,
            max_call_candidates: crate::DEFAULT_MAX_CALL_CANDIDATES,
            dir,
            backend: BACKEND_COMPILER.to_string(),
            analysis_scope: AnalysisScope::Default,
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            custom_data_flow_patterns: None,
            include_tests: false,
            debug: false,
        }
    }

    #[test]
    fn compiler_coverage_replaces_the_stable_macro_call_and_drops_its_note() {
        // Stable analysis alone cannot recover `maplit::hashmap!`'s body: it
        // records the `macro-call` usage and reports the body as unanalyzed.
        // The compiler payload covers the same file and records the same
        // call, so the report must carry one entry for it and no note about
        // a blind spot the compiler filled.
        let stable_only = analyze_with_optional_compiler(
            compiler_options_for(fixture_path("macro-zoo-app")),
            None,
        )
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
        let stable_only = analyze_with_optional_compiler(
            compiler_options_for(fixture_path("macro-zoo-app")),
            None,
        )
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
            include_dependencies: false,
            max_call_candidates: crate::DEFAULT_MAX_CALL_CANDIDATES,
            dir: fixture_path("basic-app"),
            backend: backend.to_string(),
            analysis_scope: AnalysisScope::Default,
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            custom_data_flow_patterns: None,
            include_tests: false,
            debug: false,
        };
        let compiler_payload = CompilerBackendPayload {
            rustc_version: Some("rustc 1.101.0-nightly (2d20b42b8 2026-11-04)".to_string()),
            cargo_version: Some("cargo 1.101.0-nightly (0f8bc8e7a 2026-10-30)".to_string()),
            ..CompilerBackendPayload::default()
        };

        let report =
            analyze_with_optional_compiler(options(BACKEND_COMPILER), Some(compiler_payload))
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
        fn declaration(
            id: &str,
            canonical: &str,
            line: usize,
            cfg_gate: Option<&str>,
        ) -> Declaration {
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
                include_dependencies: false,
                max_call_candidates: crate::DEFAULT_MAX_CALL_CANDIDATES,
                dir: fixture_path("basic-app"),
                backend: BACKEND_COMPILER.to_string(),
                analysis_scope: AnalysisScope::Default,
                call_graph_mode: "static".to_string(),
                data_flow_mode: "security".to_string(),
                custom_data_flow_patterns: None,
                include_tests: false,
                debug: false,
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
            dir: fixture_path("api-discovery-app"),
            ..AnalyzeOptionsInput::default()
        })
        .expect("stable backend analyzes cleanly");

        let compiler_report = analyze_with_optional_compiler(
            AnalyzeOptionsInput {
                include_dependencies: false,
                max_call_candidates: crate::DEFAULT_MAX_CALL_CANDIDATES,
                dir: fixture_path("api-discovery-app"),
                backend: BACKEND_COMPILER.to_string(),
                analysis_scope: AnalysisScope::Default,
                call_graph_mode: "static".to_string(),
                data_flow_mode: "security".to_string(),
                custom_data_flow_patterns: None,
                include_tests: false,
                debug: false,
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
            .filter(|slice| {
                slice.source_category == "env" && slice.sink_category.starts_with("crypto")
            })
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
            dir: fixture_path("field-taint-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            ..AnalyzeOptionsInput::default()
        })
        .expect("analysis succeeds");

        let data_flow = report.data_flow.expect("dataflow emitted");
        assert!(
            data_flow.slices.iter().any(
                |slice| slice.source_category == "env" && slice.sink_category == "process-exec"
            ),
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
            .find(|slice| {
                slice.source_function == "fixpoint_flow_app::loops::carried_seventy_steps"
            })
            .expect("seventy-step slice");
        assert!(seventy.path_length > 64, "{}", seventy.path_length);

        // Loop-carried slices are emitted once, from the fixpoint, so their
        // witnesses are the route the value takes around the loop: one node
        // per variable it passes through, however many trips that took.
        let witness = |function: &str| -> Vec<String> {
            let slice = data_flow
                .slices
                .iter()
                .find(|slice| {
                    slice.source_function == format!("fixpoint_flow_app::loops::{function}")
                })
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
            dir: fixture_path("chain-flow-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            ..AnalyzeOptionsInput::default()
        })
        .expect("analysis succeeds");

        let data_flow = report.data_flow.expect("dataflow emitted");
        assert!(
            data_flow.slices.iter().any(
                |slice| slice.source_category == "env" && slice.sink_category == "process-exec"
            ),
            "Expected env-to-process-exec flow through trim().to_lowercase().to_owned() chain"
        );
    }

    #[test]
    fn dyn_dispatch_app_emits_trait_impl_methods_in_callgraph() {
        let report = analyze(AnalyzeOptionsInput {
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
            dir: fixture_path("projection-flow-app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            ..AnalyzeOptionsInput::default()
        })
        .expect("analysis succeeds");

        let data_flow = report.data_flow.expect("dataflow emitted");
        assert!(
            data_flow.slices.iter().any(
                |slice| slice.source_category == "env" && slice.sink_category == "process-exec"
            ),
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
                    source == "env"
                        && sink == "filesystem-write"
                        && function.starts_with("closure_")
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
}

#[cfg(test)]
mod receiver_type_tests {
    use super::bare_type_token;

    #[test]
    fn plain_paths_reduce_to_the_last_segment() {
        assert_eq!(bare_type_token("Client").as_deref(), Some("Client"));
        assert_eq!(bare_type_token("db::Client").as_deref(), Some("Client"));
    }

    #[test]
    fn references_and_mut_are_stripped() {
        assert_eq!(bare_type_token("&Client").as_deref(), Some("Client"));
        assert_eq!(bare_type_token("&mut Client").as_deref(), Some("Client"));
        // The token stream renders types with spaces around punctuation.
        assert_eq!(
            bare_type_token("& mut db :: Client").as_deref(),
            Some("Client")
        );
    }

    #[test]
    fn deref_transparent_wrappers_are_peeled() {
        // Previously these produced a concatenated nonsense token like
        // `ArcClient`, which matched no impl at all.
        assert_eq!(bare_type_token("Arc<Client>").as_deref(), Some("Client"));
        assert_eq!(
            bare_type_token("Box<db::Client>").as_deref(),
            Some("Client")
        );
        // `Arc` is peeled, `Mutex` is not: `arc_mutex.lock()` is
        // `Mutex::lock`, not a method of the guarded type.
        assert_eq!(
            bare_type_token("&mut Arc<Mutex<Client>>").as_deref(),
            Some("Mutex")
        );
        assert_eq!(
            bare_type_token("Pin<Box<Client>>").as_deref(),
            Some("Client")
        );
        // `Cow<'a, T>`: the pointee is the last non-lifetime argument.
        assert_eq!(
            bare_type_token("Cow<'a, Client>").as_deref(),
            Some("Client")
        );
    }

    #[test]
    fn containers_with_their_own_methods_are_not_peeled() {
        // `vec.push(..)` is `Vec::push`, not a method of the element type.
        assert_eq!(bare_type_token("Vec<Client>").as_deref(), Some("Vec"));
        assert_eq!(bare_type_token("Option<Client>").as_deref(), Some("Option"));
        assert_eq!(
            bare_type_token("HashMap<String, Client>").as_deref(),
            Some("HashMap")
        );
    }

    #[test]
    fn generic_types_keep_their_head() {
        assert_eq!(bare_type_token("Sink<String>").as_deref(), Some("Sink"));
        assert_eq!(bare_type_token("Wrapper<'a>").as_deref(), Some("Wrapper"));
    }

    #[test]
    fn primitives_and_non_types_are_rejected() {
        assert_eq!(bare_type_token("u32"), None);
        assert_eq!(bare_type_token("bool"), None);
        assert_eq!(bare_type_token(""), None);
        assert_eq!(bare_type_token("&str"), None);
    }

    #[test]
    fn trait_objects_reduce_to_the_trait() {
        assert_eq!(bare_type_token("&dyn Store").as_deref(), Some("Store"));
        assert_eq!(bare_type_token("impl Store").as_deref(), Some("Store"));
    }

    #[test]
    fn trait_object_bounds_after_plus_do_not_stop_the_reduction() {
        // The vtable belongs to the principal trait; auto-trait bounds add no
        // entries, so `dyn Error + Send + Sync` dispatches like `dyn Error`.
        assert_eq!(
            bare_type_token("&dyn Store + Send + Sync").as_deref(),
            Some("Store")
        );
        // The common error-plumbing spelling, wrapped and qualified.
        assert_eq!(
            bare_type_token("Box<dyn std::error::Error + Send + Sync>").as_deref(),
            Some("Error")
        );
        // Parenthesized trait objects — the token stream's rendering of
        // `&(dyn Store + Send)`.
        assert_eq!(
            bare_type_token("& (dyn Store + Send + Sync)").as_deref(),
            Some("Store")
        );
        // A lifetime bound is dropped the same way.
        assert_eq!(
            bare_type_token("Box<dyn Store + 'static>").as_deref(),
            Some("Store")
        );
        // A `+` nested inside generic arguments is not top level: the wrapper
        // peels to the inner object, whose own principal trait is the answer.
        assert_eq!(
            bare_type_token("Arc<(dyn Auditor + Send) + Send + Sync>").as_deref(),
            Some("Auditor")
        );
    }
}

#[cfg(test)]
mod dyn_dispatch_helper_tests {
    use super::*;

    #[test]
    fn top_level_plus_ignores_nested_bounds() {
        assert_eq!(top_level_plus("Store + Send"), Some(6));
        assert_eq!(top_level_plus("Store"), None);
        // The `+` sits inside the wrapper's arguments, not at top level.
        assert_eq!(top_level_plus("Box < dyn Error + Send >"), None);
        assert_eq!(top_level_plus("Fn() -> Box<dyn E + Send>"), None);
    }

    #[test]
    fn matched_parens_strip_only_balanced_pairs() {
        assert_eq!(
            strip_matched_parens("(dyn Store + Send)"),
            Some("dyn Store + Send")
        );
        assert_eq!(strip_matched_parens("(a) + (b)"), None);
        assert_eq!(strip_matched_parens("Store"), None);
    }

    #[test]
    fn container_elements_reduce_to_the_dispatching_type() {
        assert_eq!(
            container_element_type_of("Vec<Box<dyn Store>>").as_deref(),
            Some("Store")
        );
        // Token-stream spacing.
        assert_eq!(
            container_element_type_of("Vec < Box < dyn Store > >").as_deref(),
            Some("Store")
        );
        // A map's element is its value.
        assert_eq!(
            container_element_type_of("HashMap<String, Box<dyn Handler>>").as_deref(),
            Some("Handler")
        );
        assert_eq!(
            container_element_type_of("std::collections::HashMap<String, Box<dyn Handler>>")
                .as_deref(),
            Some("Handler")
        );
        // Slices and arrays.
        assert_eq!(
            container_element_type_of("&[Box<dyn Store>]").as_deref(),
            Some("Store")
        );
        assert_eq!(
            container_element_type_of("[Handler; 3]").as_deref(),
            Some("Handler")
        );
        // Pairs: the value half dispatches.
        assert_eq!(
            container_element_type_of("Vec<(String, Box<dyn Handler>)>").as_deref(),
            Some("Handler")
        );
        // Plain elements pass through.
        assert_eq!(
            container_element_type_of("Vec<Client>").as_deref(),
            Some("Client")
        );
        // A bare type has no statically visible element.
        assert_eq!(container_element_type_of("Grid"), None);
        // A non-container generic owns no dispatchable element.
        assert_eq!(container_element_type_of("PhantomData<Client>"), None);
    }

    #[test]
    fn for_loop_iterables_reduce_to_dotted_paths() {
        let parse = |text: &str| syn::parse_str::<syn::Expr>(text).unwrap();
        assert_eq!(
            for_loop_iterable_path(&parse("&self.handlers")).as_deref(),
            Some("self.handlers")
        );
        assert_eq!(
            for_loop_iterable_path(&parse("shapes")).as_deref(),
            Some("shapes")
        );
        assert_eq!(
            for_loop_iterable_path(&parse("batch.iter()")).as_deref(),
            Some("batch")
        );
        assert_eq!(
            for_loop_iterable_path(&parse("&self.handlers.into_iter()")).as_deref(),
            Some("self.handlers")
        );
        // Iterator adaptors change the element: no path, no binding.
        assert_eq!(for_loop_iterable_path(&parse("xs.map(f)")), None);
        assert_eq!(for_loop_iterable_path(&parse("0..n")), None);
    }

    #[test]
    fn loop_patterns_name_the_dispatching_variable() {
        let parse = |text: &str| {
            let block = syn::parse_str::<syn::Block>(&format!("{{ let {text} = (); }}")).unwrap();
            match &block.stmts[0] {
                syn::Stmt::Local(local) => local.pat.clone(),
                other => unreachable!("expected a local, got {other:?}"),
            }
        };
        assert_eq!(
            loop_pattern_ident(&parse("handler")).as_deref(),
            Some("handler")
        );
        assert_eq!(loop_pattern_ident(&parse("&item")).as_deref(), Some("item"));
        assert_eq!(loop_pattern_ident(&parse("mut h")).as_deref(), Some("h"));
        // A map's tuple pattern binds the value half.
        assert_eq!(
            loop_pattern_ident(&parse("(_name, node)")).as_deref(),
            Some("node")
        );
    }

    #[test]
    fn object_safety_violations_are_detected_per_method() {
        let parse = |text: &str| syn::parse_str::<syn::ItemTrait>(text).unwrap();
        let reasons = non_object_safety_reasons(&parse(
            "trait Plugin { \
                 fn register(&self) -> Self; \
                 fn load<T>(&self, raw: T); \
                 fn consume(self); \
             }",
        ));
        assert_eq!(reasons.len(), 3, "{reasons:?}");

        // `where Self: Sized` excuses the method, as it does for rustc.
        let reasons = non_object_safety_reasons(&parse(
            "trait Mixed { fn sized_only(&self) -> Self where Self: Sized; fn fine(&self); }",
        ));
        assert!(reasons.is_empty(), "{reasons:?}");

        // An object-safe trait stays clean.
        let reasons =
            non_object_safety_reasons(&parse("trait Reporter { fn report(&self, line: String); }"));
        assert!(reasons.is_empty(), "{reasons:?}");

        // `Self::Assoc` is not `Self`: this is `Iterator`, and
        // `dyn Iterator<Item = u32>` exists.
        let reasons = non_object_safety_reasons(&parse(
            "trait Feed { type Item; fn next_item(&mut self) -> Option<Self::Item>; }",
        ));
        assert!(reasons.is_empty(), "{reasons:?}");

        // A type whose name merely contains `Self` is not `Self`.
        let reasons =
            non_object_safety_reasons(&parse("trait Renderer { fn render(&self) -> MySelfish; }"));
        assert!(reasons.is_empty(), "{reasons:?}");

        // But `Self` inside a wrapper still needs a size the caller lacks.
        for output in ["Self", "Box<Self>", "Vec<Self>", "Result<Self, Error>"] {
            let reasons = non_object_safety_reasons(&parse(&format!(
                "trait Dup {{ fn dup(&self) -> {output}; }}"
            )));
            assert_eq!(
                reasons.len(),
                1,
                "`-> {output}` is a violation: {reasons:?}"
            );
        }
    }

    #[test]
    fn returns_self_reads_tokens_not_substrings() {
        assert!(returns_self_type("Self"));
        assert!(returns_self_type("Box < Self >"));
        assert!(returns_self_type("Result < Self , Error >"));
        // Associated items and lookalike names are not `Self`.
        assert!(!returns_self_type("Option < Self :: Item >"));
        assert!(!returns_self_type("Self :: Output"));
        assert!(!returns_self_type("MySelfish"));
        assert!(!returns_self_type("SelfDescribing"));
        assert!(!returns_self_type("String"));
    }

    #[test]
    fn only_dyn_spelled_types_read_as_trait_objects() {
        assert!(type_text_is_trait_object("& dyn Plugin"));
        assert!(type_text_is_trait_object("Box < dyn Error + Send >"));
        // `impl Trait` dispatches statically — it must not read as `dyn`.
        assert!(!type_text_is_trait_object("& impl Plugin"));
        assert!(!type_text_is_trait_object("Client"));
    }
}

#[cfg(test)]
mod taint_bound_tests {
    use rusi_schema::DataFlowNode;

    use super::{
        ConcreteTaint, MAX_ALTERNATE_WITNESS_STEPS, MAX_TAINT_PATHS, TaintPath, TaintStep,
    };

    fn step(node_id: &str) -> TaintStep {
        TaintStep {
            node: DataFlowNode {
                id: node_id.to_string(),
                ..DataFlowNode::default()
            },
            edge: None,
        }
    }

    fn path(origin: &str, node_ids: &[&str]) -> TaintPath {
        TaintPath {
            origin_key: origin.to_string(),
            category: "test".to_string(),
            steps: node_ids.iter().map(|id| step(id)).collect(),
        }
    }

    #[test]
    fn single_short_path_is_untouched() {
        let taint = ConcreteTaint {
            paths: vec![path("env:a", &["n1", "n2"])],
        }
        .bounded();
        assert_eq!(taint.paths.len(), 1);
    }

    #[test]
    fn deduplicates_witnesses_with_same_origin_and_nodes() {
        let taint = ConcreteTaint {
            paths: vec![
                path("env:a", &["n1", "n2"]),
                path("env:a", &["n1", "n2"]),
                path("env:a", &["n1", "n3"]),
            ],
        }
        .bounded();
        // The two identical witnesses collapse; the distinct one survives.
        assert_eq!(taint.paths.len(), 2);
    }

    #[test]
    fn keeps_distinct_sources_separate() {
        let taint = ConcreteTaint {
            paths: vec![path("env:a", &["n1"]), path("cli:b", &["n1"])],
        }
        .bounded();
        // Same node sequence but different origins must not be merged.
        assert_eq!(taint.paths.len(), 2);
    }

    #[test]
    fn keeps_every_origin_however_many() {
        // Each origin is a distinct flow; dropping one would lose a finding.
        let paths = (0..(MAX_TAINT_PATHS * 4))
            .map(|i| path(&format!("env:{i}"), &["n1"]))
            .collect::<Vec<_>>();
        let taint = ConcreteTaint { paths }.bounded();
        assert_eq!(taint.paths.len(), MAX_TAINT_PATHS * 4);
    }

    #[test]
    fn caps_the_alternative_witnesses_of_one_origin() {
        let nodes: Vec<String> = (0..(MAX_TAINT_PATHS * 4))
            .map(|i| format!("n{i}"))
            .collect();
        let paths = nodes
            .iter()
            .map(|node| path("env:a", &["start", node]))
            .chain(std::iter::once(path("cli:b", &["late"])))
            .collect::<Vec<_>>();
        let taint = ConcreteTaint { paths }.bounded();
        assert_eq!(taint.paths.len(), MAX_TAINT_PATHS + 1);
        assert_eq!(taint.paths[0].steps[1].node.id, "n0");
        // An origin first seen after the alternatives filled up still counts.
        assert!(taint.paths.iter().any(|path| path.origin_key == "cli:b"));
    }

    #[test]
    fn keeps_a_long_witness_when_it_is_its_origins_only_one() {
        let long_nodes: Vec<String> = (0..(MAX_ALTERNATE_WITNESS_STEPS + 5))
            .map(|i| format!("n{i}"))
            .collect();
        let long_refs: Vec<&str> = long_nodes.iter().map(String::as_str).collect();
        let taint = ConcreteTaint {
            paths: vec![path("env:a", &["short"]), path("env:b", &long_refs)],
        }
        .bounded();
        assert_eq!(taint.paths.len(), 2);
        assert_eq!(taint.paths[1].steps.len(), MAX_ALTERNATE_WITNESS_STEPS + 5);
    }

    #[test]
    fn drops_a_long_alternative_to_a_witness_already_held() {
        let long_nodes: Vec<String> = (0..(MAX_ALTERNATE_WITNESS_STEPS + 5))
            .map(|i| format!("n{i}"))
            .collect();
        let long_refs: Vec<&str> = long_nodes.iter().map(String::as_str).collect();
        let taint = ConcreteTaint {
            paths: vec![path("env:a", &["short"]), path("env:a", &long_refs)],
        }
        .bounded();
        assert_eq!(taint.paths.len(), 1);
        assert_eq!(taint.paths[0].steps.len(), 1);
    }
}

/// Tests for the taint passthrough catalogs.
///
/// A missing passthrough is invisible in normal use — the analysis simply
/// reports fewer findings — so the catalogs are asserted directly rather than
/// only through end-to-end fixtures.
#[cfg(test)]
mod passthrough_catalog_tests {
    use std::collections::HashSet;

    use pretty_assertions::assert_eq;

    use super::{
        KNOWN_PASSTHROUGH_NAMES, built_in_dataflow_patterns, is_sanitizer_call, last_segment,
    };

    fn built_in_passthrough_names() -> HashSet<String> {
        built_in_dataflow_patterns()
            .passthroughs
            .into_iter()
            .map(|pattern| pattern.pattern)
            .collect()
    }

    #[test]
    fn the_auto_discovery_allowlist_has_no_duplicates() {
        let unique: HashSet<&&str> = KNOWN_PASSTHROUGH_NAMES.iter().collect();
        assert_eq!(
            unique.len(),
            KNOWN_PASSTHROUGH_NAMES.len(),
            "duplicate entries in KNOWN_PASSTHROUGH_NAMES"
        );
    }

    #[test]
    fn the_auto_discovery_allowlist_holds_bare_method_names() {
        // Matching is on the final path segment, so a qualified path here
        // would never match anything.
        for name in KNOWN_PASSTHROUGH_NAMES {
            assert!(!name.is_empty(), "empty entry");
            assert!(
                !name.contains("::"),
                "{name} is a path, but matching uses the final segment only"
            );
            assert_eq!(last_segment(name), *name);
        }
    }

    #[test]
    fn the_auto_discovery_allowlist_excludes_index_returning_methods() {
        // `substr_range` and `subslice_range` return offsets into the
        // receiver, not the receiver's data. An offset derived from tainted
        // text is not itself the tainted text, so treating these as
        // passthroughs would widen taint to plain integers.
        for name in ["substr_range", "subslice_range", "len", "capacity"] {
            assert!(
                !KNOWN_PASSTHROUGH_NAMES.contains(&name),
                "{name} returns an index or count, not receiver data"
            );
        }
    }

    #[test]
    fn no_name_is_both_a_sanitizer_and_a_passthrough() {
        // A method that both clears and propagates taint is self
        // contradictory, and historically laundered taint past the sanitize
        // step. `discover_auto_passthroughs` filters these out at use time;
        // this asserts the catalogs do not disagree in the first place.
        for name in KNOWN_PASSTHROUGH_NAMES {
            assert!(
                !is_sanitizer_call(name),
                "{name} is listed as both a sanitizer and a passthrough"
            );
        }
    }

    #[test]
    fn the_built_in_pack_models_directional_and_ascii_trimming() {
        // `trim` was modelled but its variants were not, so `input.trim_end()`
        // used to drop taint entirely.
        let names = built_in_passthrough_names();
        for name in [
            "trim",
            "trim_start",
            "trim_end",
            "trim_matches",
            "trim_start_matches",
            "trim_end_matches",
            "trim_ascii",
            "trim_ascii_start",
            "trim_ascii_end",
        ] {
            assert!(names.contains(name), "missing passthrough: {name}");
        }
    }

    #[test]
    fn the_built_in_pack_models_splitting_and_prefix_removal() {
        let names = built_in_passthrough_names();
        for name in [
            "split",
            "split_once",
            "rsplit_once",
            "splitn",
            "split_whitespace",
            "lines",
            "strip_prefix",
            "strip_suffix",
            // Stabilized in Rust 1.98; replaces a strip_prefix/strip_suffix pair.
            "strip_circumfix",
        ] {
            assert!(names.contains(name), "missing passthrough: {name}");
        }
    }

    #[test]
    fn the_built_in_pack_models_owned_and_borrowed_conversions() {
        let names = built_in_passthrough_names();
        for name in [
            "to_str",
            "into_string",
            "into_bytes",
            "to_vec",
            "as_slice",
            "as_deref",
            "as_encoded_bytes",
            "leak",
        ] {
            assert!(names.contains(name), "missing passthrough: {name}");
        }
    }

    #[test]
    fn the_built_in_pack_excludes_index_returning_methods() {
        let names = built_in_passthrough_names();
        for name in ["substr_range", "subslice_range", "len"] {
            assert!(
                !names.contains(name),
                "{name} returns an index or count, not receiver data"
            );
        }
    }

    #[test]
    fn built_in_passthroughs_are_well_formed() {
        for pattern in built_in_dataflow_patterns().passthroughs {
            assert_eq!(pattern.target, "passthrough", "{}", pattern.pattern);
            assert!(!pattern.pattern.is_empty());
            assert!(
                !pattern.category.is_empty(),
                "{} has no category",
                pattern.pattern
            );
            assert!(
                !pattern.relevant_arguments.is_empty(),
                "{} names no argument to propagate",
                pattern.pattern
            );
        }
    }

    #[test]
    fn built_in_passthroughs_are_not_duplicated() {
        let patterns = built_in_dataflow_patterns().passthroughs;
        let mut seen: HashSet<(String, String)> = HashSet::new();
        for pattern in &patterns {
            assert!(
                seen.insert((pattern.pattern.clone(), pattern.category.clone())),
                "duplicate passthrough pattern: {} ({})",
                pattern.pattern,
                pattern.category
            );
        }
    }

    #[test]
    fn no_built_in_passthrough_is_also_a_built_in_sanitizer() {
        for pattern in built_in_dataflow_patterns().passthroughs {
            assert!(
                !is_sanitizer_call(&pattern.pattern),
                "{} is both a sanitizer and a passthrough",
                pattern.pattern
            );
        }
    }
}

/// The fixpoints of the stable backend: loop regions and the walk over them,
/// type bindings that settle over more than a few passes, and the summary
/// schedule over the call graph.
#[cfg(test)]
mod fixpoint_tests {
    use std::collections::{BTreeSet, HashMap};

    use syn::visit::Visit;

    use super::{
        AbstractOrigin, CallTables, CfgEvaluator, FileContext, FunctionEnv, FunctionRecord,
        LoopNode, LoopRegion, Operation, ReturnTypeIndex, SimpleExpr, SourceCollector, TypeIndexes,
        build_local_function_index, built_in_dataflow_patterns, infer_summaries_counted,
        infer_type_bindings, join_abstract_env, join_abstract_env_dirty, loop_forest,
        run_operations,
    };
    use crate::macro_expand;

    fn records_from(source: &str) -> Vec<FunctionRecord> {
        let syntax = syn::parse_file(source).expect("snippet parses");
        let file_ctx = FileContext {
            package_name: "probe".to_string(),
            package_path: "probe".to_string(),
            crate_path: "probe".to_string(),
            relative_file_path: "src/lib.rs".to_string(),
            module_path: Vec::new(),
        };
        let mut collector = SourceCollector::new(
            file_ctx,
            std::sync::Arc::new(CfgEvaluator::permissive()),
            true,
            std::sync::Arc::new(macro_expand::MacroScopeTable::default()),
        );
        collector.visit_file(&syntax);
        collector.functions
    }

    fn record<'r>(records: &'r [FunctionRecord], name: &str) -> &'r FunctionRecord {
        records
            .iter()
            .find(|record| record.declaration.name == name)
            .unwrap_or_else(|| panic!("no record for {name}"))
    }

    /// The assignment targets inside a region, in order.
    fn targets(record: &FunctionRecord, region: LoopRegion) -> Vec<String> {
        record.operations[region.start..region.end]
            .iter()
            .filter_map(|operation| match operation {
                Operation::Assign { target, .. } => Some(target.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn every_loop_kind_records_its_region() {
        let records = records_from(
            r#"
pub fn run(items: Vec<String>, rx: std::sync::mpsc::Receiver<String>) {
    let before = String::new();
    for item in items {
        let copied = item;
    }
    while let Ok(message) = rx.recv() {
        let seen = message;
    }
    loop {
        let spun = before.clone();
        break;
    }
    let after = before;
}
"#,
        );
        let run = record(&records, "run");
        let mut regions = run.loop_regions.clone();
        regions.sort();
        assert_eq!(regions.len(), 3, "{regions:?}");
        assert_eq!(targets(run, regions[0]), vec!["item", "copied"]);
        assert_eq!(targets(run, regions[1]), vec!["message", "seen"]);
        assert_eq!(targets(run, regions[2]), vec!["spun"]);
        // Nothing outside the loops is in a region.
        let inside: BTreeSet<usize> = regions
            .iter()
            .flat_map(|region| region.start..region.end)
            .collect();
        for (index, operation) in run.operations.iter().enumerate() {
            if let Operation::Assign { target, .. } = operation
                && (target == "before" || target == "after")
            {
                assert!(!inside.contains(&index), "{target} is outside every loop");
            }
        }
    }

    #[test]
    fn nested_loops_nest_and_closures_keep_their_own_regions() {
        let records = records_from(
            r#"
pub fn run(rows: Vec<Vec<String>>) {
    for row in rows {
        let mut index = 0;
        while index < row.len() {
            let cell = row[index].clone();
            index += 1;
        }
        let each = |value: String| {
            for part in value.split(',') {
                let piece = part;
            }
        };
    }
}
"#,
        );
        let run = record(&records, "run");
        let forest = loop_forest(&run.loop_regions);
        assert_eq!(forest.len(), 1, "one outer loop");
        assert_eq!(forest[0].children.len(), 1, "the while inside the for");
        let closure = records
            .iter()
            .find(|record| record.declaration.qualified_name.contains("closure"))
            .expect("closure record");
        assert_eq!(closure.loop_regions.len(), 1, "the closure's own for");
        assert!(targets(closure, closure.loop_regions[0]).contains(&"piece".to_string()));
    }

    #[test]
    fn loop_forest_nests_dedupes_and_clips() {
        let region = |start, end| LoopRegion { start, end };
        let forest = loop_forest(&[
            region(2, 4),
            region(0, 6),
            region(0, 6),
            region(7, 9),
            region(5, 8),
            region(3, 3),
        ]);
        let node = |index, start, end, children| LoopNode {
            index,
            start,
            end,
            children,
        };
        assert_eq!(
            forest,
            vec![
                node(
                    0,
                    0,
                    6,
                    vec![node(1, 2, 4, Vec::new()), node(2, 5, 6, Vec::new())]
                ),
                node(3, 7, 9, Vec::new()),
            ]
        );
    }

    /// `x0 = x1; x1 = x2; ...; x{n} = source()` inside one loop: the source
    /// needs `n` trips to reach `x0`. The walk keeps going until a trip adds
    /// nothing, then walks once more to emit, from the settled head.
    #[test]
    fn run_operations_iterates_a_loop_until_nothing_is_added() {
        let links = 12;
        let mut operations: Vec<Operation> = (0..links)
            .map(|link| Operation::Assign {
                target: format!("x{link}"),
                value: SimpleExpr::Var(format!("x{}", link + 1)),
            })
            .collect();
        operations.push(Operation::Assign {
            target: format!("x{links}"),
            value: SimpleExpr::Literal {
                text: String::new(),
            },
        });
        let loops = loop_forest(&[LoopRegion {
            start: 0,
            end: operations.len(),
        }]);
        // The test's own opaque category id; it never crosses a summary.
        let source = AbstractOrigin::Source(0);
        let mut env: FunctionEnv<BTreeSet<AbstractOrigin>> = FunctionEnv::new();
        let mut silent = 0;
        let mut emitted = 0;
        let mut emitted_untainted = 0;
        run_operations(
            &operations,
            &loops,
            &mut env,
            &mut |operation, env, emit| {
                let Operation::Assign { target, value } = operation else {
                    return;
                };
                let origins = match value {
                    SimpleExpr::Var(name) => env.get(name).cloned().unwrap_or_default(),
                    _ => BTreeSet::from([source.clone()]),
                };
                if emit {
                    emitted += 1;
                    emitted_untainted += usize::from(!origins.contains(&source));
                } else {
                    silent += 1;
                }
                env.insert(target.clone(), origins);
            },
            join_abstract_env,
            join_abstract_env_dirty,
            crate::stats::AnalysisPass::Summary,
        );
        assert!(env.get("x0").expect("the head holds x0").contains(&source));
        // The first trip reads the source into `x{links}`; one more trip per
        // link carries it down to `x0`, and a last one sees nothing change.
        assert_eq!(silent, operations.len() * (links + 2));
        // The emitting walk starts from the settled head, so every
        // assignment it sees already carries the source.
        assert_eq!(emitted, operations.len());
        assert_eq!(emitted_untainted, 0);
    }

    /// A random function body for [`dirty_joins_match_full_joins`]: straight
    /// line assignments over a few names, with loops nested at random.
    fn random_loop_program(seed: u64) -> (Vec<Operation>, Vec<LoopRegion>) {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        fn build(
            next: &mut dyn FnMut(u64) -> u64,
            depth: usize,
            operations: &mut Vec<Operation>,
            regions: &mut Vec<LoopRegion>,
        ) {
            let items = 1 + next(4);
            for _ in 0..items {
                if depth < 4 && next(3) == 0 {
                    let start = operations.len();
                    build(next, depth + 1, operations, regions);
                    regions.push(LoopRegion {
                        start,
                        end: operations.len(),
                    });
                    continue;
                }
                let target = format!("v{}", next(4));
                let value = match next(4) {
                    0 => SimpleExpr::Literal {
                        text: String::new(),
                    },
                    1 => SimpleExpr::Unknown,
                    _ => SimpleExpr::Var(format!("v{}", next(4))),
                };
                if next(4) == 0 {
                    operations.push(Operation::AssignField {
                        target,
                        field: format!("f{}", next(2)),
                        value,
                    });
                } else {
                    operations.push(Operation::Assign { target, value });
                }
            }
        }
        let mut operations = Vec::new();
        let mut regions = Vec::new();
        build(&mut next, 0, &mut operations, &mut regions);
        regions.sort_by_key(|region| (region.start, std::cmp::Reverse(region.end)));
        (operations, regions)
    }

    type SummaryEnv = FunctionEnv<BTreeSet<AbstractOrigin>>;

    /// What each operation saw on its emitting visit, and the final state.
    type WalkOutcome = (
        Vec<BTreeSet<AbstractOrigin>>,
        std::collections::BTreeMap<String, BTreeSet<AbstractOrigin>>,
    );

    /// Walks `operations` with the summary pass's joins, `join_dirty` as the
    /// settling join. A literal is a source of its own (origin = operation
    /// index), `Unknown` clears, a variable read sees the variable's field
    /// paths, and a field write unions into `target.field` in place. Returns
    /// what each operation saw on its emitting visit and the final state.
    fn walk_random_program(
        operations: &[Operation],
        regions: &[LoopRegion],
        join_dirty: fn(&mut SummaryEnv, &SummaryEnv) -> bool,
    ) -> WalkOutcome {
        let loops = loop_forest(regions);
        let mut emitted = vec![BTreeSet::new(); operations.len()];
        let mut env: FunctionEnv<BTreeSet<AbstractOrigin>> = FunctionEnv::new();
        run_operations(
            operations,
            &loops,
            &mut env,
            &mut |operation, env, emit| {
                let index = operations
                    .iter()
                    .position(|candidate| std::ptr::eq(candidate, operation))
                    .expect("an operation of this body");
                let value = match operation {
                    Operation::Assign { value, .. } | Operation::AssignField { value, .. } => value,
                    _ => return,
                };
                let origins: BTreeSet<AbstractOrigin> = match value {
                    SimpleExpr::Literal { .. } => {
                        BTreeSet::from([AbstractOrigin::Source(index as u32)])
                    }
                    SimpleExpr::Var(name) => {
                        env.read_with_fields(name).flatten().cloned().collect()
                    }
                    _ => BTreeSet::new(),
                };
                if emit {
                    emitted[index] = origins.clone();
                }
                match operation {
                    Operation::AssignField { target, field, .. } => {
                        env.extend_origins(&format!("{target}.{field}"), origins)
                    }
                    Operation::Assign { target, .. } => env.insert(target.clone(), origins),
                    _ => {}
                }
            },
            join_abstract_env,
            join_dirty,
            crate::stats::AnalysisPass::Summary,
        );
        let finals = env
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        (emitted, finals)
    }

    /// The settling join that folds only a trip's changed keys must reach
    /// exactly what the join over every key reaches, however the loops nest:
    /// a key that an inner loop's join grows in place is a change of the
    /// enclosing trip too, and so is every key of a stored head that replaces
    /// the trip's state.
    #[test]
    fn dirty_joins_match_full_joins() {
        for seed in 0..3000 {
            let (operations, regions) = random_loop_program(seed);
            let full = walk_random_program(&operations, &regions, join_abstract_env);
            let dirty = walk_random_program(&operations, &regions, join_abstract_env_dirty);
            assert_eq!(
                full, dirty,
                "seed {seed}: {operations:?} with loops {regions:?}"
            );
        }
    }

    /// The state the loop tests walk: the names that carry taint.
    type Tainted = BTreeSet<String>;

    fn join_tainted(head: &mut Tainted, body: &Tainted) -> bool {
        let before = head.len();
        head.extend(body.iter().cloned());
        head.len() != before
    }

    /// `target = name` copies taint, `target = <literal>` is a source and
    /// `target = <unknown>` clears the name.
    fn step_tainted(operation: &Operation, state: &mut Tainted) {
        let Operation::Assign { target, value } = operation else {
            return;
        };
        let tainted = match value {
            SimpleExpr::Var(name) => state.contains(name),
            SimpleExpr::Literal { .. } => true,
            _ => false,
        };
        if tainted {
            state.insert(target.clone());
        } else {
            state.remove(target);
        }
    }

    fn assign(target: &str, value: SimpleExpr) -> Operation {
        Operation::Assign {
            target: target.to_string(),
            value,
        }
    }

    /// `depth` loops nested in each other, each clearing `a` and `b` before
    /// entering the next; the innermost runs `a = b; b = <source>`, which
    /// takes two trips to reach `a`. Starting every inner loop over on each
    /// trip of its parent walked the innermost body `3 * 2^(depth - 1)`
    /// times; resuming from the settled heads walks it four times, three to
    /// settle and one to emit, however deep the nest.
    #[test]
    fn nested_loops_cost_the_sum_of_their_fixpoints_not_the_product() {
        let depth = 16;
        let mut operations = Vec::new();
        let mut regions = Vec::new();
        let mut starts = Vec::new();
        for _ in 0..depth {
            starts.push(operations.len());
            operations.push(assign("a", SimpleExpr::Unknown));
            operations.push(assign("b", SimpleExpr::Unknown));
        }
        starts.push(operations.len());
        operations.push(assign("a", SimpleExpr::Var("b".to_string())));
        operations.push(assign(
            "b",
            SimpleExpr::Literal {
                text: String::new(),
            },
        ));
        let end = operations.len();
        for start in starts {
            regions.push(LoopRegion { start, end });
        }
        let loops = loop_forest(&regions);
        let innermost = end - 2;
        let mut visits = vec![(0usize, 0usize); end];
        let mut state = Tainted::new();
        run_operations(
            &operations,
            &loops,
            &mut state,
            &mut |operation, state, emit| {
                let index = operations
                    .iter()
                    .position(|candidate| std::ptr::eq(candidate, operation))
                    .expect("an operation of this function");
                if emit {
                    visits[index].1 += 1;
                } else {
                    visits[index].0 += 1;
                }
                step_tainted(operation, state);
            },
            join_tainted,
            join_tainted,
            crate::stats::AnalysisPass::Concrete,
        );
        assert_eq!(state, Tainted::from(["a".to_string(), "b".to_string()]));
        assert_eq!(visits[innermost], (3, 1));
        for (index, &(silent, emitted)) in visits.iter().enumerate() {
            assert_eq!(emitted, 1, "operation {index} emits once");
            // Two names can reach every head, so no walk count passes the
            // documented bound of F + 2 with F = 2.
            assert!(
                silent + emitted <= 4,
                "operation {index}: {silent} + {emitted}"
            );
        }
    }

    /// A tiny deterministic generator, so a failing case can be replayed.
    struct Lcg(u64);

    impl Lcg {
        fn below(&mut self, bound: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((self.0 >> 33) as usize) % bound
        }
    }

    /// Random straight-line code with loops nested up to three deep.
    fn random_body(
        rng: &mut Lcg,
        depth: usize,
        operations: &mut Vec<Operation>,
        regions: &mut Vec<LoopRegion>,
    ) {
        let names = ["a", "b", "c", "d", "e"];
        for _ in 0..1 + rng.below(5) {
            if depth < 3 && rng.below(3) == 0 {
                let start = operations.len();
                random_body(rng, depth + 1, operations, regions);
                regions.push(LoopRegion {
                    start,
                    end: operations.len(),
                });
                continue;
            }
            let target = names[rng.below(names.len())];
            let value = match rng.below(6) {
                0 => SimpleExpr::Literal {
                    text: String::new(),
                },
                1 => SimpleExpr::Unknown,
                _ => SimpleExpr::Var(names[rng.below(names.len())].to_string()),
            };
            operations.push(assign(target, value));
        }
    }

    /// The walk this module replaced: every loop starts over from its entry
    /// on each trip of its parent, and every trip is visited alike.
    fn restarting_walk(
        operations: &[Operation],
        start: usize,
        end: usize,
        loops: &[LoopNode],
        state: &mut Tainted,
        seen: &mut [Tainted],
    ) {
        fn visit(operation: &Operation, state: &mut Tainted, seen: &mut Tainted) {
            seen.extend(state.iter().cloned());
            step_tainted(operation, state);
        }
        let mut next = start;
        for node in loops {
            for index in next..node.start {
                visit(&operations[index], state, &mut seen[index]);
            }
            loop {
                let mut body = state.clone();
                restarting_walk(
                    operations,
                    node.start,
                    node.end,
                    &node.children,
                    &mut body,
                    seen,
                );
                if !join_tainted(state, &body) {
                    break;
                }
            }
            next = node.end;
        }
        for index in next..end {
            visit(&operations[index], state, &mut seen[index]);
        }
    }

    /// On random nests, resuming loops from their settled heads ends in the
    /// same state as starting them over, emits every operation exactly once,
    /// and emits it in the state the old walk reached there last: the union
    /// of every state it saw there, since states only grow toward the
    /// fixpoint.
    #[test]
    fn resuming_loops_matches_restarting_them() {
        let mut rng = Lcg(0x5eed);
        for case in 0..400 {
            let mut operations = Vec::new();
            let mut regions = Vec::new();
            random_body(&mut rng, 0, &mut operations, &mut regions);
            let loops = loop_forest(&regions);

            let mut expected_state = Tainted::new();
            let mut expected_seen = vec![Tainted::new(); operations.len()];
            restarting_walk(
                &operations,
                0,
                operations.len(),
                &loops,
                &mut expected_state,
                &mut expected_seen,
            );

            let mut state = Tainted::new();
            let mut emitted: Vec<Vec<Tainted>> = vec![Vec::new(); operations.len()];
            let mut visits = vec![0usize; operations.len()];
            run_operations(
                &operations,
                &loops,
                &mut state,
                &mut |operation, state, emit| {
                    let index = operations
                        .iter()
                        .position(|candidate| std::ptr::eq(candidate, operation))
                        .expect("an operation of this function");
                    visits[index] += 1;
                    if emit {
                        emitted[index].push(state.clone());
                    }
                    step_tainted(operation, state);
                },
                join_tainted,
                join_tainted,
                crate::stats::AnalysisPass::Concrete,
            );
            assert_eq!(state, expected_state, "case {case}: final state");
            for (index, states) in emitted.iter().enumerate() {
                assert_eq!(
                    states,
                    &vec![expected_seen[index].clone()],
                    "case {case}: operation {index}"
                );
                // Five names, one origin: no operation is walked more than
                // F + 2 = 7 times.
                assert!(visits[index] <= 7, "case {case}: operation {index}");
            }
        }
    }

    /// `c` is typed only after four passes: each assignment reads a variable
    /// the loop body only types further down. Three passes used to be all
    /// the typing got.
    #[test]
    fn type_bindings_settle_chains_longer_than_three_passes() {
        let records = records_from(
            r#"
pub struct A;
pub struct B;
pub struct C;
pub struct D;
pub struct E;
impl A { pub fn new() -> A { A } pub fn step(&self) -> B { B } }
impl B { pub fn step(&self) -> C { C } }
impl C { pub fn step(&self) -> D { D } }
impl D { pub fn step(&self) -> E { E } }

pub fn run() {
    let a = A::new();
    loop {
        let e = d.step();
        let d = c.step();
        let c = b.step();
        let b = a.step();
    }
}
"#,
        );
        let return_types = ReturnTypeIndex::build(&records);
        let bindings = infer_type_bindings(
            record(&records, "run"),
            &HashMap::new(),
            &HashMap::new(),
            &return_types,
        );
        assert_eq!(bindings.get("b").map(String::as_str), Some("B"));
        assert_eq!(bindings.get("e").map(String::as_str), Some("E"));
    }

    #[test]
    fn summaries_of_a_deep_chain_take_one_evaluation_per_function() {
        let depth = 24;
        let mut source = String::from("use std::process::Command;\n");
        for level in 0..depth {
            if level + 1 < depth {
                source.push_str(&format!(
                    "pub fn f{level:02}(v: String) {{ f{:02}(v); }}\n",
                    level + 1
                ));
            } else {
                source.push_str(&format!(
                    "pub fn f{level:02}(v: String) {{ Command::new(v); }}\n"
                ));
            }
        }
        let records = records_from(&source);
        let local_index = build_local_function_index(&records);
        let patterns = built_in_dataflow_patterns();
        let return_types = ReturnTypeIndex::build(&records);
        let empty = HashMap::new();
        let indexes = TypeIndexes {
            field_types: &empty,
            field_element_types: &empty,
            return_types: &return_types,
        };
        let trait_index = super::TraitImplIndex::default();
        let tables = CallTables::build(
            &records,
            &[],
            &local_index,
            &patterns,
            &trait_index,
            &indexes,
            0,
        );
        let (summaries, evaluations) = infer_summaries_counted(&records, &tables, &indexes);
        assert_eq!(evaluations, depth);
        let top = record(&records, "f00");
        let top_index = records
            .iter()
            .position(|candidate| candidate.declaration.id == top.declaration.id)
            .expect("the record is one of the analyzed functions");
        assert_eq!(
            summaries[top_index].param_to_sink.get("process-exec"),
            Some(&BTreeSet::from([0]))
        );
    }
}

#[cfg(test)]
mod determinism_tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use rusi_schema::Diagnostic;

    use super::{
        AnalyzeOptionsInput, ConcreteTaint, FunctionEnv, TaintPath, analyze, join_concrete_env,
    };

    fn temp_dir(prefix: &str) -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is valid")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rusi-{prefix}-{timestamp}"));
        fs::create_dir_all(&path).expect("create temp dir");
        path
    }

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

    #[test]
    fn function_env_iterates_in_a_deterministic_order() {
        // The loop-head joins visit every entry, and a key the head does not
        // hold yet is inserted in the order the body hands it over. That order
        // decides where a field key lands in its base's list, and a whole
        // variable read joins the field entries in list order, so an
        // environment whose iteration order changed from process to process
        // let the witness a read kept, and with it the emitted edges, change
        // from run to run.
        let mut env: FunctionEnv<ConcreteTaint> = FunctionEnv::new();
        for name in [
            "delta", "alpha", "sigma", "beta", "kappa", "omega", "rho", "mu",
        ] {
            env.insert(
                name.to_string(),
                ConcreteTaint {
                    paths: vec![TaintPath {
                        origin_key: name.to_string(),
                        category: String::new(),
                        steps: Vec::new(),
                    }],
                },
            );
        }
        let keys: Vec<&str> = env.iter().map(|(key, _)| key.as_str()).collect();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn joined_field_key_order_does_not_depend_on_body_insertion_order() {
        fn body(order: &[&str]) -> FunctionEnv<ConcreteTaint> {
            let mut env = FunctionEnv::new();
            for key in order {
                env.insert(
                    key.to_string(),
                    ConcreteTaint {
                        paths: vec![TaintPath {
                            origin_key: key.to_string(),
                            category: String::new(),
                            steps: Vec::new(),
                        }],
                    },
                );
            }
            env
        }
        let forward = body(&["s.a", "s.b", "s.c", "s.d", "s.e", "s.f", "s.g", "s.h"]);
        let backward = body(&["s.h", "s.g", "s.f", "s.e", "s.d", "s.c", "s.b", "s.a"]);
        let mut head_forward = FunctionEnv::new();
        let mut head_backward = FunctionEnv::new();
        join_concrete_env(&mut head_forward, &forward);
        join_concrete_env(&mut head_backward, &backward);
        let forward_keys = head_forward
            .field_keys
            .get("s")
            .cloned()
            .unwrap_or_default();
        let backward_keys = head_backward
            .field_keys
            .get("s")
            .cloned()
            .unwrap_or_default();
        assert_eq!(forward_keys, backward_keys);
        let forward_read: Vec<String> = head_forward
            .read_with_fields("s")
            .flat_map(|taint| taint.paths.iter().map(|path| path.origin_key.clone()))
            .collect();
        let backward_read: Vec<String> = head_backward
            .read_with_fields("s")
            .flat_map(|taint| taint.paths.iter().map(|path| path.origin_key.clone()))
            .collect();
        assert_eq!(forward_read, backward_read);
    }

    #[test]
    fn data_flow_is_stable_across_runs_in_one_process() {
        // Two analyses in one process get different per-map hash seeds and a
        // different worker interleaving each time, so a report that depends on
        // either shows here.
        let root = fixture_crate(
            "dataflow-stable-runs",
            r#"
macro_rules! read_bits {
    ($state:expr) => {{
        $state.bits = bit_mask($state.cursor);
        $state.bits
    }};
}

pub struct DecoderState {
    pub cursor: u32,
    pub bits: u32,
    pub distance_code: u32,
    pub distance_context: u32,
    pub dist_rb_idx: u32,
    pub copy_length: u32,
    pub max_distance: u32,
}

pub fn bit_mask(cursor: u32) -> u32 {
    cursor & 7
}

pub fn pump(states: &mut Vec<DecoderState>, out: &mut Vec<u32>) {
    let mut total = 0u32;
    for state in states.iter_mut() {
        for _ in 0..4 {
            state.distance_code = 1;
            let bits = read_bits!(state);
            state.bits = bits;
            state.distance_context = bits + 1;
            state.dist_rb_idx = bits + 2;
            state.copy_length = bits + 3;
            state.max_distance = bits + 4;
            total += state.bits;
        }
    }
    out.push(total);
}

pub fn feed(states: &mut Vec<DecoderState>, out: &mut Vec<u32>) {
    pump(states, out);
    let mut scratch = 0u32;
    pump(states, &mut scratch);
    out.push(scratch);
}
"#,
        );
        let first = analyze(AnalyzeOptionsInput {
            dir: root.clone(),
            ..AnalyzeOptionsInput::default()
        })
        .expect("first analysis succeeds");
        // A second analysis on a thread that this process has already parsed
        // sources on: the fallback span map and the hash seeds differ from the
        // first run's, and the report must not follow them.
        let _ = syn::parse_str::<syn::File>("pub fn unrelated() { let x = 1; }");
        let second = analyze(AnalyzeOptionsInput {
            dir: root.clone(),
            ..AnalyzeOptionsInput::default()
        })
        .expect("second analysis succeeds");
        let first_text = serde_json::to_string(&first).expect("first report serializes");
        let second_text = serde_json::to_string(&second).expect("second report serializes");
        assert_eq!(first_text, second_text);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore = "crosses the analysis-wide expansion ceiling on purpose; takes seconds"]
    fn analysis_expansion_ceiling_cuts_in_path_order_and_reports_once() {
        // Sixteen modules whose counting munchers together need more than the
        // analysis-wide ceiling. The cut lands on one module in path order;
        // exactly one diagnostic names it, and a second analysis in the same
        // process reports the same cut, where a ceiling enforced in worker
        // completion order moved with the scheduling.
        let root = temp_dir("expansion-ceiling-cut");
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"expansion-ceiling-cut\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
        )
        .expect("write Cargo.toml");
        fs::create_dir_all(root.join("src")).expect("create src");
        let mut lib = String::from("#![recursion_limit = \"256\"]\n");
        for index in 1..=16 {
            let module = format!("m{index:02}");
            lib.push_str(&format!("mod {module};\n"));
            let invocation_tokens = "x ".repeat(200);
            let line = format!("    munch_{module}!({invocation_tokens});\n");
            let invocations = line.repeat(8);
            let source = format!(
                "macro_rules! munch_{module} {{\n    ($t:tt $($rest:tt)*) => {{ \
                 munch_{module}!($($rest)*); }};\n    () => {{ pub fn settled() {{}} }};\n}}\n\
                 pub fn warm_{module}() {{\n{invocations}}}\n"
            );
            fs::write(root.join("src").join(format!("{module}.rs")), source).expect("write module");
        }
        fs::write(root.join("src").join("lib.rs"), lib).expect("write lib.rs");
        let first = analyze(AnalyzeOptionsInput {
            dir: root.clone(),
            call_graph_mode: "none".to_string(),
            data_flow_mode: "none".to_string(),
            ..AnalyzeOptionsInput::default()
        })
        .expect("first analysis succeeds");
        let budget_diagnostics: Vec<&Diagnostic> = first
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.kind == "macro"
                    && diagnostic.message.contains(&format!(
                        "passed the work budget {}",
                        super::macro_expand::MAX_ANALYSIS_EXPANSION_WORK
                    ))
            })
            .collect();
        assert_eq!(
            budget_diagnostics.len(),
            1,
            "exactly one analysis-budget diagnostic is reported"
        );
        let cut_file = budget_diagnostics[0]
            .file_path
            .clone()
            .expect("the budget diagnostic names its file");
        assert!(
            cut_file.starts_with("src/m") && cut_file.ends_with(".rs"),
            "the cut lands on one of the muncher modules, got {cut_file}"
        );
        // The modules before the cut keep their expansions, the cut module
        // keeps the ones before the line runs out, and every module after the
        // cut in path order loses all of them.
        let settled_in: Vec<String> = first
            .declarations
            .iter()
            .filter(|declaration| declaration.name == "settled")
            .map(|declaration| declaration.file_path.clone())
            .collect();
        let cut_module = cut_file
            .trim_start_matches("src/")
            .trim_end_matches(".rs")
            .to_string();
        let cut_module_str = cut_module.clone();
        for declaration_file in &settled_in {
            let module = declaration_file
                .trim_start_matches("src/")
                .trim_end_matches(".rs");
            if module > cut_module_str.as_str() {
                panic!(
                    "module {module} after the cut {cut_module} still holds expanded declarations"
                );
            }
        }
        assert!(!settled_in.is_empty(), "modules before the cut expand");
        let second = analyze(AnalyzeOptionsInput {
            dir: root.clone(),
            call_graph_mode: "none".to_string(),
            data_flow_mode: "none".to_string(),
            ..AnalyzeOptionsInput::default()
        })
        .expect("second analysis succeeds");
        let first_text = serde_json::to_string(&first).expect("first report serializes");
        let second_text = serde_json::to_string(&second).expect("second report serializes");
        assert_eq!(first_text, second_text);
        let _ = fs::remove_dir_all(&root);
    }
}
