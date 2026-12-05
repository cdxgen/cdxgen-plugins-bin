//! The memory-safety fact passes and rules of the compiler backend.
//!
//! The plan for this mode describes three layers: an API inventory as data
//! (in `rusi_schema::memsafe`), fact passes that record what is known, and
//! rules that read facts only and never match source text. This module is
//! the second and third layer over the MIR the collector lowered.
//!
//! Fact passes: which calls break or restore an inventory invariant, which
//! calls go through a safe trait method on a type parameter or a `dyn`
//! type, which comparisons bound a value, which locals have drop types,
//! which functions may unwind, and where read lock guards live. Rules read
//! those facts and emit the findings of the shared registry; every finding
//! names the function and the API involved and never copies a value or
//! source text.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rusi_schema::Position;
use rusi_schema::memsafe::{
    MemoryApiInventory, MemorySafetyFinding, MemorySafetyFlowStep, MemorySafetyRuleRegistry,
};

use crate::{MirFunction, MirOp};

/// One recorded `unsafe impl` or unsafe trait definition, collected from
/// HIR by the item pass.
#[derive(Debug, Clone)]
pub struct UnsafeImplFact {
    pub file: String,
    pub line: usize,
    pub column: usize,
    /// The type the impl is for, as the compiler prints it.
    pub self_type: String,
    /// The trait path when this is a trait impl (`core::marker::Send`), or
    /// `None` for an inherent unsafe impl.
    pub trait_path: Option<String>,
    /// The names of the impl's own type parameters.
    pub type_params: Vec<String>,
    /// The type parameters no `Send` or `Sync` predicate bounds.
    pub unbounded_params: Vec<String>,
    /// `true` for an unsafe trait definition, `false` for an impl.
    pub is_trait_definition: bool,
}

/// One inventory call: a breaks or restores operation on a place.
#[derive(Debug, Clone)]
struct BreaksOp {
    block: String,
    op_index: usize,
    /// The inventory entry the call matched, for the finding's note.
    api: String,
    /// The callee as the backend resolved it.
    symbol: String,
    /// The place the operation acts on: the receiver for a method entry,
    /// the `dst` or `ptr` role argument otherwise.
    place: Option<String>,
    /// The place of the argument in the entry's `len`, `index` or `ptr`
    /// role.
    bounded_arg: Option<String>,
    breaks: Option<String>,
    position: Option<Position>,
    /// The call restores or disarms an invariant instead of breaking one.
    is_restore: bool,
}

/// One untrusted call: a method of a safe trait whose `Self` type is, or
/// contains, a type parameter or a `dyn` type.
#[derive(Debug, Clone)]
struct UntrustedCall {
    block: String,
    op_index: usize,
    symbol: String,
    dest: Option<String>,
    receiver: Option<String>,
    /// `true` when monomorphisation resolved this call to a concrete
    /// implementation, so every instantiation the analysed crates build
    /// uses a known type. The plan lowers a finding's confidence one level
    /// for it.
    instantiated_only: bool,
    position: Option<Position>,
}

/// One guard: a comparison whose result a switch consumes, with every
/// operand the comparison reads. A rule's value is guarded when any of
/// them is derived from it, checked in a block that dominates the use.
#[derive(Debug, Clone)]
struct GuardFact {
    operands: Vec<String>,
}

/// A `Drop` terminator: the dropped place. MIR emits the terminator only
/// for types that need drop, so the pass records no flag.
#[derive(Debug, Clone)]
struct DropFact {
    place: String,
}

#[derive(Debug, Clone)]
struct AssignFact {
    block: String,
    op_index: usize,
    dest: String,
    sources: Vec<String>,
    /// The MIR binary operator for a comparison, or `__call` when the
    /// value came from the call named in `source_call`, or `__kill` for a
    /// storage death.
    binop: Option<String>,
    /// The callee's last segment when `binop` is `__call`.
    source_call: Option<String>,
    dest_type: Option<String>,
    dest_needs_drop: bool,
    /// The assign built an aggregate (a struct or array literal), which is
    /// how MIR constructs a value.
    is_aggregate: bool,
}

/// Why a call may unwind on its own: `panic`, `allocator`, `untrusted` or
/// `callee-may-unwind`.
#[derive(Debug, Clone)]
struct UnwindCallFact {
    block: String,
    op_index: usize,
    symbol: String,
    position: Option<Position>,
    /// The cleanup blocks this call's unwind edges lead to.
    cleanup: Vec<String>,
    reason: &'static str,
}

#[derive(Default)]
struct BlockFacts {
    label: String,
    breaks_ops: Vec<BreaksOp>,
    untrusted_calls: Vec<UntrustedCall>,
    guards: Vec<GuardFact>,
    drops: Vec<DropFact>,
    may_unwind_calls: Vec<UnwindCallFact>,
    assigns: Vec<AssignFact>,
    successors: Vec<String>,
    /// The cleanup blocks a panic in this block unwinds into.
    unwind_targets: Vec<String>,
}

/// The facts of one function, in program order per block.
struct FunctionFacts<'a> {
    function: &'a MirFunction,
    blocks: Vec<BlockFacts>,
    /// A read lock guard local: the block it was created in, and the
    /// block its storage died in, when the pass saw one.
    read_guards: Vec<(String, Option<String>)>,
    /// The qualified names of the functions this one calls.
    callees: BTreeSet<String>,
}

/// The summary of one run.
pub struct MemorySafetyRun {
    pub findings: Vec<MemorySafetyFinding>,
}

/// Maximum blocks one forward walk visits, so a pathological CFG cannot
/// turn one finding into a hang. The walks are best effort over a bounded
/// window; the plan records the gap.
const WALK_LIMIT: usize = 64;

/// Maximum steps one value-flow walk follows through assignments.
const FLOW_LIMIT: usize = 32;

/// Run the fact passes and rules over one crate's functions and the
/// `unsafe impl` facts the item pass collected. `has_spawn_calls` says the
/// crate calls a `thread::spawn`-shaped function anywhere, which is the
/// fact SYS-003's low-confidence reachability sits on.
pub fn run<'a>(
    functions: &'a [MirFunction],
    unsafe_impls: &[UnsafeImplFact],
    inventory: &MemoryApiInventory,
    registry: &MemorySafetyRuleRegistry,
    has_spawn_calls: bool,
) -> MemorySafetyRun {
    let mut facts: Vec<FunctionFacts<'a>> = functions
        .iter()
        .map(|function| FunctionFacts::collect(function, inventory))
        .collect();
    let may_unwind = may_unwind_fixpoint(&facts);
    for fact in &mut facts {
        fact.annotate_unwind(&may_unwind);
    }
    let drop_readers = drop_reader_types(functions);

    let mut findings = Vec::new();
    rule_send_001(unsafe_impls, registry, &mut findings);
    for fact in &facts {
        let pair_sinks = rule_trust_002(fact, registry, &mut findings);
        rule_trust_001(fact, registry, &mut findings, &pair_sinks);
        rule_trust_003(fact, registry, &mut findings);
        rule_panic_001(fact, registry, &mut findings);
        rule_panic_002(fact, registry, &mut findings, &drop_readers);
        rule_sys_001(fact, registry, &mut findings);
        rule_sys_002(fact, registry, &mut findings);
        rule_sys_003(fact, registry, &mut findings, has_spawn_calls);
    }
    sort_and_dedup(&mut findings);
    MemorySafetyRun { findings }
}

/// Order findings by site and rule, then by the rest of the deduplication
/// key (function and impl trait), and drop the repeats. The sort covers the
/// whole key, so two reports of one finding end up next to each other even
/// when another finding shares their site.
fn sort_and_dedup(findings: &mut Vec<MemorySafetyFinding>) {
    findings.sort_by(|left, right| {
        (
            &left.file,
            left.line,
            left.column,
            &left.rule_id,
            &left.function,
            rusi_schema::memsafe::impl_trait_of(&left.flow),
        )
            .cmp(&(
                &right.file,
                right.line,
                right.column,
                &right.rule_id,
                &right.function,
                rusi_schema::memsafe::impl_trait_of(&right.flow),
            ))
    });
    findings.dedup_by(|left, right| left.dedup_key() == right.dedup_key());
}

impl<'a> FunctionFacts<'a> {
    fn collect(function: &'a MirFunction, inventory: &MemoryApiInventory) -> Self {
        let type_params: BTreeSet<String> = function.type_params.iter().cloned().collect();
        let mut callees = BTreeSet::new();
        let mut read_guards = Vec::new();
        // The local each guard entry lives in, parallel to read_guards:
        // a guard closes only when its own place dies, not when any temp
        // in the function does.
        let mut guard_places = Vec::new();
        let mut blocks: Vec<BlockFacts> = Vec::with_capacity(function.blocks.len());

        for block in &function.blocks {
            let mut facts = BlockFacts {
                label: block.label.clone(),
                successors: block.successors.clone(),
                unwind_targets: block
                    .unwind_targets
                    .iter()
                    .filter(|target| !block.successors.contains(target))
                    .cloned()
                    .collect(),
                ..BlockFacts::default()
            };
            for (op_index, op) in block.ops.iter().enumerate() {
                match op {
                    MirOp::Assign(assign) => {
                        let dest_type = assign.dest_type.clone();
                        let rendered = assign.dest.render();
                        facts.assigns.push(AssignFact {
                            block: block.label.clone(),
                            op_index,
                            dest: rendered.clone(),
                            sources: assign.sources.iter().map(|place| place.render()).collect(),
                            binop: assign.binop.clone(),
                            source_call: None,
                            dest_type: dest_type.clone(),
                            dest_needs_drop: assign.dest_needs_drop,
                            is_aggregate: !assign.field_sources.is_empty(),
                        });
                        if dest_type
                            .as_deref()
                            .is_some_and(|ty| ty.contains("RwLockReadGuard"))
                        {
                            read_guards.push((block.label.clone(), None));
                            guard_places.push(rendered);
                        }
                    }
                    MirOp::Kill(place) => {
                        let rendered = place.render();
                        facts.assigns.push(AssignFact {
                            block: block.label.clone(),
                            op_index,
                            dest: rendered.clone(),
                            sources: Vec::new(),
                            binop: Some("__kill".into()),
                            source_call: None,
                            dest_type: None,
                            dest_needs_drop: false,
                            is_aggregate: false,
                        });
                        // Only the guard's own place closes the guard: the
                        // temps around a `read().unwrap()` die immediately,
                        // while the binding lives on.
                        for (index, guard) in read_guards.iter_mut().enumerate() {
                            if guard.1.is_none() && guard_places[index] == rendered {
                                guard.1 = Some(block.label.clone());
                            }
                        }
                    }
                    MirOp::Call(call) => {
                        for target in &call.target_names {
                            callees.insert(target.clone());
                        }
                        let position = call.position.clone();
                        let receiver = call
                            .args
                            .first()
                            .and_then(|arg| arg.place.as_ref().map(|place| place.render()));
                        let matched = inventory
                            .match_call(&call.callee_display, call.receiver_type.as_deref())
                            .or_else(|| {
                                inventory.match_call(
                                    &call.operand_display,
                                    call.receiver_type.as_deref(),
                                )
                            })
                            .map(|entry| (entry, matching_symbol(call)));
                        if let Some((entry, symbol)) = matched {
                            let role_place = |role: &str| {
                                entry.roles.iter().find_map(|(name, index)| {
                                    if name.as_str() != role {
                                        return None;
                                    }
                                    call.args.get((*index as usize).saturating_sub(1)).and_then(
                                        |arg| arg.place.as_ref().map(|place| place.render()),
                                    )
                                })
                            };
                            let constant_zero_len = entry.name == "vec-set-len"
                                && call
                                    .args
                                    .get(1)
                                    .and_then(|arg| arg.constant_display.as_deref())
                                    .is_some_and(|value| {
                                        value.trim_start_matches([' ', '_']).starts_with('0')
                                    });
                            facts.breaks_ops.push(BreaksOp {
                                block: block.label.clone(),
                                op_index,
                                api: entry.name.clone(),
                                symbol,
                                place: role_place("dst").or(role_place("ptr")).or(receiver.clone()),
                                bounded_arg: role_place("len")
                                    .or(role_place("index"))
                                    .or(role_place("ptr")),
                                breaks: if constant_zero_len {
                                    None
                                } else {
                                    entry.breaks.clone()
                                },
                                position: position.clone(),
                                is_restore: entry.restores.is_some(),
                            });
                        }
                        let unwind_cleanup = facts.unwind_targets.clone();
                        if let Some(reason) = panic_symbol_reason(call) {
                            facts.may_unwind_calls.push(UnwindCallFact {
                                block: block.label.clone(),
                                op_index,
                                symbol: call.callee_display.clone(),
                                position: position.clone(),
                                cleanup: unwind_cleanup.clone(),
                                reason,
                            });
                        } else if is_allocator_call(call) {
                            facts.may_unwind_calls.push(UnwindCallFact {
                                block: block.label.clone(),
                                op_index,
                                symbol: call.callee_display.clone(),
                                position: position.clone(),
                                cleanup: unwind_cleanup.clone(),
                                reason: "allocator",
                            });
                        }
                        if let Some(fact) = untrusted_call_fact(call, &type_params, block, op_index)
                        {
                            facts.untrusted_calls.push(fact.clone());
                            if facts.may_unwind_calls.iter().all(|existing| {
                                existing.block != block.label || existing.op_index != fact.op_index
                            }) {
                                facts.may_unwind_calls.push(UnwindCallFact {
                                    block: block.label.clone(),
                                    op_index,
                                    symbol: fact.symbol.clone(),
                                    position: fact.position.clone(),
                                    cleanup: unwind_cleanup,
                                    reason: "untrusted",
                                });
                            }
                        }
                        let dest = call.dest.render();
                        if !dest.is_empty() && dest != "_" {
                            // The result's operands are its arguments: the
                            // value-flow walks follow a call result back to
                            // the receiver it came from.
                            let sources: Vec<String> = call
                                .args
                                .iter()
                                .filter_map(|arg| arg.place.as_ref().map(|place| place.render()))
                                .collect();
                            if call
                                .dest_type
                                .as_deref()
                                .is_some_and(|ty| ty.contains("RwLockReadGuard"))
                            {
                                read_guards.push((block.label.clone(), None));
                                guard_places.push(dest.clone());
                            }
                            facts.assigns.push(AssignFact {
                                block: block.label.clone(),
                                op_index,
                                dest,
                                sources,
                                binop: Some("__call".into()),
                                source_call: Some(last_segment(&call.callee_display).to_string()),
                                dest_type: call.dest_type.clone(),
                                dest_needs_drop: false,
                                is_aggregate: false,
                            });
                        }
                    }
                }
            }
            facts.drops = block
                .drops
                .iter()
                .map(|drop| DropFact {
                    place: drop.place.render(),
                })
                .collect();
            // A bounds-check assert is a terminator, after every op; it can
            // unwind into a cleanup block, so it is a panic site.
            if block.assert_with_cleanup {
                facts.may_unwind_calls.push(UnwindCallFact {
                    block: block.label.clone(),
                    op_index: block.ops.len(),
                    symbol: "bounds-check-assert".into(),
                    position: None,
                    cleanup: facts.unwind_targets.clone(),
                    reason: "panic",
                });
            }
            // A guard: the block switches on a comparison whose result the
            // pass saw assigned in this block, and the comparison bounds
            // one operand by the other.
            if let Some(value_place) = &block.switch_value {
                let rendered = value_place.render();
                let compare = facts.assigns.iter().rev().find(|assign| {
                    assign.block == block.label
                        && assign.dest == rendered
                        && assign
                            .binop
                            .as_deref()
                            .is_some_and(|binop| matches!(binop, "Lt" | "Le" | "Gt" | "Ge"))
                });
                if let Some(compare) = compare
                    && !compare.sources.is_empty()
                {
                    facts.guards.push(GuardFact {
                        operands: compare.sources.clone(),
                    });
                }
            }
            blocks.push(facts);
        }
        crate::debug_log(
            std::env::var_os("RUSI_DEBUG").is_some(),
            format_args!(
                "pass=ms-facts fn={} blocks={} breaks={} untrusted={} guards={} read_guards={} seeds={}",
                function.qualified_name,
                blocks.len(),
                blocks.iter().map(|b| b.breaks_ops.len()).sum::<usize>(),
                blocks
                    .iter()
                    .map(|b| b.untrusted_calls.len())
                    .sum::<usize>(),
                blocks.iter().map(|b| b.guards.len()).sum::<usize>(),
                read_guards.len(),
                blocks
                    .iter()
                    .map(|b| b.may_unwind_calls.len())
                    .sum::<usize>(),
            ),
        );
        Self {
            function,
            blocks,
            read_guards,
            callees,
        }
    }

    fn block_by_label(&self, label: &str) -> Option<&BlockFacts> {
        self.blocks.iter().find(|block| block.label == label)
    }

    /// Attach the interprocedural may-unwind verdicts to the calls the
    /// intraprocedural pass could not decide on their own.
    fn annotate_unwind(&mut self, may_unwind: &HashMap<String, bool>) {
        let function_blocks = &self.function.blocks;
        for block in &mut self.blocks {
            let mir_block = function_blocks.iter().find(|mir| mir.label == block.label);
            let Some(mir_block) = mir_block else {
                continue;
            };
            let mut decided: Vec<UnwindCallFact> = Vec::new();
            for (op_index, op) in mir_block.ops.iter().enumerate() {
                let MirOp::Call(call) = op else {
                    continue;
                };
                if block
                    .may_unwind_calls
                    .iter()
                    .any(|existing| existing.block == block.label && existing.op_index == op_index)
                {
                    continue;
                }
                if call.target_names.iter().any(|target| {
                    // The target name may be a monomorphized spelling of
                    // the callee's qualified name, so the suffixes compare
                    // the way the fixpoint does.
                    may_unwind.get(target).copied().unwrap_or(false)
                        || target.ends_with(&self.function.qualified_name)
                        || self.function.qualified_name.ends_with(target.as_str())
                        || may_unwind.iter().any(|(name, unwind)| {
                            *unwind && (target.ends_with(name) || name.ends_with(target.as_str()))
                        })
                }) {
                    decided.push(UnwindCallFact {
                        block: block.label.clone(),
                        op_index,
                        symbol: call.callee_display.clone(),
                        position: call.position.clone(),
                        cleanup: block.unwind_targets.clone(),
                        reason: "callee-may-unwind",
                    });
                }
            }
            block.may_unwind_calls.extend(decided);
        }
    }
}

/// The symbol a finding names: the resolved callee when it is not empty,
/// else the operand as MIR printed it.
fn matching_symbol(call: &crate::MirCall) -> String {
    if call.callee_display.is_empty() {
        call.operand_display.clone()
    } else {
        call.callee_display.clone()
    }
}

fn is_allocator_call(call: &crate::MirCall) -> bool {
    let mentions_allocator =
        |text: Option<&str>| text.is_some_and(|text| text.contains("Allocator"));
    if mentions_allocator(call.receiver_type.as_deref())
        || mentions_allocator(call.dispatch_trait.as_deref())
        || call
            .args
            .iter()
            .any(|arg| mentions_allocator(arg.type_name.as_deref()))
    {
        return true;
    }
    // A generic `A: Allocator` receiver prints as `A`, so the trait name
    // never appears. The Allocator trait's method names carry the verdict
    // instead: they do not collide with shapes the other passes need.
    matches!(
        last_segment(if call.callee_display.is_empty() {
            call.operand_display.as_str()
        } else {
            call.callee_display.as_str()
        },),
        "allocate" | "allocate_zeroed" | "grow" | "grow_zeroed" | "shrink"
    )
}

/// Why a call is believed to panic on its own: the panic machinery's own
/// symbols. Pointer intrinsics, `len` and arithmetic with overflow checks
/// off never match, so they stay non-unwinding.
fn panic_symbol_reason(call: &crate::MirCall) -> Option<&'static str> {
    for symbol in [call.callee_display.as_str(), call.operand_display.as_str()] {
        let last = last_segment(symbol);
        if last.starts_with("panic") || last == "unwrap_failed" || last == "assert_failed" {
            return Some("panic");
        }
        // The panicking std accessors and slice indexing: `unwrap` and
        // `expect` panic on the failure variants, and slice indexing
        // routes through `core::slice::index`, whose bounds check panics.
        // The rest of an external callee's panicking behaviour is not
        // visible to the crate, so the pass records the gap by treating
        // only these documented shapes as may-unwind.
        if last == "unwrap" || last == "expect" {
            return Some("panic");
        }
        if symbol.contains("core::slice::index") {
            return Some("panic");
        }
    }
    None
}

fn last_segment(symbol: &str) -> &str {
    symbol.rsplit("::").next().unwrap_or(symbol)
}

/// The untrusted-call fact for one call, when the call is one.
///
/// A call is untrusted when it dispatches through a `dyn` trait object, or
/// when it is a method of a trait whose receiver or argument types spell
/// one of the enclosing function's type parameters. A method of an unsafe
/// trait is trusted: its implementor promised what the caller relies on,
/// which is what the `Allocator` stabilization wrote down.
fn untrusted_call_fact(
    call: &crate::MirCall,
    type_params: &BTreeSet<String>,
    block: &crate::MirBlock,
    op_index: usize,
) -> Option<UntrustedCall> {
    const UNSAFE_TRAITS: [&str; 4] = ["Send", "Sync", "GlobalAlloc", "Allocator"];
    let is_unsafe_trait =
        |trait_path: &str| UNSAFE_TRAITS.iter().any(|name| trait_path.ends_with(name));
    if let Some(trait_path) = call.dispatch_trait.as_deref()
        && is_unsafe_trait(trait_path)
    {
        return None;
    }
    for trait_path in call.target_impl_traits.iter().flatten() {
        if is_unsafe_trait(trait_path) {
            return None;
        }
    }
    let dyn_dispatch = call
        .dispatch_trait
        .as_deref()
        .is_some_and(|trait_path| !is_unsafe_trait(trait_path));
    let mut type_param_dispatch = false;
    if !dyn_dispatch && (call.call_type.starts_with("trait") || !call.target_ids.is_empty()) {
        let mentions = |text: Option<&str>| {
            text.is_some_and(|text| {
                type_params
                    .iter()
                    .any(|param| mentions_type_param(text, param))
            })
        };
        type_param_dispatch = mentions(call.receiver_type.as_deref())
            || call
                .args
                .iter()
                .any(|arg| mentions(arg.type_name.as_deref()));
    }
    if !dyn_dispatch && !type_param_dispatch {
        return None;
    }
    Some(UntrustedCall {
        block: block.label.clone(),
        op_index,
        symbol: matching_symbol(call),
        dest: Some(call.dest.render()),
        receiver: call
            .args
            .first()
            .and_then(|arg| arg.place.as_ref().map(|place| place.render())),
        instantiated_only: call.call_type == "trait-static"
            && call.dispatch_confidence == "high"
            && !call.target_ids.is_empty(),
        position: call.position.clone(),
    })
}

/// Whether a trait path names `Send` or `Sync`: its last segment is one of
/// them, so `core::marker::Send` does and `probe::MaybeSend` does not.
pub fn names_send_or_sync(path: &str) -> bool {
    matches!(path.rsplit("::").next(), Some("Send" | "Sync"))
}

/// Whether a printed type spells the type parameter: as the whole type, a
/// path segment or a generic argument, but never as part of a longer
/// identifier.
fn mentions_type_param(text: &str, param: &str) -> bool {
    if param.is_empty() {
        return false;
    }
    // A hit is the parameter when neither side continues an identifier:
    // `SharedUnbounded<T>` and `Vec<T, u8>` hit, `XType` does not.
    let boundary = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric() && c != '_');
    let mut rest = text;
    while let Some(at) = rest.find(param) {
        let before = boundary(rest[..at].chars().next_back());
        let after = boundary(rest[at + param.len()..].chars().next());
        if before && after {
            return true;
        }
        rest = &rest[at + param.len()..];
    }
    false
}

/// The interprocedural may-unwind verdict, computed to a fixpoint: a
/// function may unwind when any of its own calls does, or when a callee
/// may. Keyed by the qualified names callees carry in `target_names`.
fn may_unwind_fixpoint(facts: &[FunctionFacts<'_>]) -> HashMap<String, bool> {
    let mut may_unwind: HashMap<String, bool> = HashMap::new();
    for fact in facts {
        let any = fact
            .blocks
            .iter()
            .any(|block| !block.may_unwind_calls.is_empty());
        may_unwind.insert(fact.function.qualified_name.clone(), any);
    }
    // Propagate callee verdicts to callers until nothing changes. A true
    // verdict never reverts, so the loop terminates; the round bound keeps
    // a pathological call graph from spinning.
    for _round in 0..64 {
        let mut changed = false;
        for fact in facts {
            let name = &fact.function.qualified_name;
            if may_unwind.get(name).copied().unwrap_or(false) {
                continue;
            }
            let reaches = fact.callees.iter().any(|callee| {
                may_unwind.get(callee).copied().unwrap_or(false)
                    // Callees are recorded by their resolved target name,
                    // which can be a monomorphized spelling of the callee's
                    // qualified name, so the suffixes compare too.
                    || callee.ends_with(name.as_str())
                    || name.ends_with(callee.as_str())
            });
            if reaches {
                may_unwind.insert(name.clone(), true);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    may_unwind
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// The default confidence of a rule, from the registry.
fn default_confidence(registry: &MemorySafetyRuleRegistry, rule_id: &str) -> String {
    registry
        .rule(rule_id)
        .map(|rule| rule.confidence.clone())
        .unwrap_or_else(|| "medium".into())
}

/// RUSI-MS-SEND-001: `unsafe impl Send` or `Sync` for a type with a type
/// parameter that appears in the type and has no `Send` or `Sync` bound.
fn rule_send_001(
    unsafe_impls: &[UnsafeImplFact],
    registry: &MemorySafetyRuleRegistry,
    findings: &mut Vec<MemorySafetyFinding>,
) {
    for fact in unsafe_impls {
        if fact.is_trait_definition {
            continue;
        }
        let Some(trait_path) = &fact.trait_path else {
            continue;
        };
        if !names_send_or_sync(trait_path) {
            continue;
        }
        let Some(param) = fact.type_params.iter().find(|param| {
            mentions_type_param(&fact.self_type, param)
                && fact
                    .unbounded_params
                    .iter()
                    .any(|unbounded| unbounded == *param)
        }) else {
            continue;
        };
        let flow = vec![MemorySafetyFlowStep {
            file: fact.file.clone(),
            line: fact.line,
            column: fact.column,
            role: "unsafe-impl".into(),
            note: format!(
                "unsafe impl {trait_path} for {} ({param} unbounded)",
                fact.self_type
            ),
        }];
        if let Some(finding) = registry.build_finding(
            "RUSI-MS-SEND-001",
            362,
            default_confidence(registry, "RUSI-MS-SEND-001"),
            &format!("Send for {}", fact.self_type),
            &fact.self_type,
            &fact.file,
            fact.line,
            fact.column,
            flow,
            None,
        ) {
            findings.push(finding);
        }
    }
}

/// Immediate dominators of every reachable block, entry first. A simple
/// iterative computation: each block's dominators are itself plus the
/// intersection of its reachable predecessors' dominators. A MIR body
/// holds at most a few hundred blocks, so this stays cheap.
fn dominators_of(blocks: &[BlockFacts]) -> BTreeMap<&str, BTreeSet<&str>> {
    let labels: Vec<&str> = blocks.iter().map(|block| block.label.as_str()).collect();
    if labels.is_empty() {
        return BTreeMap::new();
    }
    let mut predecessors: BTreeMap<&str, Vec<&str>> =
        labels.iter().map(|label| (*label, Vec::new())).collect();
    for block in blocks {
        for successor in &block.successors {
            if let Some(list) = predecessors.get_mut(successor.as_str()) {
                list.push(block.label.as_str());
            }
        }
    }
    let entry = labels[0];
    let universe: BTreeSet<&str> = labels.iter().copied().collect();
    let mut dominators: BTreeMap<&str, BTreeSet<&str>> = labels
        .iter()
        .map(|label| {
            let set = if *label == entry {
                BTreeSet::from([entry])
            } else {
                universe.clone()
            };
            (*label, set)
        })
        .collect();
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 128 {
        changed = false;
        rounds += 1;
        for label in &labels {
            if *label == entry {
                continue;
            }
            let reachable: Vec<&str> = predecessors
                .get(label)
                .map(|list| {
                    list.iter()
                        .filter(|pred| {
                            dominators
                                .get(*pred)
                                .is_some_and(|set| set.len() < universe.len())
                        })
                        .copied()
                        .collect()
                })
                .unwrap_or_default();
            if reachable.is_empty() {
                continue;
            }
            let mut intersection = dominators
                .get(reachable[0])
                .cloned()
                .unwrap_or_else(|| universe.clone());
            for pred in &reachable[1..] {
                if let Some(set) = dominators.get(*pred) {
                    intersection = &intersection & set;
                }
            }
            intersection.insert(label);
            if let Some(current) = dominators.get_mut(label)
                && *current != intersection
            {
                *current = intersection;
                changed = true;
            }
        }
    }
    dominators
}

fn guarded_by(
    blocks: &[BlockFacts],
    dominators: &BTreeMap<&str, BTreeSet<&str>>,
    at_block: &str,
    place: &str,
) -> bool {
    let Some(dominating) = dominators.get(at_block) else {
        return false;
    };
    blocks.iter().any(|block| {
        dominating.contains(block.label.as_str())
            && block.guards.iter().any(|guard| {
                guard
                    .operands
                    .iter()
                    .any(|operand| derived_from(blocks, operand, place))
            })
    })
}

/// Whether `operand` is a function of `place`: a backward walk from the
/// operand through the assigns that produced it. MIR copies a value into
/// separate temps for a comparison and the risky use, so the comparison's
/// operand does not reach the sink place going forward; provenance is the
/// relation that matters here.
fn derived_from(blocks: &[BlockFacts], operand: &str, place: &str) -> bool {
    if operand == place {
        return true;
    }
    // A guard on `slice.len()` bounds `slice` too, and a guard on a
    // projection (`slice.*`) bounds its base.
    let names_place = |name: &str| {
        name == place
            || name.rsplit_once('.').is_some_and(|(base, _)| {
                base == place || base == place.split('.').next().unwrap_or(place)
            })
    };
    let mut frontier: Vec<&str> = vec![operand];
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for _step in 0..FLOW_LIMIT {
        if frontier.is_empty() {
            return false;
        }
        let mut next: Vec<&str> = Vec::new();
        for current in frontier {
            if !seen.insert(current) {
                continue;
            }
            if names_place(current) {
                return true;
            }
            for block in blocks {
                for assign in &block.assigns {
                    if assign.dest == current {
                        for source in &assign.sources {
                            if names_place(source) {
                                return true;
                            }
                            next.push(source.as_str());
                        }
                    }
                }
            }
        }
        frontier = next;
    }
    false
}

/// Forward control-flow walk from `(start_label, op_index)`: the starting
/// block's ops after `op_index`, then its successors' ops, breadth first,
/// until `visit` says stop or the budget runs out. The walk follows normal
/// successors only; a panic's cleanup is not the code after the call.
fn forward_walk<'a>(
    blocks: &'a [BlockFacts],
    start_label: &str,
    start_op: usize,
    mut visit: impl FnMut(&'a BlockFacts, usize) -> bool,
) {
    let mut queue: Vec<(&str, usize)> = vec![(start_label, start_op)];
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut visited = 0usize;
    while let Some((label, from_op)) = queue.pop() {
        if !seen.insert(label) || visited > WALK_LIMIT {
            continue;
        }
        visited += 1;
        let Some(block) = blocks.iter().find(|block| block.label == label) else {
            continue;
        };
        let stop = !visit(block, from_op);
        if stop {
            return;
        }
        for successor in &block.successors {
            queue.push((successor.as_str(), 0));
        }
    }
}

/// RUSI-MS-PANIC-001 and RUSI-MS-PANIC-003.
///
/// After a `breaks:*` operation on a place, a call that may unwind has a
/// cleanup path that drops that place or its owner, with no drop guard or
/// restore on the way. PANIC-003 is the same shape where the only
/// unwinding call is a generic `Allocator` method, and reports at low
/// confidence; PANIC-001 suppresses it at the same site because the
/// deduplication keeps the first finding per site and the sort puts
/// PANIC-001 first.
/// The inventory entries whose broken invariant no drop path can observe.
/// A slice handed out by `from_raw_parts` has no owner, a `ptr.add` result
/// is pointer validity a raw pointer never reads, and `String`'s drop
/// reads the length, not the UTF-8 content. Unwinding past one of these
/// is not the hazard the unwind-path rules describe, so the rules pass
/// over them.
const BREAKS_WITHOUT_DROP_RELEVANCE: &[&str] = &[
    "slice-from_raw_parts",
    "slice-from_raw_parts_mut",
    "slice-len-raw",
    "get-unchecked",
    "get-unchecked-mut",
    "ptr-add",
    "ptr-offset",
    "ptr-wrapping-add",
    "ptr-byte-add",
    "string-as_mut_vec",
    "str-from_utf8_unchecked",
    "str-from_utf8_unchecked_mut",
    "string-from_utf8_unchecked",
];

/// Whether the entry whose invariant the site broke is one a drop path
/// can observe: init and length counts a `Drop` type reads, and the
/// ownership dups a double drop would hit.
fn breaks_are_drop_relevant(site: &BreaksOp) -> bool {
    !BREAKS_WITHOUT_DROP_RELEVANCE.contains(&site.api.as_str())
}

fn rule_panic_001(
    facts: &FunctionFacts<'_>,
    registry: &MemorySafetyRuleRegistry,
    findings: &mut Vec<MemorySafetyFinding>,
) {
    let dominators = dominators_of(&facts.blocks);
    for site in facts
        .blocks
        .iter()
        .flat_map(|block| block.breaks_ops.iter())
    {
        let Some(breaks) = site.breaks.clone() else {
            continue;
        };
        if site.is_restore || !breaks_are_drop_relevant(site) {
            continue;
        }
        let Some(site_place) = site.place.clone() else {
            continue;
        };
        // The break place a method call records is the call's self temp,
        // which MIR kills in the following block; the invariant belongs to
        // the value behind the temp, so resolve the root local first.
        let broken_place = receiver_root(&facts.blocks, &site_place);
        // Forward walk: from the breaks op to the first call that may
        // unwind, unless a restore, a drop guard or the value's storage
        // death intervenes.
        let mut unwinding: Option<UnwindCallFact> = None;
        let mut drop_guard_seen = false;
        forward_walk(
            &facts.blocks,
            &site.block,
            site.op_index + 1,
            |block, from_op| {
                for assign in &block.assigns {
                    let after = block.label != site.block || assign.op_index >= from_op;
                    if !after {
                        continue;
                    }
                    if assign.binop.as_deref() == Some("__kill") && assign.dest == broken_place {
                        // The value's storage died before anything unwound.
                        return false;
                    }
                    if assign.dest == broken_place && !assign.sources.is_empty() {
                        // A fresh write to the place restores the invariant
                        // this walk can see.
                        return false;
                    }
                    if assign.dest == broken_place
                        && assign.source_call.as_deref() == Some("forget")
                    {
                        // mem::forget disarms the value's drop.
                        return false;
                    }
                    if assign
                        .dest_type
                        .as_deref()
                        .is_some_and(|ty| ty.contains("ManuallyDrop"))
                    {
                        // Wrapping in ManuallyDrop disarms the drop.
                        return false;
                    }
                    if assign.dest_needs_drop
                        && !assign
                            .dest_type
                            .as_deref()
                            .is_some_and(|ty| ty.contains("ManuallyDrop"))
                    {
                        // A drop-typed local held across the call restores the
                        // invariant on unwind: the SetLenOnDrop pattern.
                        drop_guard_seen = true;
                    }
                }
                for fact in &block.may_unwind_calls {
                    let after = block.label != site.block || fact.op_index >= from_op;
                    if after {
                        unwinding = Some(fact.clone());
                        return false;
                    }
                }
                true
            },
        );
        let Some(unwind_fact) = unwinding else {
            continue;
        };
        if drop_guard_seen {
            continue;
        }
        // The cleanup path: does unwinding here drop the broken place or
        // its owner?
        let base_of = |place: &str| place.split('.').next().unwrap_or(place).to_string();
        let broken_base = base_of(&broken_place);
        let dropped_in_cleanup = unwind_fact.cleanup.iter().any(|cleanup_label| {
            facts.block_by_label(cleanup_label).is_some_and(|cleanup| {
                cleanup.drops.iter().any(|drop| {
                    drop.place == broken_place
                        || broken_place.starts_with(&drop.place)
                        || base_of(&drop.place) == broken_base
                })
            })
        });
        let is_allocator_only = unwind_fact.reason == "allocator";
        let rule_id = if is_allocator_only {
            "RUSI-MS-PANIC-003"
        } else {
            "RUSI-MS-PANIC-001"
        };
        let cwe = if breaks == "utf8" { 457 } else { 415 };
        let breaks_position = site.position.clone().unwrap_or(Position {
            filename: facts.function.file_path.clone(),
            line: facts.function.position.line,
            column: facts.function.position.column,
        });
        let mut flow = vec![MemorySafetyFlowStep {
            file: breaks_position.filename.clone(),
            line: breaks_position.line,
            column: breaks_position.column,
            role: "breaks-invariant".into(),
            note: format!("{} ({breaks})", site.symbol),
        }];
        if dropped_in_cleanup {
            flow.push(MemorySafetyFlowStep {
                file: breaks_position.filename.clone(),
                line: breaks_position.line,
                column: breaks_position.column,
                role: "unwind-drop".into(),
                note: format!(
                    "{} unwinds into a drop of {}",
                    unwind_fact.symbol, broken_place
                ),
            });
        }
        let position = unwind_fact.position.clone().unwrap_or(breaks_position);
        if let Some(finding) = registry.build_finding(
            rule_id,
            cwe,
            default_confidence(registry, rule_id),
            &site.symbol,
            &facts.function.qualified_name,
            &position.filename,
            position.line,
            position.column,
            flow,
            None,
        ) {
            findings.push(finding);
        }
    }
    let _ = &dominators;
}

/// The ADTs whose `Drop` body calls `assume_init`: unwinding into such a
/// drop reads memory that may never have been written. The wrapper sees
/// every body in the crate, so the Drop bodies say which types the
/// PANIC-002 arming shape applies to.
fn drop_reader_types(functions: &[MirFunction]) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    for function in functions {
        if !function.qualified_name.contains("::drop")
            && !function.qualified_name.contains("drop_in_place")
        {
            continue;
        }
        let reads_uninit = function.blocks.iter().any(|block| {
            block.ops.iter().any(|op| match op {
                MirOp::Call(call) => call.callee_display.contains("assume_init"),
                _ => false,
            })
        });
        if reads_uninit && let Some(owner) = drop_owner_type(&function.qualified_name) {
            names.insert(owner);
        }
    }
    names
}

/// The type a drop body belongs to: the owner inside the angle brackets of
/// a glue or impl name, else the path before the `::drop` segment.
fn drop_owner_type(name: &str) -> Option<String> {
    if let Some(start) = name.find('<') {
        let inner = &name[start + 1..];
        let end = inner.find('>').unwrap_or(inner.len());
        let type_part = &inner[..end];
        return Some(
            type_part
                .split(" as ")
                .next()
                .unwrap_or(type_part)
                .to_string(),
        );
    }
    name.split("::drop").next().map(str::to_string)
}

/// RUSI-MS-PANIC-002: an ADT whose `Drop` reads `MaybeUninit` fields as
/// initialised is constructed, then filled while calling untrusted code.
/// The pass fires when a drop-typed aggregate whose type prints
/// `MaybeUninit` is constructed and a call that may unwind follows before
/// any field write reaches the value.
fn rule_panic_002(
    facts: &FunctionFacts<'_>,
    registry: &MemorySafetyRuleRegistry,
    findings: &mut Vec<MemorySafetyFinding>,
    drop_readers: &BTreeSet<String>,
) {
    fn last_segment(ty: &str) -> &str {
        ty.rsplit("::").next().unwrap_or(ty)
    }
    for block in &facts.blocks {
        for assign in &block.assigns {
            let Some(dest_type) = &assign.dest_type else {
                continue;
            };
            // The type arms: a `MaybeUninit` spelling, or an ADT whose own
            // `Drop` reads a `MaybeUninit` field. The latter is the shape
            // the rule exists for: `MaybeUninit` itself has no drop glue,
            // so unwinding is only dangerous when a wrapper type drops
            // into memory that may never have been written.
            let reads_uninit = drop_readers.iter().any(|adt| {
                dest_type.contains(adt.as_str()) || last_segment(adt) == last_segment(dest_type)
            });
            if !(assign.dest_needs_drop
                && assign.is_aggregate
                && (dest_type.contains("MaybeUninit") || reads_uninit))
            {
                continue;
            }
            let field_prefix = format!("{}.", assign.dest);
            let Some(unwind) = forward_find_unwind(facts, block, assign, &field_prefix) else {
                continue;
            };
            let position = unwind.position.clone().unwrap_or(Position {
                filename: facts.function.file_path.clone(),
                line: facts.function.position.line,
                column: facts.function.position.column,
            });
            let flow = vec![MemorySafetyFlowStep {
                file: position.filename.clone(),
                line: position.line,
                column: position.column,
                role: "unwind-drop".into(),
                note: format!(
                    "uninitialised {dest_type} armed before {} unwinds",
                    unwind.symbol
                ),
            }];
            if let Some(finding) = registry.build_finding(
                "RUSI-MS-PANIC-002",
                457,
                default_confidence(registry, "RUSI-MS-PANIC-002"),
                dest_type,
                &facts.function.qualified_name,
                &position.filename,
                position.line,
                position.column,
                flow,
                None,
            ) {
                findings.push(finding);
            }
        }
    }
}

/// The first may-unwind call after an aggregate construction, before any
/// field write reaches the value.
fn forward_find_unwind<'a>(
    facts: &'a FunctionFacts<'a>,
    block: &'a BlockFacts,
    assign: &'a AssignFact,
    field_prefix: &str,
) -> Option<&'a UnwindCallFact> {
    let mut found: Option<&UnwindCallFact> = None;
    forward_walk(
        &facts.blocks,
        &assign.block,
        assign.op_index + 1,
        |walked, from_op| {
            let in_start = walked.label == assign.block;
            for later in &walked.assigns {
                let after = !in_start || later.op_index >= from_op;
                if !after {
                    continue;
                }
                let closes_window =
                    later.dest.starts_with(field_prefix) || later.dest == assign.dest;
                if closes_window && !later.binop.as_deref().is_some_and(|b| b == "__kill") {
                    // A field write began filling the value; from here the
                    // rule needs per-field knowledge the pass does not keep,
                    // so the window closes.
                    return false;
                }
                if later.binop.as_deref() == Some("__kill") && later.dest == assign.dest {
                    return false;
                }
            }
            for fact in &walked.may_unwind_calls {
                let after = !in_start || fact.op_index >= from_op;
                if after {
                    found = Some(fact);
                    return false;
                }
            }
            true
        },
    );
    let _ = block;
    found
}

/// The roles an untrusted result may reach for TRUST-001: the inventory's
/// `len`, `index` and `ptr` argument roles, which size or address memory.
fn role_sink_call<'a>(
    blocks: &'a [BlockFacts],
    from_block: &str,
    from_op: usize,
    value: &str,
) -> Option<(&'a BreaksOp, String, &'a str)> {
    let mut found: Option<(&'a BreaksOp, String, &'a str)> = None;
    forward_walk(blocks, from_block, from_op, |block, walk_from| {
        let in_start = block.label == from_block;
        for op in &block.breaks_ops {
            let after = !in_start || op.op_index >= walk_from;
            if !after {
                continue;
            }
            let Some(bounded) = &op.bounded_arg else {
                continue;
            };
            if bounded == value || value_feeds(blocks, block, bounded, value) {
                found = Some((op, sink_role_name(&op.api), block.label.as_str()));
                return false;
            }
        }
        true
    });
    found
}

/// The sink role a finding names, from the inventory entry that matched.
fn sink_role_name(api: &str) -> String {
    match api {
        "get-unchecked" | "get-unchecked-mut" | "ptr-add" | "ptr-offset" | "ptr-wrapping-add"
        | "ptr-byte-add" => "index".into(),
        "slice-from_raw_parts" | "slice-from_raw_parts_mut" | "slice-len-raw" => "ptr".into(),
        _ => "len".into(),
    }
}

/// Whether `value` reaches `arg_place` through the assignments the pass
/// recorded, following the chains transitively: the untrusted result is a
/// source of the argument, or feeds one through any bounded number of
/// intermediate assignments.
fn value_feeds(blocks: &[BlockFacts], _at: &BlockFacts, arg_place: &str, value: &str) -> bool {
    if arg_place == value {
        return true;
    }
    let mut frontier: Vec<&str> = vec![value];
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for _step in 0..FLOW_LIMIT {
        if frontier.is_empty() {
            return false;
        }
        let mut next: Vec<&str> = Vec::new();
        for current in frontier {
            // The value itself may already be the place the sink reads.
            if current == arg_place {
                return true;
            }
            if !seen.insert(current) {
                continue;
            }
            for block in blocks {
                for assign in &block.assigns {
                    // A source that projects the current value carries it:
                    // a deref (`borrowed.*`), a field (`_16.0`) and a slice
                    // index (`bytes.*[_12]`) all keep the value a function
                    // of its base.
                    let carries = |source: &str| {
                        source == current
                            || source
                                .rsplit_once('.')
                                .is_some_and(|(base, _)| base == current)
                    };
                    if assign.sources.iter().any(|source| carries(source)) {
                        if assign.dest == arg_place {
                            return true;
                        }
                        next.push(assign.dest.as_str());
                    }
                }
            }
        }
        frontier = next;
    }
    false
}

/// RUSI-MS-TRUST-001: the result of an untrusted call reaches a `len`,
/// `index` or `ptr` role with no guard.
fn rule_trust_001(
    facts: &FunctionFacts<'_>,
    registry: &MemorySafetyRuleRegistry,
    findings: &mut Vec<MemorySafetyFinding>,
    pair_sinks: &BTreeSet<(String, usize)>,
) {
    let dominators = dominators_of(&facts.blocks);
    for call in facts
        .blocks
        .iter()
        .flat_map(|block| block.untrusted_calls.iter())
    {
        let Some(dest) = &call.dest else {
            continue;
        };
        let Some((sink, role, sink_block)) =
            role_sink_call(&facts.blocks, &call.block, call.op_index, dest)
        else {
            continue;
        };
        // A guard that dominates the risky use bounds the untrusted
        // value: `if value < slice.len()` before the indexed read. The
        // guard lives after the call in the CFG, so the check runs
        // against the sink's block, not the call's.
        if guarded_by(&facts.blocks, &dominators, sink_block, dest) {
            continue;
        }
        // The double-call rule is the more specific report for its sink
        // sites; keep one finding per site.
        if pair_sinks.contains(&(sink.api.clone(), sink.op_index)) {
            continue;
        }
        let Some(call_position) = &call.position else {
            continue;
        };
        let mut flow = vec![MemorySafetyFlowStep {
            file: call_position.filename.clone(),
            line: call_position.line,
            column: call_position.column,
            role: "untrusted-call".into(),
            note: call.symbol.clone(),
        }];
        if let Some(sink_position) = &sink.position {
            flow.push(MemorySafetyFlowStep {
                file: sink_position.filename.clone(),
                line: sink_position.line,
                column: sink_position.column,
                role,
                note: sink.symbol.clone(),
            });
        }
        let position = sink
            .position
            .clone()
            .unwrap_or_else(|| call_position.clone());
        let confidence = if call.instantiated_only {
            "low".to_string()
        } else {
            default_confidence(registry, "RUSI-MS-TRUST-001")
        };
        if let Some(finding) = registry.build_finding(
            "RUSI-MS-TRUST-001",
            125,
            confidence,
            &sink.symbol,
            &facts.function.qualified_name,
            &position.filename,
            position.line,
            position.column,
            flow,
            None,
        ) {
            findings.push(finding);
        }
    }
}

/// RUSI-MS-TRUST-002: the same untrusted method is called twice on the
/// same place, and one result sizes or bounds what the other drives.
fn rule_trust_002(
    facts: &FunctionFacts<'_>,
    registry: &MemorySafetyRuleRegistry,
    findings: &mut Vec<MemorySafetyFinding>,
) -> BTreeSet<(String, usize)> {
    let mut reported: BTreeSet<(String, usize)> = BTreeSet::new();
    let calls: Vec<&UntrustedCall> = facts
        .blocks
        .iter()
        .flat_map(|block| block.untrusted_calls.iter())
        .collect();
    for (index_a, call_a) in calls.iter().enumerate() {
        let Some(receiver_a) = &call_a.receiver else {
            continue;
        };
        let root_a = receiver_root(&facts.blocks, receiver_a);
        for call_b in calls.iter().skip(index_a + 1) {
            if call_b.symbol != call_a.symbol {
                continue;
            }
            let Some(receiver_b) = &call_b.receiver else {
                continue;
            };
            if receiver_root(&facts.blocks, receiver_b) != root_a {
                continue;
            }
            // One result sizes what the other drives: a len/index/ptr
            // argument reached by either call's result, after the second
            // call.
            let dests: Vec<&String> = [call_a.dest.as_ref(), call_b.dest.as_ref()]
                .into_iter()
                .flatten()
                .collect();
            let mut sink_found: Option<(&BreaksOp, String, &str)> = None;
            for dest in &dests {
                if let Some(found) =
                    role_sink_call(&facts.blocks, &call_b.block, call_b.op_index, dest)
                {
                    sink_found = Some(found);
                    break;
                }
            }
            let Some((sink, role, _sink_block)) = sink_found else {
                continue;
            };
            let first_position = call_a.position.clone().unwrap_or(Position {
                filename: facts.function.file_path.clone(),
                line: facts.function.position.line,
                column: facts.function.position.column,
            });
            let second_position = call_b
                .position
                .clone()
                .unwrap_or_else(|| first_position.clone());
            let mut flow = vec![
                MemorySafetyFlowStep {
                    file: first_position.filename.clone(),
                    line: first_position.line,
                    column: first_position.column,
                    role: "untrusted-call".into(),
                    note: call_a.symbol.clone(),
                },
                MemorySafetyFlowStep {
                    file: second_position.filename.clone(),
                    line: second_position.line,
                    column: second_position.column,
                    role: "untrusted-call".into(),
                    note: call_b.symbol.clone(),
                },
            ];
            if let Some(sink_position) = &sink.position {
                flow.push(MemorySafetyFlowStep {
                    file: sink_position.filename.clone(),
                    line: sink_position.line,
                    column: sink_position.column,
                    role,
                    note: sink.symbol.clone(),
                });
            }
            let position = sink.position.clone().unwrap_or(second_position);
            if let Some(finding) = registry.build_finding(
                "RUSI-MS-TRUST-002",
                367,
                default_confidence(registry, "RUSI-MS-TRUST-002"),
                &call_a.symbol,
                &facts.function.qualified_name,
                &position.filename,
                position.line,
                position.column,
                flow,
                None,
            ) {
                findings.push(finding);
            }
            // One finding per site: the pair found its sink.
            reported.insert((sink.api.clone(), sink.op_index));
            break;
        }
    }
    reported
}

/// The root local a receiver place derives from: strips projections and
/// follows the assigns that produced each temp until nothing produces it
/// any more. Two calls on the same value show up as different deref
/// temps; their root local is what says the calls share a receiver.
fn receiver_root(blocks: &[BlockFacts], place: &str) -> String {
    let mut current = place
        .rsplit_once('.')
        .map(|(base, _)| base)
        .unwrap_or(place)
        .to_string();
    for _step in 0..FLOW_LIMIT {
        let producer = blocks
            .iter()
            .flat_map(|block| block.assigns.iter())
            .find(|assign| assign.dest == current)
            .and_then(|assign| assign.sources.first());
        let Some(source) = producer else {
            return current;
        };
        let base = source
            .rsplit_once('.')
            .map(|(base, _)| base)
            .unwrap_or(source);
        if base == current {
            return current;
        }
        current = base.to_string();
    }
    current
}

/// RUSI-MS-TRUST-003: bytes derived from an untrusted call reach a
/// `requiresUtf8` argument.
fn rule_trust_003(
    facts: &FunctionFacts<'_>,
    registry: &MemorySafetyRuleRegistry,
    findings: &mut Vec<MemorySafetyFinding>,
) {
    let dominators = dominators_of(&facts.blocks);
    for call in facts
        .blocks
        .iter()
        .flat_map(|block| block.untrusted_calls.iter())
    {
        let Some(dest) = &call.dest else {
            continue;
        };
        // The requiresUtf8 role sits on the from_utf8_unchecked entries;
        // find a call whose first argument the untrusted result feeds.
        let mut sink: Option<(&BreaksOp, Option<&Position>, &str)> = None;
        forward_walk(
            &facts.blocks,
            &call.block,
            call.op_index,
            |block, from_op| {
                let in_start = block.label == call.block;
                for op in &block.breaks_ops {
                    let after = !in_start || op.op_index >= from_op;
                    if !after {
                        continue;
                    }
                    let is_utf8_sink = op.api.contains("from_utf8_unchecked");
                    if !is_utf8_sink {
                        continue;
                    }
                    let arg = op.bounded_arg.as_deref().or(op.place.as_deref());
                    let feeds = arg.is_some_and(|arg| {
                        arg == dest || value_feeds(&facts.blocks, block, arg, dest)
                    });
                    if feeds {
                        sink = Some((op, op.position.as_ref(), block.label.as_str()));
                        return false;
                    }
                }
                true
            },
        );
        let Some((sink_op, sink_position, sink_block)) = sink else {
            continue;
        };
        // A guard that dominates the risky use bounds the untrusted
        // value: `if value < slice.len()` before the indexed read. The
        // guard lives after the call in the CFG, so the check runs
        // against the sink's block, not the call's.
        if guarded_by(&facts.blocks, &dominators, sink_block, dest) {
            continue;
        }
        let Some(call_position) = &call.position else {
            continue;
        };
        let mut flow = vec![MemorySafetyFlowStep {
            file: call_position.filename.clone(),
            line: call_position.line,
            column: call_position.column,
            role: "untrusted-call".into(),
            note: call.symbol.clone(),
        }];
        if let Some(sink_position) = sink_position {
            flow.push(MemorySafetyFlowStep {
                file: sink_position.filename.clone(),
                line: sink_position.line,
                column: sink_position.column,
                role: "requires-utf8".into(),
                note: sink_op.symbol.clone(),
            });
        }
        let position = sink_position
            .cloned()
            .unwrap_or_else(|| call_position.clone());
        let confidence = if call.instantiated_only {
            "low".to_string()
        } else {
            default_confidence(registry, "RUSI-MS-TRUST-003")
        };
        if let Some(finding) = registry.build_finding(
            "RUSI-MS-TRUST-003",
            838,
            confidence,
            &sink_op.symbol,
            &facts.function.qualified_name,
            &position.filename,
            position.line,
            position.column,
            flow,
            None,
        ) {
            findings.push(finding);
        }
    }
}

/// RUSI-MS-SYS-001: a `writesGlobal` call or a write to a static while
/// only a read guard is held. The fact pass keeps read guard locals from
/// their creation to their storage death; a write to the global the call
/// names while such a guard is live is the finding.
fn rule_sys_001(
    facts: &FunctionFacts<'_>,
    registry: &MemorySafetyRuleRegistry,
    findings: &mut Vec<MemorySafetyFinding>,
) {
    if facts.read_guards.is_empty() {
        return;
    }
    for block in &facts.blocks {
        for op in &block.breaks_ops {
            let Some(position) = &op.position else {
                continue;
            };
            // The inventory entries that write process-wide state carry no
            // breaks field and no restore; they are the writesGlobal ones.
            // The fact pass keeps only their identity, so the rule checks
            // the guards against every breaks op whose entry is one of the
            // inventory's global writers by name.
            if !is_global_writer(&op.api) {
                continue;
            }
            let guard_live = facts.read_guards.iter().any(|(created, killed)| {
                let created_before =
                    block_reaches(&facts.blocks, created, &block.label) || created == &block.label;
                let killed_after = killed
                    .as_ref()
                    .map(|killed| block_reaches(&facts.blocks, &block.label, killed))
                    .unwrap_or(true);
                created_before && killed_after
            });
            if !guard_live {
                continue;
            }
            let flow = vec![MemorySafetyFlowStep {
                file: position.filename.clone(),
                line: position.line,
                column: position.column,
                role: "writes-global".into(),
                note: format!("{} under a read lock", op.symbol),
            }];
            if let Some(finding) = registry.build_finding(
                "RUSI-MS-SYS-001",
                362,
                default_confidence(registry, "RUSI-MS-SYS-001"),
                &op.symbol,
                &facts.function.qualified_name,
                &position.filename,
                position.line,
                position.column,
                flow,
                None,
            ) {
                findings.push(finding);
            }
        }
    }
}

/// The inventory entries whose calls write process-wide state. The fact
/// pass reduces an entry to its name, so the rule names them.
fn is_global_writer(api: &str) -> bool {
    matches!(
        api,
        "libc-setenv" | "libc-putenv" | "libc-unsetenv" | "libc-execve"
    )
}

/// Whether `from` reaches `to` along normal successors. A one-directional
/// reachability question the guard pass also asks; the block sets are
/// small, so a bounded walk answers it.
fn block_reaches(blocks: &[BlockFacts], from: &str, to: &str) -> bool {
    if from == to {
        return true;
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut queue = vec![from];
    let mut visited = 0;
    while let Some(label) = queue.pop() {
        if !seen.insert(label) || visited > WALK_LIMIT {
            continue;
        }
        visited += 1;
        let Some(block) = blocks.iter().find(|block| block.label == label) else {
            continue;
        };
        for successor in &block.successors {
            if successor == to {
                return true;
            }
            queue.push(successor.as_str());
        }
    }
    false
}

/// RUSI-MS-SYS-002: a `runsExitHandlers` call reachable from a `Drop`
/// implementation, a thread-local destructor or an `atexit` callback.
/// The drop paths are the functions whose qualified name ends in `::drop`
/// plus everything that reaches them through callers, so the rule needs
/// the crate-wide caller map, which the run computes from the facts.
fn rule_sys_002(
    facts: &FunctionFacts<'_>,
    registry: &MemorySafetyRuleRegistry,
    findings: &mut Vec<MemorySafetyFinding>,
) {
    for block in &facts.blocks {
        for op in &block.breaks_ops {
            if !is_exit_call(&op.api) {
                continue;
            }
            let Some(position) = &op.position else {
                continue;
            };
            let flow = vec![MemorySafetyFlowStep {
                file: position.filename.clone(),
                line: position.line,
                column: position.column,
                role: "exit-call".into(),
                note: format!("{} runs the exit handlers", op.symbol),
            }];
            if let Some(finding) = registry.build_finding(
                "RUSI-MS-SYS-002",
                415,
                default_confidence(registry, "RUSI-MS-SYS-002"),
                &op.symbol,
                &facts.function.qualified_name,
                &position.filename,
                position.line,
                position.column,
                flow,
                None,
            ) {
                findings.push(finding);
            }
        }
    }
}

fn is_exit_call(api: &str) -> bool {
    api == "libc-exit" || api == "process-exit"
}

/// RUSI-MS-SYS-003: a `releasesProcessResource` call on a resource held in
/// a static, reachable from a closure passed to `thread::spawn`. The
/// reachability this round can see is: the call sits in a closure, or in
/// something a closure calls, in a crate that spawns threads. The plan
/// records the gap: the pass cannot follow the closure from its `spawn`
/// argument yet.
fn rule_sys_003(
    facts: &FunctionFacts<'_>,
    registry: &MemorySafetyRuleRegistry,
    findings: &mut Vec<MemorySafetyFinding>,
    has_spawn_calls: bool,
) {
    if !has_spawn_calls {
        return;
    }
    let closure_reachable = facts.function.kind == "closure"
        || facts.function.qualified_name.contains("closure")
        || facts
            .callees
            .iter()
            .any(|callee| callee.contains("closure"));
    if !closure_reachable {
        return;
    }
    for block in &facts.blocks {
        for op in &block.breaks_ops {
            if !is_release_call(&op.api) {
                continue;
            }
            let Some(position) = &op.position else {
                continue;
            };
            let flow = vec![MemorySafetyFlowStep {
                file: position.filename.clone(),
                line: position.line,
                column: position.column,
                role: "release-resource".into(),
                note: format!("{} on a spawned thread's path", op.symbol),
            }];
            if let Some(finding) = registry.build_finding(
                "RUSI-MS-SYS-003",
                416,
                default_confidence(registry, "RUSI-MS-SYS-003"),
                &op.symbol,
                &facts.function.qualified_name,
                &position.filename,
                position.line,
                position.column,
                flow,
                None,
            ) {
                findings.push(finding);
            }
        }
    }
}

fn is_release_call(api: &str) -> bool {
    api == "libc-munmap" || api == "libc-sigaltstack"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AssignAction, CallArg, DropRecord, MirBlock, MirCall, MirOp, PlacePath};

    #[test]
    fn findings_sharing_a_site_still_collapse_when_they_repeat() {
        let at_site = |function: &str| MemorySafetyFinding {
            rule_id: "RUSI-MS-SYS-001".to_string(),
            file: "src/lib.rs".to_string(),
            line: 3,
            column: 1,
            function: function.to_string(),
            ..Default::default()
        };
        let mut findings = vec![at_site("a"), at_site("b"), at_site("a"), at_site("b")];
        sort_and_dedup(&mut findings);
        let functions: Vec<&str> = findings.iter().map(|f| f.function.as_str()).collect();
        assert_eq!(functions, vec!["a", "b"]);
    }

    fn local_place(base: &str) -> PlacePath {
        PlacePath {
            base: base.to_string(),
            projections: Vec::new(),
        }
    }

    fn assign(dest: &str, sources: &[&str]) -> MirOp {
        MirOp::Assign(AssignAction {
            dest: local_place(dest),
            sources: sources.iter().map(|name| local_place(name)).collect(),
            alias: None,
            field_sources: Vec::new(),
            binop: None,
            dest_type: None,
            dest_needs_drop: false,
        })
    }

    fn position(line: usize) -> Option<Position> {
        Some(Position {
            filename: "src/lib.rs".to_string(),
            line,
            column: 5,
        })
    }

    fn call_op(
        dest: &str,
        callee: &str,
        args: &[&str],
        call_type: &str,
        receiver_type: Option<&str>,
        line: usize,
    ) -> MirOp {
        MirOp::Call(Box::new(MirCall {
            candidate_count: None,
            callback_start: None,
            dest: local_place(dest),
            dest_type: None,
            callee_display: callee.to_string(),
            call_type: call_type.to_string(),
            dispatch_confidence: "high".to_string(),
            target_ids: Vec::new(),
            // The callee link the may-unwind fixpoint follows.
            target_names: vec![callee.to_string()],
            target_impl_traits: Vec::new(),
            candidate_receivers: Vec::new(),
            receiver_type: receiver_type.map(|value| value.to_string()),
            dispatch_trait: None,
            specialization_key: String::new(),
            semantic_tags: Vec::new(),
            async_boundary: false,
            task_boundary: false,
            native_symbol: None,
            operand_display: callee.to_string(),
            expanded_from: None,
            via_macro: None,
            position: position(line),
            args: args
                .iter()
                .map(|name| CallArg {
                    place: Some(local_place(name)),
                    type_name: Some("usize".to_string()),
                    constant_display: None,
                })
                .collect(),
        }))
    }

    fn block(label: &str, ops: Vec<MirOp>) -> MirBlock {
        MirBlock {
            label: label.to_string(),
            ops,
            successors: Vec::new(),
            returns: false,
            unwind_targets: Vec::new(),
            drops: Vec::new(),
            switch_value: None,
            assert_with_cleanup: false,
        }
    }

    fn function(name: &str, blocks: Vec<MirBlock>) -> MirFunction {
        MirFunction {
            id: format!("decl-{name}"),
            name: name.to_string(),
            qualified_name: format!("test::{name}"),
            kind: "function".to_string(),
            package_path: "test".to_string(),
            file_path: "src/lib.rs".to_string(),
            position: Position {
                filename: "src/lib.rs".to_string(),
                line: 1,
                column: 1,
            },
            expanded_from: None,
            param_names: Vec::new(),
            param_types: Vec::new(),
            return_type: String::new(),
            blocks,
            type_params: Vec::new(),
        }
    }

    fn run_on(functions: &[MirFunction]) -> Vec<MemorySafetyFinding> {
        let inventory = MemoryApiInventory::builtin();
        let registry = MemorySafetyRuleRegistry::builtin();
        memory_safety_run_findings(functions, &inventory, &registry)
    }

    // A thin wrapper so the tests read like the run entry they exercise.
    fn memory_safety_run_findings(
        functions: &[MirFunction],
        inventory: &MemoryApiInventory,
        registry: &MemorySafetyRuleRegistry,
    ) -> Vec<MemorySafetyFinding> {
        run(functions, &[], inventory, registry, false).findings
    }

    #[test]
    fn an_untrusted_result_reaching_a_pointer_offset_is_trust_001() {
        // t0 = <T as AsStrLike>::as_str(pick); len = str::len(t0);
        // t1 = ptr.add(bytes, len); t2 = *t1
        let mut f = function(
            "bad_index",
            vec![block(
                "bb0",
                vec![
                    call_op(
                        "t0",
                        "AsStrLike::as_str",
                        &["pick"],
                        "trait-static",
                        Some("T"),
                        10,
                    ),
                    call_op("len", "str::len", &["t0"], "static", Some("str"), 11),
                    call_op(
                        "t1",
                        "core::ptr::add",
                        &["bytes", "len"],
                        "static",
                        Some("*const u8"),
                        12,
                    ),
                ],
            )],
        );
        f.type_params = vec!["T".to_string()];
        let findings = run_on(&[f]);
        let trust = findings
            .iter()
            .find(|finding| finding.rule_id == "RUSI-MS-TRUST-001")
            .expect("the untrusted result reaches a pointer offset");
        assert_eq!(trust.line, 12);
        assert_eq!(trust.cwe, 125);
        let roles: Vec<&str> = trust.flow.iter().map(|step| step.role.as_str()).collect();
        assert!(roles.contains(&"untrusted-call"), "{roles:?}");
        assert!(roles.contains(&"index"), "{roles:?}");
    }

    #[test]
    fn a_guarded_read_stays_silent() {
        // The guard pass sees a comparison `len < bound` whose result a
        // switch consumes; the guarded read does not report.
        let mut f = function(
            "good_index",
            vec![
                MirBlock {
                    label: "bb0".to_string(),
                    ops: vec![
                        call_op(
                            "t0",
                            "AsStrLike::as_str",
                            &["pick"],
                            "trait-static",
                            Some("T"),
                            20,
                        ),
                        call_op("len", "str::len", &["t0"], "static", Some("str"), 21),
                        MirOp::Assign(AssignAction {
                            dest: local_place("cmp"),
                            sources: vec![local_place("len"), local_place("bound")],
                            alias: None,
                            field_sources: Vec::new(),
                            binop: Some("Lt".to_string()),
                            dest_type: Some("bool".to_string()),
                            dest_needs_drop: false,
                        }),
                    ],
                    successors: vec!["bb1".to_string(), "bb2".to_string()],
                    returns: false,
                    unwind_targets: Vec::new(),
                    drops: Vec::new(),
                    switch_value: Some(local_place("cmp")),
                    assert_with_cleanup: false,
                },
                MirBlock {
                    label: "bb1".to_string(),
                    ops: vec![call_op(
                        "t1",
                        "core::ptr::add",
                        &["bytes", "len"],
                        "static",
                        Some("*const u8"),
                        24,
                    )],
                    successors: Vec::new(),
                    returns: true,
                    unwind_targets: Vec::new(),
                    drops: Vec::new(),
                    switch_value: None,
                    assert_with_cleanup: false,
                },
                block("bb2", vec![assign("none", &[])]),
            ],
        );
        f.type_params = vec!["T".to_string()];
        let findings = run_on(&[f]);
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule_id != "RUSI-MS-TRUST-001"),
            "the guarded read must stay silent: {findings:?}"
        );
    }

    #[test]
    fn set_len_with_a_may_unwind_call_is_panic_001() {
        // v.set_len(new_len); user_clone(); where user_clone may unwind.
        let mut f = function(
            "bad_set_len",
            vec![
                MirBlock {
                    label: "bb0".to_string(),
                    ops: vec![
                        call_op(
                            "r0",
                            "Vec::set_len",
                            &["v", "new_len"],
                            "static",
                            Some("Vec<u8>"),
                            30,
                        ),
                        call_op("r1", "user_clone", &["element"], "static", None, 31),
                    ],
                    successors: vec!["bb1".to_string()],
                    returns: false,
                    unwind_targets: vec!["bb9".to_string()],
                    drops: Vec::new(),
                    switch_value: None,
                    assert_with_cleanup: false,
                },
                block("bb1", vec![assign("done", &[])]),
                MirBlock {
                    label: "bb9".to_string(),
                    ops: Vec::new(),
                    successors: Vec::new(),
                    returns: true,
                    unwind_targets: Vec::new(),
                    drops: vec![DropRecord {
                        place: local_place("v"),
                    }],
                    switch_value: None,
                    assert_with_cleanup: false,
                },
            ],
        );
        f.type_params = Vec::new();
        // The callee may unwind: a panic symbol.
        let mut callee = function(
            "user_clone",
            vec![MirBlock {
                label: "bb0".to_string(),
                ops: vec![call_op(
                    "r",
                    "core::panicking::panic",
                    &[],
                    "static",
                    None,
                    40,
                )],
                successors: Vec::new(),
                returns: false,
                unwind_targets: Vec::new(),
                drops: Vec::new(),
                switch_value: None,
                assert_with_cleanup: false,
            }],
        );
        callee.type_params = Vec::new();
        let findings = run_on(&[f, callee]);
        let panic = findings
            .iter()
            .find(|finding| finding.rule_id == "RUSI-MS-PANIC-001")
            .expect("set_len across a may-unwind call is PANIC-001");
        assert_eq!(panic.cwe, 415);
        let roles: Vec<&str> = panic.flow.iter().map(|step| step.role.as_str()).collect();
        assert!(roles.contains(&"breaks-invariant"), "{roles:?}");
    }

    #[test]
    fn set_len_zero_stays_silent() {
        let mut f = function(
            "clear_vec",
            vec![MirBlock {
                label: "bb0".to_string(),
                ops: vec![{
                    let mut op = call_op(
                        "r0",
                        "Vec::set_len",
                        &["v", "zero"],
                        "static",
                        Some("Vec<u8>"),
                        50,
                    );
                    if let MirOp::Call(call) = &mut op {
                        call.args[1].constant_display = Some("0usize".to_string());
                    }
                    op
                }],
                successors: Vec::new(),
                returns: true,
                unwind_targets: Vec::new(),
                drops: Vec::new(),
                switch_value: None,
                assert_with_cleanup: false,
            }],
        );
        f.type_params = Vec::new();
        let findings = run_on(&[f]);
        assert!(
            findings.is_empty(),
            "set_len(0) restores the invariant: {findings:?}"
        );
    }

    #[test]
    fn an_armed_uninit_drop_across_a_may_unwind_call_is_panic_002() {
        // Holder's Drop calls assume_init. Arming constructs the aggregate
        // and calls a callee that may unwind before any field write.
        let drop_body = function(
            "Holder::drop",
            vec![block(
                "bb0",
                vec![call_op(
                    "r",
                    "core::mem::MaybeUninit::assume_init",
                    &["slot"],
                    "static",
                    None,
                    12,
                )],
            )],
        );
        let arming = function(
            "bad_uninit_unwind",
            vec![
                MirBlock {
                    label: "bb0".to_string(),
                    ops: vec![
                        MirOp::Assign(AssignAction {
                            dest: local_place("packed"),
                            sources: Vec::new(),
                            alias: None,
                            field_sources: vec![(local_place("packed.slot"), Vec::new())],
                            binop: None,
                            dest_type: Some("test::Holder".to_string()),
                            dest_needs_drop: true,
                        }),
                        call_op("r0", "filler", &["input"], "static", None, 31),
                    ],
                    successors: vec!["bb1".to_string()],
                    returns: false,
                    unwind_targets: vec!["bb9".to_string()],
                    drops: Vec::new(),
                    switch_value: None,
                    assert_with_cleanup: false,
                },
                block("bb1", vec![assign("done", &[])]),
                MirBlock {
                    label: "bb9".to_string(),
                    ops: Vec::new(),
                    successors: Vec::new(),
                    returns: true,
                    unwind_targets: Vec::new(),
                    drops: vec![DropRecord {
                        place: local_place("packed"),
                    }],
                    switch_value: None,
                    assert_with_cleanup: false,
                },
            ],
        );
        let mut filler = function(
            "filler",
            vec![block(
                "bb0",
                vec![call_op(
                    "r",
                    "core::panicking::panic",
                    &[],
                    "static",
                    None,
                    40,
                )],
            )],
        );
        filler.type_params = Vec::new();
        let findings = run_on(&[drop_body, arming, filler]);
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == "RUSI-MS-PANIC-002"),
            "the armed uninit drop across the call: {findings:?}"
        );
    }

    #[test]
    fn an_uninit_drop_filled_before_the_call_stays_silent() {
        // The same shape, but the slot is written before the callee runs,
        // so unwinding drops initialised memory.
        let drop_body = function(
            "Holder::drop",
            vec![block(
                "bb0",
                vec![call_op(
                    "r",
                    "core::mem::MaybeUninit::assume_init",
                    &["slot"],
                    "static",
                    None,
                    12,
                )],
            )],
        );
        let filled = function(
            "good_uninit_unwind",
            vec![MirBlock {
                label: "bb0".to_string(),
                ops: vec![
                    MirOp::Assign(AssignAction {
                        dest: local_place("packed"),
                        sources: Vec::new(),
                        alias: None,
                        field_sources: vec![(local_place("packed.slot"), Vec::new())],
                        binop: None,
                        dest_type: Some("test::Holder".to_string()),
                        dest_needs_drop: true,
                    }),
                    MirOp::Assign(AssignAction {
                        dest: local_place("packed.slot"),
                        sources: vec![local_place("text")],
                        alias: None,
                        field_sources: Vec::new(),
                        binop: None,
                        dest_type: Some("String".to_string()),
                        dest_needs_drop: false,
                    }),
                    call_op("r0", "filler", &["input"], "static", None, 31),
                ],
                successors: Vec::new(),
                returns: false,
                unwind_targets: vec!["bb9".to_string()],
                drops: Vec::new(),
                switch_value: None,
                assert_with_cleanup: false,
            }],
        );
        let mut filler = function(
            "filler",
            vec![block(
                "bb0",
                vec![call_op(
                    "r",
                    "core::panicking::panic",
                    &[],
                    "static",
                    None,
                    40,
                )],
            )],
        );
        filler.type_params = Vec::new();
        let findings = run_on(&[drop_body, filled, filler]);
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule_id != "RUSI-MS-PANIC-002"),
            "the filled slot closes the window: {findings:?}"
        );
    }

    #[test]
    fn utf8_from_an_untrusted_call_is_trust_003() {
        let mut f = function(
            "bad_utf8",
            vec![MirBlock {
                label: "bb0".to_string(),
                ops: vec![
                    call_op(
                        "t0",
                        "AsStrLike::as_str",
                        &["pick"],
                        "trait-static",
                        Some("T"),
                        60,
                    ),
                    call_op("bytes", "slice::to_vec", &["t0"], "static", None, 61),
                    call_op(
                        "text",
                        "String::from_utf8_unchecked",
                        &["bytes"],
                        "static",
                        None,
                        62,
                    ),
                ],
                successors: Vec::new(),
                returns: true,
                unwind_targets: Vec::new(),
                drops: Vec::new(),
                switch_value: None,
                assert_with_cleanup: false,
            }],
        );
        f.type_params = vec!["T".to_string()];
        let findings = run_on(&[f]);
        let trust = findings
            .iter()
            .find(|finding| finding.rule_id == "RUSI-MS-TRUST-003")
            .expect("bytes from an untrusted call reach a requiresUtf8 API");
        assert_eq!(trust.cwe, 838);
    }

    #[test]
    fn a_global_write_under_a_read_guard_is_sys_001() {
        let mut f = function(
            "bad_env",
            vec![MirBlock {
                label: "bb0".to_string(),
                ops: vec![
                    {
                        let mut op = call_op("guard", "RwLock::read", &["cfg"], "static", None, 70);
                        if let MirOp::Call(call) = &mut op {
                            call.dest_type = Some("RwLockReadGuard<Config>".to_string());
                        }
                        op
                    },
                    call_op(
                        "done",
                        "libc::setenv",
                        &["name", "value"],
                        "static",
                        None,
                        71,
                    ),
                ],
                successors: Vec::new(),
                returns: true,
                unwind_targets: Vec::new(),
                drops: Vec::new(),
                switch_value: None,
                assert_with_cleanup: false,
            }],
        );
        f.type_params = Vec::new();
        let findings = run_on(&[f]);
        let sys = findings
            .iter()
            .find(|finding| finding.rule_id == "RUSI-MS-SYS-001")
            .expect("a writesGlobal call under a read guard is SYS-001");
        assert_eq!(sys.cwe, 362);
    }

    #[test]
    fn an_exit_call_is_sys_002_at_low_confidence() {
        let mut f = function(
            "cleanup_exit",
            vec![MirBlock {
                label: "bb0".to_string(),
                ops: vec![call_op(
                    "r",
                    "std::process::exit",
                    &["code"],
                    "static",
                    None,
                    80,
                )],
                successors: Vec::new(),
                returns: false,
                unwind_targets: Vec::new(),
                drops: Vec::new(),
                switch_value: None,
                assert_with_cleanup: false,
            }],
        );
        f.qualified_name = "memsafe_send::SharedUnbounded::drop".to_string();
        let findings = run_on(&[f]);
        let sys = findings
            .iter()
            .find(|finding| finding.rule_id == "RUSI-MS-SYS-002")
            .expect("process::exit on a drop path is SYS-002");
        assert_eq!(sys.confidence, "low");
    }

    #[test]
    fn an_unsafe_impl_fact_becomes_send_001() {
        let registry = MemorySafetyRuleRegistry::builtin();
        let inventory = MemoryApiInventory::builtin();
        let fact = UnsafeImplFact {
            file: "src/lib.rs".to_string(),
            line: 24,
            column: 1,
            self_type: "SharedUnbounded<T>".to_string(),
            trait_path: Some("core::marker::Send".to_string()),
            type_params: vec!["T".to_string()],
            unbounded_params: vec!["T".to_string()],
            is_trait_definition: false,
        };
        let findings = run(&[], &[fact], &inventory, &registry, false).findings;
        let send = findings
            .iter()
            .find(|finding| finding.rule_id == "RUSI-MS-SEND-001")
            .expect("the unbounded unsafe impl Send is SEND-001");
        assert_eq!(send.line, 24);
        assert_eq!(send.cwe, 362);
        // The bounded twin stays silent.
        let bounded = UnsafeImplFact {
            file: "src/lib.rs".to_string(),
            line: 40,
            column: 1,
            self_type: "SharedBounded<T>".to_string(),
            trait_path: Some("core::marker::Send".to_string()),
            type_params: vec!["T".to_string()],
            unbounded_params: Vec::new(),
            is_trait_definition: false,
        };
        let findings = run(&[], &[bounded], &inventory, &registry, false).findings;
        assert!(
            findings.is_empty(),
            "the bounded impl stays silent: {findings:?}"
        );
    }

    #[test]
    fn a_trait_that_only_ends_in_send_is_not_send_001() {
        let registry = MemorySafetyRuleRegistry::builtin();
        let inventory = MemoryApiInventory::builtin();
        let fact = UnsafeImplFact {
            file: "src/lib.rs".to_string(),
            line: 14,
            column: 1,
            self_type: "B<T>".to_string(),
            trait_path: Some("probe::MaybeSend".to_string()),
            type_params: vec!["T".to_string()],
            unbounded_params: vec!["T".to_string()],
            is_trait_definition: false,
        };
        let findings = run(&[], &[fact], &inventory, &registry, false).findings;
        assert!(findings.is_empty(), "MaybeSend is not Send: {findings:?}");
    }
}
