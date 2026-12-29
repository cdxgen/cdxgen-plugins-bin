//! The body stage of `--deps --dataflow security-deps`.
//!
//! Every package is analysed first at the lighter tier: declarations, imports,
//! impls and usage evidence for all of it, and function bodies only for the
//! workspace. That is the item stage. A dependency closure is typically an
//! order of magnitude larger than the workspace and most of its functions are
//! never called from it, so lowering every dependency body spends most of its
//! time and memory on code no flow can pass through.
//!
//! This stage lowers a dependency function's body only when the workspace can
//! reach the function. It starts from the workspace's own functions, resolves
//! their calls, and for each dependency function those calls name that has no
//! body yet it re-reads the file the function sits in and keeps the bodies of
//! the functions that were named. The calls of those bodies name more
//! functions, and the loop runs until a round names none that is new. The
//! reached set is that fixpoint, so it does not depend on the order functions
//! are visited in or on how many threads lower the files.
//!
//! Two resolvers name a function. The call graph's resolver is the one that
//! over-approximates, and a dependency-internal call site is cut to
//! `--max-dep-call-candidates` candidates the way a workspace site is cut to
//! `--max-call-candidates`. The data-flow pass has its own, narrower
//! resolution, and every function it can resolve a call to is reached as well,
//! at the workspace ceiling, so a slice that the pass could build from a
//! workspace function through any dependency function is still built.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusi_schema::CallGraph;

use super::{
    CallGraphBuilder, CandidateCaps, CrateEvidence, CrateLinks, ExpansionDecisions,
    FileAnalysisTask, FileTexts, FunctionRecord, ReturnTypeIndex, StaticInitializer,
    TraitImplIndex, TypeIndexes, TypeScope, analyze_file, apply_import_resolution,
    build_local_function_index, build_site_targets, collect_callee_texts, debug_log,
    parallel_map_prefix_until, resolve_call_target_by, stats,
};
use super::{ImportResolution, Operation, SimpleExpr, is_global_name, relative_display_path};
use crate::crate_reach::FileNames;
use crate::{HashMap, HashSet, normalize_local_path};

/// What the stage read from the item stage and the options.
pub(crate) struct BodyStageInput<'a> {
    pub(crate) tasks: &'a [FileAnalysisTask],
    pub(crate) analysis_root: &'a Path,
    pub(crate) decisions: &'a ExpansionDecisions,
    /// The per-crate import resolutions the item stage built, which a file
    /// read again is rewritten through exactly as it was the first time.
    pub(crate) import_resolutions: &'a HashMap<String, ImportResolution>,
    pub(crate) trait_index: &'a TraitImplIndex,
    pub(crate) field_types: &'a HashMap<String, String>,
    pub(crate) field_element_types: &'a HashMap<String, String>,
    pub(crate) local_types: &'a HashSet<String>,
    pub(crate) type_scopes: &'a HashMap<String, TypeScope>,
    /// The crate names of the workspace's own packages.
    pub(crate) workspace_packages: &'a HashSet<String>,
    /// How the packages name each other. `None` when no dependency is
    /// analyzed, and every match by name is followed.
    pub(crate) crate_links: Option<&'a CrateLinks>,
    /// The `static` names each dependency file declares, by name, to the
    /// relative paths of the files that declare one.
    pub(crate) static_files: &'a HashMap<String, Vec<String>>,
    /// The dependency functions, by id, that store into a global, by the
    /// global's name. The data-flow pass seeds a global from every body that
    /// stores into it, so a function that does is wanted once a reached
    /// function reads the global.
    pub(crate) global_writers: &'a HashMap<String, Vec<String>>,
    pub(crate) max_call_candidates: usize,
    pub(crate) max_dep_call_candidates: usize,
    /// Whether the call graph's edges take part in reachability, and whether
    /// the graph is returned. Off with `--callgraph none`, where only the
    /// data-flow pass's resolution decides what is reached.
    pub(crate) with_call_graph: bool,
    pub(crate) debug: bool,
}

/// What the stage did, for the stats document.
#[derive(Debug, Clone, Default)]
pub(crate) struct BodyStageSummary {
    /// Rounds that lowered at least one file.
    pub(crate) rounds: u64,
    /// Dependency functions that have a body after the stage, counting the
    /// closures inside them.
    pub(crate) reached_functions: u64,
    /// Dependency function records, with or without a body.
    pub(crate) dependency_functions: u64,
    /// Files lowered, once per round that lowered them.
    pub(crate) files_lowered: u64,
    /// Distinct files lowered.
    pub(crate) distinct_files_lowered: u64,
    /// Functions the call graph or the data-flow pass named whose record the
    /// lowering of their file did not produce.
    pub(crate) unmatched_functions: u64,
    /// Functions only the lowering produces (a closure inside a `static`
    /// initializer), kept with the file that holds them.
    pub(crate) extra_functions: u64,
}

pub(crate) struct BodyStageOutput {
    pub(crate) call_graph: Option<CallGraph>,
    /// Every record, in the order the item stage produced them with the bodies
    /// the stage lowered filled in, followed by the extra functions.
    pub(crate) functions: Vec<FunctionRecord>,
    pub(crate) static_initializers: Vec<StaticInitializer>,
    pub(crate) summary: BodyStageSummary,
}

/// Runs the stage over the item stage's `functions`.
pub(crate) fn run(
    input: &BodyStageInput<'_>,
    functions: Vec<FunctionRecord>,
    static_initializers: Vec<StaticInitializer>,
) -> BodyStageOutput {
    let mut summary = BodyStageSummary {
        dependency_functions: functions
            .iter()
            .filter(|function| !input.workspace_packages.contains(&function.package_path))
            .count() as u64,
        ..BodyStageSummary::default()
    };
    let mut static_initializers = static_initializers;
    let mut replacements: Vec<(usize, FunctionRecord)> = Vec::new();
    let mut extras: Vec<FunctionRecord> = Vec::new();
    let call_graph;
    {
        let mut bodied: Vec<bool> = functions.iter().map(|function| function.has_body).collect();
        let position: HashMap<&str, u32> = functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.declaration.id.as_str(), index as u32))
            .collect();
        // Records can share an id: a dependency that is also a workspace
        // member's own dev-dependency, or one function under two cfg gates. A
        // target names an id, so it names every record that carries it, and a
        // lowered record belongs to the record of the file it was lowered from.
        let mut same_id: HashMap<&str, Vec<usize>> = HashMap::with_hasher(Default::default());
        for (index, function) in functions.iter().enumerate() {
            same_id
                .entry(function.declaration.id.as_str())
                .or_default()
                .push(index);
        }
        // The data-flow pass resolves names against every record, so the
        // reach it asks for is the one it will act on.
        let local_index = build_local_function_index(&functions);
        let return_types = ReturnTypeIndex::build(&functions);
        let indexes = TypeIndexes {
            field_types: input.field_types,
            field_element_types: input.field_element_types,
            return_types: &return_types,
        };
        let mut builder = input.with_call_graph.then(|| {
            CallGraphBuilder::new(
                &functions,
                input.trait_index,
                input.field_types,
                input.field_element_types,
                input.local_types,
                input.type_scopes,
                CandidateCaps {
                    workspace: input.max_call_candidates,
                    dependency: input.max_dep_call_candidates,
                    workspace_packages: Some(input.workspace_packages),
                },
            )
        });
        let tasks_by_path: HashMap<String, &FileAnalysisTask> = input
            .tasks
            .iter()
            .map(|task| (relative_display_path(input.analysis_root, &task.path), task))
            .collect();
        let no_texts = FileTexts::new(Vec::new());
        // A file whose lowering failed is kept as `None`, so it is attempted once.
        let mut lowered: HashMap<String, Option<LoweredFile>> =
            HashMap::with_hasher(Default::default());

        let mut evidence = input.crate_links.map(CrateEvidence::of_workspace);
        // What a round matched by name alone in a crate that is not present.
        // The functions and files wait here until the crate is.
        let mut waiting = Waiting::default();
        let package_of_file = |path: &str| {
            tasks_by_path
                .get(path)
                .map_or("", |task| task.package_ctx.crate_name.as_str())
        };

        // Round zero reads the workspace's own functions; later rounds read
        // the dependency functions the previous round lowered.
        let mut round_records: Vec<FunctionRecord> = Vec::new();
        let mut round_positions: Vec<Option<usize>> = Vec::new();
        let mut round = 0usize;
        // The initializers the previous round added, which this round reads.
        let mut new_statics_from = 0usize;
        loop {
            let from_list: Vec<&FunctionRecord>;
            let records: Vec<&FunctionRecord> = if round == 0 {
                from_list = functions
                    .iter()
                    .filter(|function| function.has_body)
                    .collect();
                from_list
            } else {
                round_records.iter().collect()
            };
            let mut targets: Vec<usize> = Vec::new();
            let mut global_reads: BTreeSet<String> = BTreeSet::new();
            for record in &records {
                collect_global_reads(record, &mut global_reads);
            }
            if let Some(evidence) = evidence.as_mut() {
                for record in &records {
                    add_unread_paths(record, &functions, &local_index, &position, evidence);
                }
            }
            if let Some(builder) = builder.as_mut() {
                builder.evidence = evidence.clone().map(std::sync::Arc::new);
                targets.extend(builder.add_functions_parallel(&records, true));
                if let Some(evidence) = &evidence {
                    targets.extend(builder.admit_waiting(evidence));
                }
            }
            data_flow_targets(
                &records,
                &local_index,
                &position,
                input.trait_index,
                &indexes,
                input.max_call_candidates,
                &mut targets,
                &mut waiting.functions,
            );
            // A static initializer seeds a global the way a call in a body
            // would, so what it calls is reached too. Round zero holds the
            // workspace's; later rounds hold the ones the files lowered in
            // the round before carried.
            initializer_targets(
                &static_initializers[new_statics_from..],
                &local_index,
                &position,
                &mut targets,
                &mut waiting.functions,
            );

            // Move the records the round read into their final places.
            if round > 0 {
                for (position, record) in round_positions.drain(..).zip(round_records.drain(..)) {
                    match position {
                        Some(position) => replacements.push((position, record)),
                        None => extras.push(record),
                    }
                }
            }
            for name in &global_reads {
                for id in input.global_writers.get(name).into_iter().flatten() {
                    if let Some(indexes) = same_id.get(id.as_str()) {
                        waiting.functions.extend(indexes);
                    }
                }
            }
            // A function that reads a global needs the initializer of the
            // `static` it names, which lives with the file that declares it.
            waiting
                .files
                .extend(static_files_read(&global_reads, input.static_files));
            let is_present = |package: &str| {
                evidence
                    .as_ref()
                    .is_none_or(|evidence| evidence.contains(package))
            };
            waiting.functions.retain(|target| {
                let present = is_present(&functions[*target].package_path);
                if present {
                    targets.push(*target);
                }
                !present
            });
            let named = std::mem::take(&mut targets);
            for target in named {
                targets.extend(&same_id[functions[target].declaration.id.as_str()]);
            }
            targets.sort_unstable();
            targets.dedup();
            targets.retain(|target| !bodied[*target]);
            for target in &targets {
                bodied[*target] = true;
            }
            let mut wanted_by_file: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
            for target in &targets {
                wanted_by_file
                    .entry(functions[*target].file_path.as_str())
                    .or_default()
                    .push(*target);
            }
            waiting.files.retain(|path| {
                let present = is_present(package_of_file(path));
                if present && !lowered.contains_key(*path) {
                    wanted_by_file.entry(path).or_default();
                }
                !present
            });
            if wanted_by_file.is_empty() {
                break;
            }
            // Files already lowered serve from the cache; the others are
            // lowered now, on the workers.
            let to_lower: Vec<&str> = wanted_by_file
                .keys()
                .copied()
                .filter(|path| !lowered.contains_key(*path))
                .collect();
            debug_log(
                input.debug,
                format_args!(
                    "pass=body-stage round={} functions={} files={} lowered={}",
                    round + 1,
                    targets.len(),
                    wanted_by_file.len(),
                    to_lower.len()
                ),
            );
            let fresh = stats::time_phase("body_stage_lowering", || {
                // Workers claim one file at a time: the files of a round
                // differ in size by orders of magnitude, and a fixed split
                // leaves the workers that drew small ones idle.
                parallel_map_prefix_until(
                    &to_lower,
                    |path| lower_file(input, &tasks_by_path, &no_texts, path),
                    || false,
                )
            });
            summary.rounds += 1;
            summary.files_lowered += to_lower.len() as u64;
            let before_statics = static_initializers.len();
            let mut first_time: HashSet<&str> = HashSet::with_hasher(Default::default());
            for (path, result) in to_lower.iter().zip(fresh) {
                first_time.insert(path);
                let Some((file, initializers)) = result.flatten() else {
                    lowered.insert((*path).to_string(), None);
                    continue;
                };
                static_initializers.extend(initializers);
                lowered.insert((*path).to_string(), Some(file));
            }
            for (path, wanted) in &wanted_by_file {
                let Some(file) = lowered.get_mut(*path).and_then(Option::as_mut) else {
                    summary.unmatched_functions += wanted.len() as u64;
                    continue;
                };
                let (records, unmatched) = take_records(
                    file,
                    &functions,
                    &same_id,
                    path,
                    &bodied,
                    wanted,
                    first_time.contains(path),
                );
                summary.unmatched_functions += unmatched;
                for (position, record) in records {
                    if let Some(evidence) = evidence.as_mut() {
                        evidence.add_function(&record, &file.names);
                    }
                    if let Some(position) = position {
                        bodied[position] = true;
                    } else {
                        summary.extra_functions += 1;
                    }
                    round_positions.push(position);
                    round_records.push(record);
                }
            }
            summary.reached_functions += round_records.len() as u64;
            new_statics_from = before_statics;
            round += 1;
            if round_records.is_empty() && static_initializers.len() == before_statics {
                break;
            }
        }
        summary.distinct_files_lowered =
            lowered.values().filter(|file| file.is_some()).count() as u64;
        drop(lowered);
        if let Some(builder) = builder.as_mut() {
            for extra in &extras {
                builder.add_node(extra);
            }
        }
        call_graph = builder.map(CallGraphBuilder::finish);
    }
    let mut functions = functions;
    for (position, record) in replacements {
        functions[position] = record;
    }
    functions.extend(extras);
    BodyStageOutput {
        call_graph,
        functions,
        static_initializers,
        summary,
    }
}

/// The functions and files named so far that no code path leads to, only a
/// name: a method matched without its receiver's type, or a global matched
/// across crates. Each is taken up once its crate is present.
#[derive(Default)]
struct Waiting<'a> {
    functions: BTreeSet<usize>,
    files: BTreeSet<&'a str>,
}

/// Tells `evidence` of the dependency functions a record names whose bodies
/// the stage will not read on its account: a path the function index does not
/// hold, a method a trait provides, and a function passed as a value.
fn add_unread_paths(
    record: &FunctionRecord,
    functions: &[FunctionRecord],
    local_index: &HashMap<String, Vec<String>>,
    position: &HashMap<&str, u32>,
    evidence: &mut CrateEvidence<'_>,
) {
    let package = record.package_path.as_str();
    let declared_in = |name: &str| -> Vec<&str> {
        local_index
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|id| position.get(id.as_str()))
            .map(|index| functions[*index as usize].package_path.as_str())
            .collect()
    };
    for call in &record.direct_calls {
        let path = call.callee_text.as_str();
        if !call.is_macro_call {
            evidence.add_provided_method(package, path);
        }
        if call.is_macro_call
            || !path.contains("::")
            || local_index.contains_key(path)
            || local_index.contains_key(&normalize_local_path(path, package))
        {
            continue;
        }
        evidence.add_unread_path(package, path, declared_in);
    }
    let mut values = BTreeSet::new();
    for operation in &record.operations {
        match operation {
            Operation::Assign { value, .. }
            | Operation::AssignField { value, .. }
            | Operation::AssignDeref { value, .. }
            | Operation::Expr(value)
            | Operation::Return(value) => collect_paths(value, &mut values),
        }
    }
    for path in values {
        evidence.add_unread_path(package, path, declared_in);
    }
}

/// The names and paths an expression uses as values (`xs.map(depa::make)`).
fn collect_paths<'e>(expr: &'e SimpleExpr, out: &mut BTreeSet<&'e str>) {
    match expr {
        SimpleExpr::Var(name) => {
            out.insert(name);
        }
        SimpleExpr::Call { args, .. } => args.iter().for_each(|arg| collect_paths(arg, out)),
        SimpleExpr::MethodCall { receiver, args, .. } => {
            collect_paths(receiver, out);
            args.iter().for_each(|arg| collect_paths(arg, out));
        }
        SimpleExpr::Compose(items) => items.iter().for_each(|item| collect_paths(item, out)),
        SimpleExpr::Field { base, .. } | SimpleExpr::Reference { expr: base, .. } => {
            collect_paths(base, out)
        }
        SimpleExpr::Literal { .. } | SimpleExpr::Unknown => {}
    }
}

/// The function records of a file whose bodies were lowered, held until the
/// stage ends so that a later round that reaches another function of the same
/// file reads them instead of parsing the file again.
struct LoweredFile {
    /// The crate names each body uses.
    names: FileNames,
    slots: Vec<Option<FunctionRecord>>,
    /// The slots that carry an id, in the order the walk produced them. The
    /// item stage's records of the file came from the same walk, so the
    /// n-th record with an id there is the n-th slot with it here, which is
    /// what tells two records of one id apart (the same function under two
    /// cfg gates).
    by_id: HashMap<String, Vec<usize>>,
}

/// Lowers the bodies of `path` with the macro table state the item stage gave
/// the file, so it expands exactly the invocations it expanded then.
fn lower_file(
    input: &BodyStageInput<'_>,
    tasks_by_path: &HashMap<String, &FileAnalysisTask>,
    no_texts: &FileTexts,
    path: &str,
) -> Option<(LoweredFile, Vec<StaticInitializer>)> {
    let task = tasks_by_path.get(path)?;
    let body_task = FileAnalysisTask {
        collect_bodies: true,
        ..(*task).clone()
    };
    let mut analyzed = analyze_file(
        &body_task,
        input.analysis_root,
        no_texts,
        &input.decisions.table_for(path, task.expansion_scope),
        stats::FileWorkPhase::BodyStage,
    )
    .ok()?;
    apply_import_resolution(&mut analyzed, input.import_resolutions);
    let static_initializers = std::mem::take(&mut analyzed.static_initializers);
    let mut by_id: HashMap<String, Vec<usize>> = HashMap::with_hasher(Default::default());
    for (index, record) in analyzed.functions.iter().enumerate() {
        by_id
            .entry(record.declaration.id.clone())
            .or_default()
            .push(index);
    }
    let slots = analyzed.functions.into_iter().map(Some).collect();
    Some((
        LoweredFile {
            names: analyzed.crate_names,
            slots,
            by_id,
        },
        static_initializers,
    ))
}

/// Takes from a lowered file the records a round keeps: the functions it
/// named, the closures inside them, and, the first time the file is read, the
/// functions only a lowering produces. Returns them with the position of each
/// one the item stage's list holds, and how many of the named functions the
/// file did not hold.
fn take_records(
    file: &mut LoweredFile,
    functions: &[FunctionRecord],
    same_id: &HashMap<&str, Vec<usize>>,
    path: &str,
    bodied: &[bool],
    wanted: &[usize],
    first_time: bool,
) -> (Vec<(Option<usize>, FunctionRecord)>, u64) {
    // The item stage's records with this id that sit in the file being read.
    let light_in_file = |id: &str| -> Vec<usize> {
        same_id
            .get(id)
            .map(|indexes| {
                indexes
                    .iter()
                    .copied()
                    .filter(|index| functions[*index].file_path == path)
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut unmatched = 0u64;
    let mut selected: Vec<usize> = Vec::new();
    let mut taken: HashSet<usize> = HashSet::with_hasher(Default::default());
    for target in wanted {
        let id = functions[*target].declaration.id.as_str();
        let occurrence = light_in_file(id)
            .iter()
            .position(|index| index == target)
            .unwrap_or(0);
        match file.by_id.get(id).and_then(|slots| slots.get(occurrence)) {
            Some(slot) => {
                if file.slots[*slot].is_some() && taken.insert(*slot) {
                    selected.push(*slot);
                }
            }
            None => unmatched += 1,
        }
    }
    if first_time {
        for (index, slot) in file.slots.iter().enumerate() {
            let Some(record) = slot else {
                continue;
            };
            let id = record.declaration.id.as_str();
            let occurrence = file
                .by_id
                .get(id)
                .and_then(|slots| slots.iter().position(|slot| *slot == index))
                .unwrap_or(0);
            if occurrence >= light_in_file(id).len() && taken.insert(index) {
                selected.push(index);
            }
        }
    }
    // A closure in a body is called by the body, so it comes with it.
    let mut cursor = 0;
    while cursor < selected.len() {
        let Some(record) = file.slots[selected[cursor]].as_ref() else {
            cursor += 1;
            continue;
        };
        cursor += 1;
        for call in &record.direct_calls {
            let Some(closure_id) = call.closure_id.as_deref() else {
                continue;
            };
            let Some(slots) = file.by_id.get(closure_id) else {
                continue;
            };
            let light = light_in_file(closure_id);
            for (occurrence, slot) in slots.iter().enumerate() {
                let known = light
                    .get(occurrence)
                    .is_some_and(|position| bodied[*position]);
                if !known && file.slots[*slot].is_some() && taken.insert(*slot) {
                    selected.push(*slot);
                }
            }
        }
    }
    selected.sort_unstable();
    let mut records = Vec::with_capacity(selected.len());
    for index in selected {
        let Some(record) = file.slots[index].take() else {
            continue;
        };
        let id = record.declaration.id.as_str();
        let occurrence = file
            .by_id
            .get(id)
            .and_then(|slots| slots.iter().position(|slot| *slot == index))
            .unwrap_or(0);
        let at = light_in_file(id).get(occurrence).copied();
        records.push((at, record));
    }
    (records, unmatched)
}

/// The positions of the functions the data-flow pass resolves the calls of
/// `records` to, over every record.
#[allow(clippy::too_many_arguments)]
fn data_flow_targets(
    records: &[&FunctionRecord],
    local_index: &HashMap<String, Vec<String>>,
    position: &HashMap<&str, u32>,
    trait_index: &TraitImplIndex,
    indexes: &TypeIndexes<'_>,
    max_call_candidates: usize,
    out: &mut Vec<usize>,
    by_name: &mut BTreeSet<usize>,
) {
    let mut seen: HashSet<(&str, String)> = HashSet::with_hasher(Default::default());
    let mut callees: Vec<String> = Vec::new();
    for record in records {
        callees.clear();
        for operation in &record.operations {
            match operation {
                Operation::Assign { value, .. }
                | Operation::AssignField { value, .. }
                | Operation::AssignDeref { value, .. }
                | Operation::Expr(value)
                | Operation::Return(value) => collect_callee_texts(value, &mut callees),
            }
        }
        for callee in callees.drain(..) {
            if !seen.insert((record.package_path.as_str(), callee.clone())) {
                continue;
            }
            if let Some((id, name_only)) =
                resolve_call_target_by(&callee, &record.package_path, local_index, None)
                && let Some(target) = position.get(id.as_str())
            {
                if name_only {
                    by_name.insert(*target as usize);
                } else {
                    out.push(*target as usize);
                }
            }
        }
    }
    let site_targets = build_site_targets(
        records.iter().copied(),
        position,
        None,
        trait_index,
        indexes,
        max_call_candidates,
    );
    for positions in site_targets.values() {
        by_name.extend(positions.iter().map(|target| *target as usize));
    }
}

/// The same for the calls a `static` initializer makes.
fn initializer_targets(
    initializers: &[StaticInitializer],
    local_index: &HashMap<String, Vec<String>>,
    position: &HashMap<&str, u32>,
    out: &mut Vec<usize>,
    by_name: &mut BTreeSet<usize>,
) {
    let mut callees: Vec<String> = Vec::new();
    for initializer in initializers {
        callees.clear();
        collect_callee_texts(&initializer.value, &mut callees);
        for callee in &callees {
            if let Some((id, name_only)) =
                resolve_call_target_by(callee, &initializer.package_path, local_index, None)
                && let Some(target) = position.get(id.as_str())
            {
                if name_only {
                    by_name.insert(*target as usize);
                } else {
                    out.push(*target as usize);
                }
            }
        }
    }
}

/// The names of the globals a function reads: an upper-case name used as a
/// value, which is how the data-flow pass recognises a `static`.
fn collect_global_reads(record: &FunctionRecord, out: &mut BTreeSet<String>) {
    fn walk(expr: &SimpleExpr, out: &mut BTreeSet<String>) {
        match expr {
            SimpleExpr::Var(name) => {
                if is_global_name(name) {
                    out.insert(name.clone());
                }
            }
            SimpleExpr::Call { args, .. } => args.iter().for_each(|arg| walk(arg, out)),
            SimpleExpr::MethodCall { receiver, args, .. } => {
                walk(receiver, out);
                args.iter().for_each(|arg| walk(arg, out));
            }
            SimpleExpr::Compose(items) => items.iter().for_each(|item| walk(item, out)),
            SimpleExpr::Field { base, .. } | SimpleExpr::Reference { expr: base, .. } => {
                walk(base, out)
            }
            SimpleExpr::Literal { .. } | SimpleExpr::Unknown => {}
        }
    }
    for operation in &record.operations {
        match operation {
            Operation::Assign { value, .. }
            | Operation::AssignField { value, .. }
            | Operation::AssignDeref { value, .. }
            | Operation::Expr(value)
            | Operation::Return(value) => walk(value, out),
        }
    }
}

/// The relative paths of the files that declare a `static` one of `names` is.
fn static_files_read<'a>(
    names: &BTreeSet<String>,
    static_files: &'a HashMap<String, Vec<String>>,
) -> BTreeSet<&'a str> {
    names
        .iter()
        .filter_map(|name| static_files.get(name))
        .flatten()
        .map(String::as_str)
        .collect()
}
