use super::*;

/// Builds the scope table the file analysis resolves macro invocations
/// against, from the pre-pass items discovery collected while it parsed each
/// file. The definitions it needs (rules, scoping, `use` records) are
/// complete before any file is analyzed, because a macro defined in one file
/// is in scope in another. Consumes the plans, taking their pre-passes.
pub(crate) fn build_macro_table(
    metadata: &Metadata,
    debug: bool,
    plans: Vec<PackageAnalysisPlan>,
) -> (
    macro_expand::MacroScopeTable,
    Vec<package_cache::StoredPackageTree>,
) {
    let files: usize = plans.iter().map(|plan| plan.module_tree.files.len()).sum();
    debug_log(debug, format_args!("pass=macro-prepass files={files}"));
    let mut by_crate: HashMap<String, Vec<macro_expand::MacroFilePrepass>> =
        HashMap::with_hasher(Default::default());
    let mut module_keys: HashMap<String, BTreeSet<String>> =
        HashMap::with_hasher(Default::default());
    let mut dependency_trees = Vec::new();
    for plan in plans {
        let PackageAnalysisPlan {
            package_ctx,
            module_tree,
            ..
        } = plan;
        // A dependency package's tree is what the cache stores beside its
        // analyzed files, so it is kept here; the pre-passes are cloned
        // because the scope table consumes its own copy. The table's module
        // keys are computed from the stored copy, which holds the same
        // files. Workspace trees are dropped: workspace packages are never
        // cached.
        let mut stored_tree = None;
        if !package_ctx.workspace_member {
            stored_tree = Some(package_cache::StoredPackageTree {
                package_name: package_ctx.package_name.clone(),
                version: package_ctx.module_ref.version.clone(),
                package_id: package_ctx.package_id.clone(),
                files: module_tree.files.clone(),
                prepasses: module_tree.prepasses.clone(),
                notes: module_tree.notes.clone(),
            });
        }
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
        if let Some(tree) = stored_tree {
            dependency_trees.push(tree);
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
    // Every package in the resolved graph answers by crate name, and by the
    // name a dependency has in the code, which the manifest or the library can
    // choose. The analyzed crates are checked first at resolution time, so
    // including their names here costs nothing.
    let dependency_crates: HashSet<String> = metadata
        .packages
        .iter()
        .map(|package| package.name.replace('-', "_"))
        .chain(
            metadata
                .resolve
                .iter()
                .flat_map(|resolve| &resolve.nodes)
                .flat_map(|node| &node.deps)
                .map(|dependency| dependency.name.clone()),
        )
        .filter(|name| !name.is_empty())
        .collect();
    (
        macro_expand::MacroScopeTable::build(entries, dependency_crates),
        dependency_trees,
    )
}

/// Runs the per-file analysis pass and applies the expansion budgets in path
/// order: the analyzed project's own budget, one budget per dependency
/// package, and a run-wide guard over the dependency packages together.
///
/// Every file is measured once with its own file ceiling, and its recorded
/// expansion work is summed in path order. The first file whose running total
/// crosses a budget is that budget's cut. Everything from that file on is
/// analysed again in a repair pass: the cut file with whatever work is left
/// before the line, its ledgers reporting the crossing once at the invocation
/// that crosses it, and the files after it without expansion. Which
/// invocations keep their expansions is therefore a function of the input
/// alone, not of the order the workers finish in.
///
/// Work is submitted in path-order batches; once a ledger has crossed, files
/// in later batches are analyzed with closed tables immediately instead of
/// expanding and being repaired. Files that crossed inside their own batch
/// are repaired afterwards. A budget that stays under its ceiling expands
/// exactly what it would with no ceiling and analyses each of its files
/// once. A dependency package under its own budget keeps every expansion
/// whatever the other packages spent, which is what makes the package's
/// result independent of the run it was analysed in.
#[allow(clippy::too_many_arguments)]
pub(crate) fn analyze_files_in_path_order(
    analysis_tasks: &[FileAnalysisTask],
    package_count: usize,
    analysis_root: &Path,
    file_texts: &FileTexts,
    pool: &module_tree::DiscoveryPool,
    macro_table: &std::sync::Arc<macro_expand::MacroScopeTable>,
    precomputed: &HashMap<String, AnalyzedFile>,
    diagnostics: &mut Vec<Diagnostic>,
    api_facts_enabled: bool,
    metadata: &cargo_metadata::Metadata,
) -> (
    Vec<AnalyzedFile>,
    ExpansionDecisions,
    std::sync::Arc<crate::type_names::World>,
) {
    let mut tasks: Vec<(String, &FileAnalysisTask)> = analysis_tasks
        .iter()
        .map(|task| (relative_display_path(analysis_root, &task.path), task))
        .collect();
    tasks.sort_by(|left, right| left.0.cmp(&right.0));
    // The closed tables are built once and shared: a table clone carries every
    // crate's definitions.
    let workspace_closed = {
        let mut table = (**macro_table).clone();
        table.replace_ledger(
            macro_expand::ExpansionScope::Workspace,
            macro_expand::WorkLedger::closed_with(macro_expand::MAX_WORKSPACE_EXPANSION_WORK),
        );
        std::sync::Arc::new(table)
    };
    let dep_closed = {
        let mut table = (**macro_table).clone();
        for slot in 0..package_count {
            table.replace_ledger(
                macro_expand::ExpansionScope::Dependency { package_slot: slot },
                macro_expand::WorkLedger::closed_with(macro_expand::MAX_PACKAGE_EXPANSION_WORK),
            );
        }
        table.replace_guard_ledger(macro_expand::WorkLedger::closed_with(
            macro_expand::MAX_DEPENDENCY_RUN_EXPANSION_WORK,
        ));
        std::sync::Arc::new(table)
    };
    // `use_stored` is false on the repair pass: a file a budget cut must be
    // analyzed again from source, whatever a loaded value said, exactly as a
    // run without the cache would analyze it.
    let analyze = |path: &str,
                   task: &FileAnalysisTask,
                   table: &std::sync::Arc<macro_expand::MacroScopeTable>,
                   use_stored: bool| {
        if use_stored && let Some(file) = precomputed.get(path) {
            // The stored result takes the file's place, and its recorded
            // expansion work charges the same ledger a fresh analysis
            // would have charged, so the claim stopping and the cut
            // position below come out where a run without the cache puts
            // them.
            return Ok(file.clone());
        }
        match task.parse_id {
            Some(parse_id) => pool
                .analyze_one(parse_id, task.clone(), analysis_root, table)
                .map_err(|message| {
                    Box::new(Diagnostic {
                        kind: "parse".to_string(),
                        message,
                        package_path: Some(task.package_ctx.crate_name.clone()),
                        file_path: Some(path.to_string()),
                        position: None,
                    })
                }),
            None => analyze_file(
                task,
                analysis_root,
                file_texts,
                table,
                stats::FileWorkPhase::Analysis,
            )
            .map(|mut file| {
                if task.parse_id.is_none()
                    && let Some(stored) = precomputed.get(path)
                {
                    // Endpoint-discovery facts are syntax facts, independent
                    // of an expansion budget, so a cache-loaded file repaired
                    // from source keeps the facts its stored value carried.
                    file.api_facts = stored.api_facts.clone();
                }
                file
            })
            .map_err(|error| {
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
            }),
        }
    };
    // Every file is analyzed once under the measurement table, on the worker
    // that holds its syntax tree. Work is submitted in path-order batches so
    // the claim ledgers can close files past a budget before more of them
    // expand. Files whose budgets cross inside their batch are re-analyzed by
    // the repair pass below, which replaces their measurement results.
    let claim_ledgers = macro_expand::ExpansionLedgers::with_package_count(package_count);
    type Slot = (Result<AnalyzedFile, Box<Diagnostic>>, bool);
    let mut slots: Vec<Option<Slot>> = (0..tasks.len()).map(|_| None).collect();
    let batch_size = crate::analysis_worker_count().max(1).saturating_mul(2);
    let mut start = 0usize;
    while start < tasks.len() {
        let end = start.saturating_add(batch_size).min(tasks.len());
        let mut requests = Vec::new();
        let mut closed_flags = vec![false; end - start];
        let mut local = Vec::new();
        for index in start..end {
            let (path, task) = &tasks[index];
            let scope = task.expansion_scope;
            let closed = claim_ledgers.exhausted(scope);
            closed_flags[index - start] = closed;
            let table = if closed {
                match scope {
                    macro_expand::ExpansionScope::Workspace => &workspace_closed,
                    macro_expand::ExpansionScope::Dependency { .. } => &dep_closed,
                }
            } else {
                macro_table
            };
            if !closed && let Some(file) = precomputed.get(path) {
                local.push((index, Ok(file.clone()), false));
                continue;
            }
            if let Some(parse_id) = task.parse_id {
                requests.push((
                    index,
                    parse_id,
                    (*task).clone(),
                    std::sync::Arc::clone(table),
                ));
            } else {
                local.push((index, analyze(path, task, table, false), closed));
            }
        }
        for (index, result) in pool.analyze_batch(requests, analysis_root) {
            let (path, task) = &tasks[index];
            let result = result.map_err(|message| {
                Box::new(Diagnostic {
                    kind: "parse".to_string(),
                    message,
                    package_path: Some(task.package_ctx.crate_name.clone()),
                    file_path: Some(path.clone()),
                    position: None,
                })
            });
            slots[index] = Some((result, closed_flags[index - start]));
        }
        for (index, result, was_closed) in local {
            slots[index] = Some((result, was_closed));
        }
        for index in start..end {
            if let Some((Ok(file), _)) = slots[index].as_ref() {
                claim_ledgers.charge(tasks[index].1.expansion_scope, file.macro_expansion_work);
            }
        }
        start = end;
    }
    let work_of = |result: &Result<AnalyzedFile, Box<Diagnostic>>| {
        result
            .as_ref()
            .map(|file| file.macro_expansion_work)
            .unwrap_or(0)
    };
    // The deterministic cut of every budget: the first file it covers, in
    // path order, whose running total crosses its ceiling, with the work of
    // its files before it. Files submitted after their budget was already
    // exhausted carry their final closed result and are not repaired.
    let mut workspace_cut: Option<(usize, usize)> = None;
    let mut guard_cut: Option<(usize, usize)> = None;
    let mut package_cuts: Vec<Option<(usize, usize)>> = vec![None; package_count];
    // The run-wide total the dependency files before each cut charged, so
    // the cut file's repair table can carry the guard state measurement
    // gave it.
    let mut guard_cut_package_slot = 0usize;
    let mut guard_cut_package_total = 0usize;
    let mut package_cut_guard_totals = vec![0usize; package_count];
    let mut workspace_total = 0usize;
    let mut guard_total = 0usize;
    let mut package_totals = vec![0usize; package_count];
    for (index, (_, task)) in tasks.iter().enumerate() {
        let Some((result, _)) = &slots[index] else {
            continue;
        };
        let work = work_of(result);
        match task.expansion_scope {
            macro_expand::ExpansionScope::Workspace => {
                if workspace_cut.is_none()
                    && workspace_total.saturating_add(work)
                        > macro_expand::MAX_WORKSPACE_EXPANSION_WORK
                {
                    workspace_cut = Some((index, workspace_total));
                }
                workspace_total += work;
            }
            macro_expand::ExpansionScope::Dependency { package_slot } => {
                // The guard counts what the package's own budget keeps of
                // the file's work, the same measure the claim ledgers
                // charge: a file past its package's cut expands nothing,
                // and whether a worker measured it before the claim saw
                // the cut depends on timing.
                let package_before = package_totals.get(package_slot).copied().unwrap_or(0);
                let kept = work
                    .min(macro_expand::MAX_PACKAGE_EXPANSION_WORK.saturating_sub(package_before));
                if guard_cut.is_none()
                    && guard_total.saturating_add(kept)
                        > macro_expand::MAX_DEPENDENCY_RUN_EXPANSION_WORK
                {
                    guard_cut = Some((index, guard_total));
                    guard_cut_package_slot = package_slot;
                    guard_cut_package_total = package_before;
                }
                if let Some(slot_total) = package_totals.get_mut(package_slot) {
                    if package_cuts[package_slot].is_none()
                        && slot_total.saturating_add(work)
                            > macro_expand::MAX_PACKAGE_EXPANSION_WORK
                    {
                        // The guard state the file starts from is the
                        // run-wide work before it, not including its own.
                        package_cuts[package_slot] = Some((index, *slot_total));
                        package_cut_guard_totals[package_slot] = guard_total;
                    }
                    *slot_total += work;
                }
                guard_total += kept;
            }
        }
    }
    let mut decisions = ExpansionDecisions {
        open: macro_table.clone(),
        workspace_cut: None,
        guard_cut: None,
        package_cuts: (0..package_count).map(|_| None).collect::<Vec<_>>(),
        repair_tables: HashMap::with_hasher(Default::default()),
        dep_closed,
        workspace_closed,
    };
    // The repair table of every cut file: a clone of the measurement table
    // whose budgets are pre-charged to the work the files before the cut
    // spent, so the file's expansions stop exactly where the deterministic
    // cut lands, and the crossing is reported once at the invocation that
    // crosses it.
    if let Some((cut_index, before_cut)) = workspace_cut {
        let mut table = (**macro_table).clone();
        table.replace_ledger(
            macro_expand::ExpansionScope::Workspace,
            macro_expand::WorkLedger::pre_charged_with(
                before_cut,
                macro_expand::MAX_WORKSPACE_EXPANSION_WORK,
            ),
        );
        decisions.workspace_cut = Some(ExpansionCut {
            path: tasks[cut_index].0.clone(),
        });
        decisions
            .repair_tables
            .insert(tasks[cut_index].0.clone(), std::sync::Arc::new(table));
    }
    for (slot, cut) in package_cuts.iter().enumerate() {
        let Some((cut_index, before_cut)) = cut else {
            continue;
        };
        let mut table = (**macro_table).clone();
        table.replace_ledger(
            macro_expand::ExpansionScope::Dependency { package_slot: slot },
            macro_expand::WorkLedger::pre_charged_with(
                *before_cut,
                macro_expand::MAX_PACKAGE_EXPANSION_WORK,
            ),
        );
        // The file charges the guard too, whether or not it is the guard's
        // own cut, with the run-wide work before it.
        table.replace_guard_ledger(macro_expand::WorkLedger::pre_charged_with(
            package_cut_guard_totals[slot],
            macro_expand::MAX_DEPENDENCY_RUN_EXPANSION_WORK,
        ));
        decisions.package_cuts[slot] = Some(ExpansionCut {
            path: tasks[*cut_index].0.clone(),
        });
        decisions
            .repair_tables
            .insert(tasks[*cut_index].0.clone(), std::sync::Arc::new(table));
    }
    if let Some((cut_index, before_cut)) = guard_cut {
        let mut table = (**macro_table).clone();
        table.replace_guard_ledger(macro_expand::WorkLedger::pre_charged_with(
            before_cut,
            macro_expand::MAX_DEPENDENCY_RUN_EXPANSION_WORK,
        ));
        // The guard's cut file is a dependency file, so it charges its own
        // package's budget as measurement charged it. A package cut at the
        // same file already built this configuration above; the entry is
        // the same either way.
        table.replace_ledger(
            macro_expand::ExpansionScope::Dependency {
                package_slot: guard_cut_package_slot,
            },
            macro_expand::WorkLedger::pre_charged_with(
                guard_cut_package_total,
                macro_expand::MAX_PACKAGE_EXPANSION_WORK,
            ),
        );
        decisions.guard_cut = Some(ExpansionCut {
            path: tasks[cut_index].0.clone(),
        });
        decisions
            .repair_tables
            .insert(tasks[cut_index].0.clone(), std::sync::Arc::new(table));
    }
    // Files past a cut are analysed again: the cut file under the table
    // built above, the files after it without expansion, and the files the
    // claim pass already analyzed closed keep the result they carry. The
    // texts discovery kept were taken by the first pass, so the repair
    // re-reads the files it re-analyses.
    let repair_targets: Vec<usize> = tasks
        .iter()
        .enumerate()
        .filter(|(index, (_, task))| {
            // The workspace's guard of a file the claim pass closed: it
            // already carries the result its repair would produce.
            if slots[*index]
                .as_ref()
                .is_some_and(|(_, was_closed)| *was_closed)
            {
                return false;
            }
            match task.expansion_scope {
                macro_expand::ExpansionScope::Workspace => workspace_cut
                    .as_ref()
                    .is_some_and(|(cut_index, _)| index >= cut_index),
                macro_expand::ExpansionScope::Dependency { package_slot } => {
                    guard_cut
                        .as_ref()
                        .is_some_and(|(cut_index, _)| index >= cut_index)
                        || package_cuts
                            .get(package_slot)
                            .and_then(|cut| cut.as_ref())
                            .is_some_and(|(cut_index, _)| index >= cut_index)
                }
            }
        })
        .map(|(index, _)| index)
        .collect();
    let repair_decisions = &decisions;
    let repaired = stats::time_phase("expansion_repair", || {
        let mut repaired = Vec::with_capacity(repair_targets.len());
        let mut requests = Vec::new();
        let mut local = Vec::new();
        for &index in &repair_targets {
            let (path, task) = &tasks[index];
            let closed = match task.expansion_scope {
                macro_expand::ExpansionScope::Workspace => &repair_decisions.workspace_closed,
                macro_expand::ExpansionScope::Dependency { .. } => &repair_decisions.dep_closed,
            };
            let table = repair_decisions.repair_tables.get(path).unwrap_or(closed);
            match task.parse_id {
                Some(parse_id) => requests.push((
                    index,
                    parse_id,
                    (*task).clone(),
                    std::sync::Arc::clone(table),
                )),
                None => local.push((index, path.clone(), task, table)),
            }
        }
        for (index, result) in pool.analyze_batch(requests, analysis_root) {
            let (path, task) = &tasks[index];
            let result = result.map_err(|message| {
                Box::new(Diagnostic {
                    kind: "parse".to_string(),
                    message,
                    package_path: Some(task.package_ctx.crate_name.clone()),
                    file_path: Some(path.clone()),
                    position: None,
                })
            });
            repaired.push((index, result));
        }
        for (index, path, task, table) in local {
            repaired.push((index, analyze(&path, task, table, false)));
        }
        repaired
    });
    for (index, result) in repaired {
        slots[index] = Some((result, true));
    }
    let mut parsed = Vec::with_capacity(slots.len());
    for (result, _) in slots.into_iter().flatten() {
        match result {
            Ok(file) => parsed.push(file),
            Err(diagnostic) => diagnostics.push(*diagnostic),
        }
    }
    parsed.sort_by(|left, right| left.file.path.cmp(&right.file.path));
    pool.fill_api_facts(
        &mut parsed,
        analysis_tasks,
        analysis_root,
        api_facts_enabled,
    );
    let world = stats::time_phase("typed_receivers", || {
        typed_receivers::find_uses(&mut parsed, analysis_tasks, analysis_root, metadata, pool)
    });
    pool.release_parsed();
    (parsed, decisions, world)
}

/// The macro table state each file was analysed with, so a file read again
/// later expands what it expanded the first time.
///
/// The files of a budget before the file where that budget was crossed
/// expanded under the table the pass was given, the file itself under a
/// table charged with the work before it, and the files after it under a
/// table that expands nothing. Paths compare as the pass sorted them. The
/// repair tables are kept by path, so a reading of a cut file gets the state
/// its repair ran with: a table rebuilt from the cut totals alone would
/// forget the charges the repair already made.
pub(crate) struct ExpansionDecisions {
    pub(crate) open: std::sync::Arc<macro_expand::MacroScopeTable>,
    /// The analyzed project's own cut.
    pub(crate) workspace_cut: Option<ExpansionCut>,
    /// The run-wide guard's cut over the dependency files.
    pub(crate) guard_cut: Option<ExpansionCut>,
    /// One cut per dependency package, indexed by the package slot.
    pub(crate) package_cuts: Vec<Option<ExpansionCut>>,
    /// The table each cut file was analysed with, by the file's relative
    /// path.
    pub(crate) repair_tables: HashMap<String, std::sync::Arc<macro_expand::MacroScopeTable>>,
    /// A table whose dependency budgets all expand nothing, for the files
    /// past their cuts.
    pub(crate) dep_closed: std::sync::Arc<macro_expand::MacroScopeTable>,
    /// A table whose workspace budget expands nothing.
    pub(crate) workspace_closed: std::sync::Arc<macro_expand::MacroScopeTable>,
}

pub(crate) struct ExpansionCut {
    /// The relative path of the file where the budget was crossed.
    pub(crate) path: String,
}

impl ExpansionDecisions {
    /// The table the file of `scope` at the relative path `path` was
    /// analysed with.
    pub(crate) fn table_for(
        &self,
        path: &str,
        scope: macro_expand::ExpansionScope,
    ) -> std::sync::Arc<macro_expand::MacroScopeTable> {
        // A cut file reads the table its repair ran with.
        if let Some(table) = self.repair_tables.get(path) {
            return std::sync::Arc::clone(table);
        }
        match scope {
            macro_expand::ExpansionScope::Workspace => match self.workspace_cut.as_ref() {
                Some(cut) if path >= cut.path.as_str() => {
                    std::sync::Arc::clone(&self.workspace_closed)
                }
                _ => std::sync::Arc::clone(&self.open),
            },
            macro_expand::ExpansionScope::Dependency { package_slot } => {
                let past_guard = self
                    .guard_cut
                    .as_ref()
                    .is_some_and(|cut| path >= cut.path.as_str());
                let past_package = self
                    .package_cuts
                    .get(package_slot)
                    .and_then(|cut| cut.as_ref())
                    .is_some_and(|cut| path >= cut.path.as_str());
                if past_guard || past_package {
                    std::sync::Arc::clone(&self.dep_closed)
                } else {
                    std::sync::Arc::clone(&self.open)
                }
            }
        }
    }
}

/// Analyzes one file from the text discovery read, parsing it here so a
/// fallback path (a cache-loaded file re-analyzed by the repair pass, or the
/// body stage) still reports its own read and parse counts.
pub(crate) fn analyze_file(
    task: &FileAnalysisTask,
    root: &Path,
    texts: &FileTexts,
    macro_table: &std::sync::Arc<macro_expand::MacroScopeTable>,
    phase: stats::FileWorkPhase,
) -> Result<AnalyzedFile> {
    let FileAnalysisTask {
        path: file_path,
        source_slot,
        ..
    } = task;
    // Discovery read the file once and left the text here; only a file it
    // could not read is read again, so the failure is reported as before.
    let source = match texts.take(*source_slot) {
        Some(source) => source,
        None => {
            phase.count_read();
            fs::read_to_string(file_path)
                .with_context(|| format!("failed to read {}", file_path.display()))?
        }
    };
    let syntax = nesting::parse_file(&source)
        .map_err(|reason| anyhow::anyhow!("failed to parse {}: {reason}", file_path.display()))?;
    phase.count_parsed();
    analyze_parsed(task, root, &syntax, macro_table)
}

/// Lowers one parsed file into its analyzed form. The syntax tree stays on
/// the thread that parsed it; the owned result is what leaves the worker.
pub(crate) fn analyze_parsed(
    task: &FileAnalysisTask,
    root: &Path,
    syntax: &syn::File,
    macro_table: &std::sync::Arc<macro_expand::MacroScopeTable>,
) -> Result<AnalyzedFile> {
    let FileAnalysisTask {
        package_ctx,
        evaluator,
        path: file_path,
        module_path,
        crate_path,
        collect_bodies,
        record_id_components,
        expansion_scope,
        memory_apis,
        ..
    } = task;
    // All of the workspace's code is reached; a dependency's bodies count
    // one function at a time, once the body stage reads them.
    let body_names = match (package_ctx.workspace_member, *collect_bodies) {
        (true, _) => crate_reach::BodyNames::WithItems,
        (false, true) => crate_reach::BodyNames::PerFunction,
        (false, false) => crate_reach::BodyNames::Skipped,
    };
    let crate_names = crate_reach::FileNames::of(syntax, evaluator, body_names);
    EXPANDED_VALUES.with(|values| values.borrow_mut().clear());
    EXPANSION_SEQUENCE.with(|sequence| sequence.set(0));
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
        *expansion_scope,
        std::sync::Arc::clone(memory_apis),
    );
    collector.record_id_components = *record_id_components;
    // The task's cfg environment is shared across the package's files, so the
    // collector holds a handle rather than a copy.
    collector.visit_file(syntax);

    // The per-file `imports`/`declarations`/`usages`/`security_signals` are
    // deliberately left empty: the canonical copies are the flattened top-level
    // report collections (each item carries its `file_path`), and the report
    // finalizer clears these anyway. Populating them held a second copy of all
    // per-file evidence for the whole run. The compiler backend still fills them
    // on its own path, which merges into the same top-level arrays.
    let model = if package_ctx.workspace_member {
        typed_receivers::read_model(syntax, evaluator, &collector.expansions)
    } else {
        Default::default()
    };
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
        target_kind: None,
    };

    Ok(AnalyzedFile {
        file,
        crypto_consts: collector.crypto_scope.consts,
        crypto_pending: collector.crypto_scope.pending,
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
        static_names: collector.static_names,
        global_writes: collector.global_writes,
        unsafe_impl_facts: collector.unsafe_impl_facts,
        memory_api_signals: collector.memory_api_signals,
        api_facts: crate::api_discovery::ApiDiscoveryFacts::default(),
        id_components: collector.id_components,
        crate_names,
        model,
        expansions: collector.expansions,
        crate_uses: Default::default(),
    })
}
