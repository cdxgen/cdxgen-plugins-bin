use super::*;

/// Methods that store a value into a once-initialized global: `set` takes the
/// value, `get_or_init`/`get_or_try_init` take a closure whose result is
/// stored (the collector records such a closure argument as a call of the
/// closure's record, so its returned sources evaluate like a value).
pub(crate) const STATIC_STORE_METHODS: &[&str] = &["set", "get_or_init", "get_or_try_init"];

/// One source a global carrier was seeded with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StaticSeed {
    pub(crate) category: String,
    /// `NAME.set`, `NAME.get_or_init`, ..: how the source got in.
    pub(crate) via: String,
    /// The storing call, in the storing function's file.
    pub(crate) position: Position,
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
pub(crate) fn infer_static_source_seeds(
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

/// The global an operation stores into, in either of the shapes the static
/// seeding reads: an assignment to the name, or a store method on it.
pub(crate) fn global_stored_to(operation: &Operation) -> Option<&str> {
    match operation {
        Operation::Assign { target, .. } | Operation::AssignDeref { target, .. } => {
            is_global_name(target).then_some(target.as_str())
        }
        Operation::Expr(expr) | Operation::Return(expr) => {
            static_store(expr).map(|(name, _, _, _)| name)
        }
        Operation::AssignField { .. } => None,
    }
}

/// Whether a binding name is a global's: UPPERCASE-initial, the naming
/// convention a `static` owes, and not a field path.
pub(crate) fn is_global_name(name: &str) -> bool {
    !name.contains('.') && name.chars().next().is_some_and(char::is_uppercase)
}

/// The first call position inside an expression, for placing a seed.
pub(crate) fn first_call_position(expr: &SimpleExpr) -> Option<Position> {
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
pub(crate) fn global_behind_guards(expr: &SimpleExpr) -> Option<&str> {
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
pub(crate) fn static_store(expr: &SimpleExpr) -> Option<(&str, &str, SimpleExpr, &Position)> {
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
pub(crate) fn first_named_use(operations: &[Operation], name: &str) -> Option<Position> {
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
pub(crate) fn infer_summaries(
    functions: &[FunctionRecord],
    tables: &CallTables,
    indexes: &TypeIndexes<'_>,
) -> Vec<FunctionSummary> {
    infer_summaries_counted(functions, tables, indexes).0
}

/// [`infer_summaries`], also returning how many function evaluations the
/// fixpoint took.
pub(crate) fn infer_summaries_counted(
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
pub(crate) fn summary_dependencies(
    function: &FunctionRecord,
    tables: &CallTables,
) -> BTreeSet<u32> {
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
pub(crate) fn join_origins_at(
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
pub(crate) fn join_witnesses_at(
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
pub(crate) fn join_abstract_env(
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
pub(crate) fn join_concrete_env(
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
pub(crate) fn join_abstract_env_dirty(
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
pub(crate) fn join_concrete_env_dirty(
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
pub(crate) enum AbstractOrigin {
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
pub(crate) struct Categories {
    /// Id -> category text, in sorted string order.
    pub(crate) names: Vec<String>,
    pub(crate) ids: HashMap<String, u32>,
}

impl Categories {
    pub(crate) fn build(functions: &[FunctionRecord], patterns: &DataFlowPatternSet) -> Self {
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
    pub(crate) fn id(&self, name: &str) -> u32 {
        *self
            .ids
            .get(name)
            .expect("a source category outside the interned universe")
    }

    /// The text of `id`.
    pub(crate) fn name(&self, id: u32) -> &str {
        self.names[id as usize].as_str()
    }
}

pub(crate) fn summarize_function(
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
pub(crate) fn summarize_in_context(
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
pub(crate) fn written_binding<'e>(
    arg: &'e SimpleExpr,
    function: &FunctionRecord,
) -> Option<&'e str> {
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
pub(crate) fn record_summary_write(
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
pub(crate) fn field_writable_param(function: &FunctionRecord, binding: &str) -> Option<usize> {
    let index = function.params.iter().position(|param| param == binding)?;
    function
        .param_types
        .get(index)
        .is_some_and(|ty| ty.replace(' ', "").starts_with("&mut"))
        .then_some(index)
}

/// Records origins poured into `binding.field`, in the summary when `binding`
/// is one of the function's own caller-visible parameters.
pub(crate) fn record_summary_field_write(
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
pub(crate) fn summary_write_binding<'e>(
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
pub(crate) fn container_write_receiver(receiver: &SimpleExpr) -> Option<(&str, Option<&str>)> {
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
pub(crate) fn apply_summary_call_writes(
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

pub(crate) fn eval_abstract_expr(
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
