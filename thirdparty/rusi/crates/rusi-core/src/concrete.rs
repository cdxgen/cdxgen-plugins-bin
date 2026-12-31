use super::*;

/// The workspace-wide type indexes the passes consult, grouped so builder
/// signatures stay readable.
pub(crate) struct TypeIndexes<'a> {
    /// `"<TypeToken>::<field>" -> field's type token`, so a receiver-typed
    /// pattern can be evaluated: a pattern restricted to `Command::arg` must
    /// know what `cmd` is.
    pub(crate) field_types: &'a HashMap<String, String>,
    /// `"<TypeToken>::<field>" -> field's element type token`, for container
    /// fields whose elements dispatch (`handlers: Vec<Box<dyn Handler>>`).
    pub(crate) field_element_types: &'a HashMap<String, String>,
    pub(crate) return_types: &'a ReturnTypeIndex,
}

pub(crate) struct DataFlowBuilder<'a> {
    pub(crate) mode: &'a str,
    // Borrowed rather than owned: the parallel data-flow pass constructs one
    // builder per function, and cloning the whole pattern set + per-function
    // summary map into every builder was an O(n²) allocation that dominated
    // peak memory on large whole-program targets (RC-4/RC-5). Sharing immutable
    // references keeps a single copy across all workers.
    pub(crate) patterns: &'a DataFlowPatternSet,
    pub(crate) summaries: &'a BTreeMap<String, FunctionSummary>,
    pub(crate) function_map: &'a HashMap<String, &'a FunctionRecord>,
    pub(crate) indexes: &'a TypeIndexes<'a>,
    /// Sources poured into global carriers anywhere in the analysis
    /// (`TOKEN.set(env::var(..))`), keyed by the static's name: reads of the
    /// same name carry them in every function.
    pub(crate) static_source_seeds: &'a HashMap<String, Vec<StaticSeed>>,
    /// Per-run call resolution and pattern matches, built once before the
    /// fixpoint (see [`CallTables`]).
    pub(crate) tables: &'a CallTables<'a>,
    /// Contextual re-summaries computed while materializing the current
    /// function, keyed on callee position and the receiver type that was
    /// missing from the callee's own summary.
    pub(crate) contextual_memo: HashMap<(u32, String), FunctionSummary>,
    /// Type bindings of the function currently being materialized.
    pub(crate) current_bindings: HashMap<String, String>,
    pub(crate) nodes: IndexMap<String, DataFlowNode>,
    pub(crate) edges: IndexMap<String, DataFlowEdge>,
    pub(crate) slices: IndexMap<String, DataFlowSlice>,
    pub(crate) missing_passthrough_call_counts: HashMap<String, usize>,
    /// Whether the operation being materialized is on the walk that emits
    /// (see [`run_operations`]). The walks that bring a loop to its fixpoint
    /// only compute states: they record no node, edge, slice or count, so
    /// every one of those comes from the fixpoint, once per operation.
    pub(crate) emitting: bool,
}

impl<'a> DataFlowBuilder<'a> {
    pub(crate) fn new(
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
            contextual_memo: HashMap::with_hasher(Default::default()),
            current_bindings: HashMap::with_hasher(Default::default()),
            nodes: IndexMap::new(),
            edges: IndexMap::new(),
            slices: IndexMap::new(),
            missing_passthrough_call_counts: HashMap::with_hasher(Default::default()),
            emitting: true,
        }
    }

    pub(crate) fn record_node(&mut self, node: &DataFlowNode) {
        if self.emitting {
            self.nodes.insert(node.id.clone(), node.clone());
        }
    }

    pub(crate) fn record_edge(&mut self, edge: &DataFlowEdge) {
        if self.emitting {
            self.edges.insert(edge.id.clone(), edge.clone());
        }
    }

    pub(crate) fn materialize_function(&mut self, function: &FunctionRecord) {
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
    pub(crate) fn materialize_operation(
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
    pub(crate) fn eval_concrete_expr(
        &mut self,
        function: &FunctionRecord,
        expr: &SimpleExpr,
        env: &FunctionEnv<ConcreteTaint>,
    ) -> ConcreteTaint {
        self.eval_concrete_expr_inner(function, expr, env).bounded()
    }

    pub(crate) fn eval_concrete_expr_inner(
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

    pub(crate) fn new_source_path(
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
    pub(crate) fn new_source_path_with_properties(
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

    pub(crate) fn emit_sink_slices(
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
                    cfg_disabled: false,
                });
        }
    }

    pub(crate) fn finish(self) -> DataFlowEvidence {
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

    pub(crate) fn merge_materialized(&mut self, other: DataFlowBuilder<'a>) {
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
pub(crate) const FORWARDED_HEADER_LITERALS: &[&str] = &[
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
pub(crate) fn canonical_forwarded_header(text: &str) -> Option<&'static str> {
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
pub(crate) fn receiver_from(receiver: &SimpleExpr, method: &str, field: &str) -> bool {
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
pub(crate) fn forwarded_method_source(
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
