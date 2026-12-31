use super::*;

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
pub(crate) struct CallTables<'a> {
    /// Package path -> callee text -> position of the local function the
    /// call resolves to, `None` when the call is external.
    pub(crate) targets: HashMap<String, HashMap<String, Option<u32>>>,
    /// Callee text -> source category of the first matching source pattern.
    pub(crate) sources: HashMap<String, Option<String>>,
    /// Callee texts that match a passthrough pattern.
    pub(crate) passthroughs: HashSet<String>,
    /// Callee text -> the sink patterns matching it by name, in pattern
    /// order. The receiver-type and context checks read the argument list
    /// and the receiver type, so they stay per call site.
    pub(crate) sink_candidates: HashMap<String, Vec<usize>>,
    /// Callee texts matching a sanitizer pattern.
    pub(crate) sanitizers: HashSet<String>,
    pub(crate) functions: &'a [FunctionRecord],
    pub(crate) local_index: &'a HashMap<String, Vec<String>>,
    pub(crate) patterns: &'a DataFlowPatternSet,
    /// Function position by declaration id, for the direct resolution of a
    /// callee the build never saw.
    pub(crate) position: HashMap<&'a str, u32>,
    /// (caller declaration id, callee text) -> the trait-impl methods the
    /// caller's calls of that text resolve to, by position: a fully
    /// qualified call by the self type and trait arguments it wrote, a
    /// method call by its receiver's type, trait bound or trait-object
    /// arguments (see [`build_site_targets`]). Keyed per caller, so the same
    /// text in two functions keeps two answers.
    pub(crate) site_targets: HashMap<(String, String), Vec<u32>>,
    /// The run's interned source categories (see [`Categories`]).
    pub(crate) categories: Categories,
}

/// Every callee text an expression names, in its own walk order.
pub(crate) fn collect_callee_texts(expr: &SimpleExpr, out: &mut Vec<String>) {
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
pub(crate) fn joined_callee_summary_indexed(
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
pub(crate) fn joined_callee_summary_keyed(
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
pub(crate) fn is_site_resolved_call(call: &SimplifiedCall, trait_index: &TraitImplIndex) -> bool {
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
///
/// `position` addresses the records a target may be. The ceiling keeps the
/// first `max_call_candidates` of the candidates in record order, and `rank`,
/// when given, is that order over a longer list than `position` covers: the
/// ceiling is applied over the candidates `rank` knows, and the ones `position`
/// does not hold are dropped after. A caller whose `position` leaves out the
/// records that have no body passes the order of all of them, so the ceiling
/// cuts the same candidates it would have cut had every record a body.
pub(crate) fn build_site_targets<'a, 'f>(
    functions: impl IntoIterator<Item = &'f FunctionRecord>,
    position: &HashMap<&str, u32>,
    rank: Option<&HashMap<&str, u32>>,
    trait_index: &'a TraitImplIndex,
    indexes: &TypeIndexes<'_>,
    max_call_candidates: usize,
) -> HashMap<(String, String), Vec<u32>> {
    let mut site_targets: HashMap<(String, String), Vec<u32>> =
        HashMap::with_hasher(Default::default());
    let mut impl_lists: HashMap<&'a str, MethodImplLists<'a>> =
        HashMap::with_hasher(Default::default());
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
            let positions: Vec<u32> = match rank {
                None => {
                    let mut positions: Vec<u32> = ids
                        .iter()
                        .filter_map(|id| position.get(id.as_str()).copied())
                        .collect();
                    positions.sort_unstable();
                    positions.dedup();
                    if max_call_candidates > 0 {
                        positions.truncate(max_call_candidates);
                    }
                    positions
                }
                Some(rank) => {
                    let mut ranked: Vec<(u32, &str)> = ids
                        .iter()
                        .filter_map(|id| rank.get(id.as_str()).map(|rank| (*rank, id.as_str())))
                        .collect();
                    ranked.sort_unstable();
                    ranked.dedup();
                    if max_call_candidates > 0 {
                        ranked.truncate(max_call_candidates);
                    }
                    ranked
                        .into_iter()
                        .filter_map(|(_, id)| position.get(id).copied())
                        .collect()
                }
            };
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

/// Adds the bodies that the traits of the workspace provide to the targets of
/// the calls that may run them. The name index does not have these bodies, so
/// only a call whose types name one reaches it. `by_name` gives the function
/// that a text names otherwise.
///
/// The key is the text of a call, so all calls of one text in a function share
/// their targets. The provided body is the only target when each of them runs
/// it. The operations of a function can have those of its closures, so a call of
/// the same text in a closure of the file counts as one of the function.
fn add_provided_targets(
    site_targets: &mut HashMap<(String, String), Vec<u32>>,
    functions: &[FunctionRecord],
    by_name: impl Fn(&str, &str) -> Option<u32>,
) {
    let mut bodies: HashMap<(&str, usize, usize), u32> = HashMap::default();
    for (index, function) in functions.iter().enumerate() {
        if function.is_provided {
            let at = &function.declaration.position;
            bodies.insert((&function.file_path, at.line, at.column), index as u32);
        }
    }
    if bodies.is_empty() {
        return;
    }
    let body_of = |call: &SimplifiedCall| {
        let (file, (line, column), is_exact) = match &call.local_targets {
            LocalTargets::Provided(body) => (&body.file, body.at, false),
            LocalTargets::One(file, at) => (file, *at, true),
            _ => return None,
        };
        let place = (file.as_str(), line as usize, column as usize);
        bodies.get(&place).map(|&body| (body, is_exact))
    };
    let text_of = |call: &SimplifiedCall| {
        let text = call.method_name.as_ref();
        text.unwrap_or(&call.callee_text).clone()
    };
    let mut in_closures: HashSet<(&str, String)> = HashSet::default();
    for function in functions {
        if function.declaration.kind == "closure" {
            let others = function.direct_calls.iter().filter(|call| !call.is_value);
            let others = others.filter(|call| !matches!(body_of(call), Some((_, true))));
            in_closures.extend(others.map(|call| (&*function.file_path, text_of(call))));
        }
    }
    for function in functions {
        // The bodies by the text of the call, and whether each call runs one.
        let mut found: BTreeMap<String, (BTreeSet<u32>, bool)> = BTreeMap::new();
        for call in &function.direct_calls {
            if let Some((body, _)) = body_of(call).filter(|_| !call.is_value) {
                let (targets, _) = found.entry(text_of(call)).or_insert_with(|| {
                    let has_other = in_closures.contains(&(&*function.file_path, text_of(call)));
                    (BTreeSet::new(), !has_other)
                });
                targets.insert(body);
            }
        }
        if found.is_empty() {
            continue;
        }
        for call in function.direct_calls.iter().filter(|call| !call.is_value) {
            if !matches!(body_of(call), Some((_, true)))
                && let Some((_, is_exact)) = found.get_mut(&text_of(call))
            {
                *is_exact = false;
            }
        }
        for (text, (mut targets, is_exact)) in found {
            let key = (function.declaration.id.clone(), text);
            if !is_exact {
                match site_targets.get(&key) {
                    Some(others) => targets.extend(others),
                    None => targets.extend(by_name(&key.1, &function.package_path)),
                }
            }
            site_targets.insert(key, targets.into_iter().collect());
        }
    }
}

/// The trait-impl methods named `method` that a call on a receiver of
/// `receiver_type` may reach: for a generic parameter, the impls of the
/// traits it is bounded by; for a trait (a trait object or `impl Trait`),
/// that trait's impls whose arguments fit the object's written ones; for
/// any other type, the impls for that type. Empty when none fits.
pub(crate) fn method_call_impl_targets<'a>(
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
pub(crate) struct MethodImplLists<'a> {
    pub(crate) by_trait: HashMap<&'a str, Vec<&'a String>>,
    pub(crate) by_self_type: HashMap<String, Vec<&'a String>>,
}

impl<'a> MethodImplLists<'a> {
    pub(crate) fn build(ids: &'a [String], trait_index: &'a TraitImplIndex) -> Self {
        let mut by_trait: HashMap<&str, Vec<&String>> = HashMap::with_hasher(Default::default());
        let mut by_self_type: HashMap<String, Vec<&String>> =
            HashMap::with_hasher(Default::default());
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
    pub(crate) fn build(
        functions: &'a [FunctionRecord],
        static_initializers: &[StaticInitializer],
        local_index: &'a HashMap<String, Vec<String>>,
        patterns: &'a DataFlowPatternSet,
        trait_index: &TraitImplIndex,
        indexes: &TypeIndexes<'_>,
        rank: Option<&HashMap<&str, u32>>,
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
        let mut targets: HashMap<String, HashMap<String, Option<u32>>> =
            HashMap::with_hasher(Default::default());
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
        let mut sources = HashMap::with_hasher(Default::default());
        let mut passthroughs = HashSet::with_hasher(Default::default());
        let mut sink_candidates = HashMap::with_hasher(Default::default());
        let mut sanitizers = HashSet::with_hasher(Default::default());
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

        let mut site_targets = build_site_targets(
            functions,
            &position,
            rank,
            trait_index,
            indexes,
            max_call_candidates,
        );
        add_provided_targets(&mut site_targets, functions, |callee, package_path| {
            let id = resolve_call_target(callee, package_path, local_index, None)?;
            position.get(id.as_str()).copied()
        });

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
    pub(crate) fn resolve_target(&self, callee: &str, package_path: &str) -> Option<u32> {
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
    pub(crate) fn resolve_target_all(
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
    pub(crate) fn target_label(
        &self,
        callee: &str,
        package_path: &str,
        caller_decl: &str,
    ) -> String {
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
    pub(crate) fn target_id(&self, position: u32) -> &'a str {
        self.functions[position as usize].declaration.id.as_str()
    }

    /// The qualified name of the function at `position`.
    pub(crate) fn target_qualified(&self, position: u32) -> &'a str {
        self.functions[position as usize]
            .declaration
            .qualified_name
            .as_str()
    }

    /// Whether the build matched `normalized` against the patterns. Every
    /// callee text the operations write was matched; any other text is
    /// matched on demand by the lookups below, so a lookup never answers
    /// "no match" just because the build did not see the text.
    pub(crate) fn matched(&self, normalized: &str) -> bool {
        self.sources.contains_key(normalized)
    }

    /// The category of the first source pattern `callee` matches.
    pub(crate) fn source_match(&self, callee: &str) -> Option<SourcePatternMatch> {
        let normalized = normalized_callee(callee)?;
        match self.sources.get(normalized.as_ref()) {
            Some(category) => category.as_ref().map(|category| SourcePatternMatch {
                category: category.clone(),
            }),
            None => find_source_pattern(normalized.as_ref(), &self.patterns.sources),
        }
    }

    /// Whether `callee` matches a passthrough pattern.
    pub(crate) fn is_passthrough(&self, callee: &str) -> bool {
        normalized_callee(callee).is_some_and(|normalized| {
            if self.matched(normalized.as_ref()) {
                self.passthroughs.contains(normalized.as_ref())
            } else {
                has_passthrough_pattern(normalized.as_ref(), &self.patterns.passthroughs)
            }
        })
    }

    /// Whether `callee` matches a sanitizer pattern.
    pub(crate) fn is_sanitizer(&self, callee: &str) -> bool {
        normalized_callee(callee).is_some_and(|normalized| {
            if self.matched(normalized.as_ref()) {
                self.sanitizers.contains(normalized.as_ref())
            } else {
                is_sanitizer_call(normalized.as_ref())
            }
        })
    }

    /// The sink patterns `normalized` matches by name, in pattern order.
    pub(crate) fn sink_candidates_for(&self, normalized: &str) -> std::borrow::Cow<'_, [usize]> {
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
    pub(crate) fn sink_match(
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
    pub(crate) fn sink_blocked_on_receiver(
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
    pub(crate) fn unconfident_sql_match(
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
pub(crate) fn normalized_callee(callee: &str) -> Option<std::borrow::Cow<'_, str>> {
    if callee.is_empty() {
        return None;
    }
    Some(if callee.contains(' ') {
        std::borrow::Cow::Owned(callee.replace(' ', ""))
    } else {
        std::borrow::Cow::Borrowed(callee)
    })
}

pub(crate) fn find_source_pattern(
    callee: &str,
    patterns: &[DataFlowPattern],
) -> Option<SourcePatternMatch> {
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
pub(crate) fn receiver_type_matches(
    pattern: &DataFlowPattern,
    receiver_type: Option<&str>,
) -> bool {
    match pattern.receiver_type.as_deref() {
        None => true,
        Some(required) => receiver_type == Some(required),
    }
}

/// The pseudo-callee a `format!` lowers to when its template reads as SQL.
/// A query sink whose context names no database (`conn.query_drop(q)`, with
/// `conn` untyped) still fires for a value built from such a template: the
/// witness path passes through this node, which is the injection shape.
pub(crate) const SQL_TEMPLATE_CALLEE: &str = "format!#sql";

pub(crate) fn sink_pattern_context_confident(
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

pub(crate) fn sqlish_symbol(symbol: &str) -> bool {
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

pub(crate) fn simple_expr_looks_sqlish(expr: &SimpleExpr) -> bool {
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

pub(crate) fn has_passthrough_pattern(callee: &str, patterns: &[DataFlowPattern]) -> bool {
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
pub(crate) fn pattern_matches_callee(normalized_callee: &str, pattern: &str) -> bool {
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

pub(crate) fn normalize_pattern_text(value: &str) -> String {
    value.replace(' ', "")
}
