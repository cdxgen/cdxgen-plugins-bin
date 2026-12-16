use super::*;

pub(crate) fn build_trait_impl_index(analyzed_files: &[AnalyzedFile]) -> TraitImplIndex {
    let mut trait_to_impl_methods: HashMap<String, Vec<String>> =
        HashMap::with_hasher(Default::default());
    let mut method_to_impls: HashMap<String, Vec<String>> =
        HashMap::with_hasher(Default::default());
    let mut blanket_method_to_impls: HashMap<String, Vec<String>> =
        HashMap::with_hasher(Default::default());
    let mut non_object_safe: HashMap<String, Vec<String>> =
        HashMap::with_hasher(Default::default());
    let mut method_impls: HashMap<String, ImplMethodFacts> =
        HashMap::with_hasher(Default::default());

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

/// Everything call resolution reads that is built from the whole set of
/// function records rather than from one caller: the name indexes, the id
/// handles, the per-record name facts, and the trait-impl candidate lists as
/// handles.
///
/// The records are borrowed, so the tables describe one fixed list of
/// declarations. A record's body does not enter any of them, which is what
/// lets the body stage resolve the calls of a function whose body arrives
/// after the tables were built.
pub(crate) struct CallResolutionTables<'a> {
    pub(crate) local_index: HashMap<String, Vec<u32>>,
    pub(crate) return_types: ReturnTypeIndex,
    pub(crate) interner: FunctionIdInterner<'a>,
    pub(crate) name_facts: Vec<FunctionNameFacts<'a>>,
    pub(crate) trait_method_candidates: HashMap<&'a str, std::sync::Arc<Vec<u32>>>,
    pub(crate) blanket_method_candidates: HashMap<&'a str, std::sync::Arc<Vec<u32>>>,
    pub(crate) trait_dispatch_sets: HashMap<&'a str, std::sync::Arc<HashSet<u32>>>,
    /// A candidate's decl id back to its qualified name, so truncated
    /// candidate lists sort by it.
    pub(crate) id_to_qualified: HashMap<&'a str, &'a str>,
    /// Method name -> its local and trait candidate handles, built once per
    /// call-graph build and shared by all workers.
    pub(crate) method_candidates: HashMap<String, MethodCandidates>,
}

impl<'a> CallResolutionTables<'a> {
    pub(crate) fn build(functions: &'a [FunctionRecord], trait_index: &'a TraitImplIndex) -> Self {
        let local_index = build_local_position_index(functions);
        let return_types = ReturnTypeIndex::build(functions);
        // The resolution paths carry id handles; the interner holds their
        // texts and the position of each id that names a record.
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
        let id_to_qualified: HashMap<&str, &str> = functions
            .iter()
            .map(|f| {
                (
                    f.declaration.id.as_str(),
                    f.declaration.qualified_name.as_str(),
                )
            })
            .collect();
        let empty_types: HashMap<String, String> = HashMap::default();
        let empty_locals: HashSet<String> = HashSet::default();
        let empty_returns = ReturnTypeIndex::default();
        let context = ResolutionContext {
            local_index: &local_index,
            trait_index,
            trait_method_candidates: &trait_method_candidates,
            blanket_method_candidates: &blanket_method_candidates,
            trait_dispatch_sets: &trait_dispatch_sets,
            interner: &interner,
            name_facts: &name_facts,
            field_types: &empty_types,
            field_element_types: &empty_types,
            return_types: &empty_returns,
            local_types: &empty_locals,
        };
        let mut methods = HashSet::default();
        for function in functions {
            for call in &function.direct_calls {
                if let Some(method) = call.method_name.as_deref() {
                    methods.insert(method.to_string());
                }
            }
        }
        let method_candidates = methods
            .into_iter()
            .map(|method| {
                let candidates = build_method_candidates(&method, &context);
                (method, candidates)
            })
            .collect();
        Self {
            local_index,
            return_types,
            interner,
            name_facts,
            trait_method_candidates,
            blanket_method_candidates,
            trait_dispatch_sets,
            id_to_qualified,
            method_candidates,
        }
    }
}

/// The ceilings on the candidate edges one ambiguous call site emits: one for
/// call sites in workspace functions, one for call sites in dependency
/// functions. Only a dependency function that has a body has call sites, so
/// without `security-deps` the second never applies.
pub(crate) struct CandidateCaps<'a> {
    pub(crate) workspace: usize,
    pub(crate) dependency: usize,
    /// The crate names of the workspace's own packages. `None` applies the
    /// workspace ceiling to every call site.
    pub(crate) workspace_packages: Option<&'a HashSet<String>>,
}

impl CandidateCaps<'_> {
    pub(crate) fn of(&self, function: &FunctionRecord) -> (usize, bool) {
        match self.workspace_packages {
            Some(packages) if !packages.contains(&function.package_path) => (self.dependency, true),
            _ => (self.workspace, false),
        }
    }
}

/// Builds the call graph one function at a time.
///
/// [`build_call_graph`] feeds it every record. The body stage feeds it each
/// dependency function as its body arrives, and reads back the functions the
/// emitted edges name, which is how it finds the next functions to lower.
pub(crate) struct CallGraphBuilder<'a> {
    pub(crate) functions: &'a [FunctionRecord],
    pub(crate) tables: std::sync::Arc<CallResolutionTables<'a>>,
    pub(crate) trait_index: &'a TraitImplIndex,
    pub(crate) field_types: &'a HashMap<String, String>,
    pub(crate) field_element_types: &'a HashMap<String, String>,
    pub(crate) local_types: &'a HashSet<String>,
    pub(crate) type_scopes: &'a HashMap<String, TypeScope>,
    pub(crate) caps: CandidateCaps<'a>,
    // Per-function receiver-type bindings, keyed by declaration id, so two
    // records that share an id (one function under two cfg gates) read the
    // bindings the first of them produced. Computed lazily because most
    // functions never benefit (no method calls).
    pub(crate) type_bindings_cache: HashMap<String, HashMap<String, String>>,
    // Element types of a function's own bindings, consulted when an indexed
    // receiver (`stores[i]`) dispatches on the element rather than the
    // container.
    pub(crate) element_bindings_cache: HashMap<String, HashMap<String, String>>,
    // Bindings whose written type is a trait object. Only these may take the
    // `dyn` dispatch path: the same reduced token also stands for an
    // `impl Trait` parameter, which dispatches statically. The written type
    // text travels alongside, because its generic arguments are what
    // disambiguates the impls of the trait.
    pub(crate) dyn_bindings_cache: HashMap<String, HashSet<String>>,
    pub(crate) dyn_type_texts_cache: HashMap<String, HashMap<String, String>>,
    pub(crate) nodes: Vec<CallGraphNode>,
    pub(crate) edges: Vec<CallGraphEdge>,
    pub(crate) diagnostics: Vec<Diagnostic>,
    pub(crate) seen_nodes: HashSet<String>,
    // Ambiguous call sites whose candidate list was truncated, reported once
    // in aggregate: one diagnostic per site would itself be tens of
    // thousands of records on a large workspace.
    pub(crate) truncated_sites: usize,
    pub(crate) truncated_candidates: usize,
    pub(crate) dependency_truncated_sites: usize,
    pub(crate) dependency_truncated_candidates: usize,
}

impl<'a> CallGraphBuilder<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        functions: &'a [FunctionRecord],
        trait_index: &'a TraitImplIndex,
        field_types: &'a HashMap<String, String>,
        field_element_types: &'a HashMap<String, String>,
        local_types: &'a HashSet<String>,
        type_scopes: &'a HashMap<String, TypeScope>,
        caps: CandidateCaps<'a>,
    ) -> Self {
        let tables = std::sync::Arc::new(CallResolutionTables::build(functions, trait_index));
        Self::from_tables(
            functions,
            trait_index,
            field_types,
            field_element_types,
            local_types,
            type_scopes,
            caps,
            tables,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_tables(
        functions: &'a [FunctionRecord],
        trait_index: &'a TraitImplIndex,
        field_types: &'a HashMap<String, String>,
        field_element_types: &'a HashMap<String, String>,
        local_types: &'a HashSet<String>,
        type_scopes: &'a HashMap<String, TypeScope>,
        caps: CandidateCaps<'a>,
        tables: std::sync::Arc<CallResolutionTables<'a>>,
    ) -> Self {
        Self {
            functions,
            tables,
            trait_index,
            field_types,
            field_element_types,
            local_types,
            type_scopes,
            caps,
            type_bindings_cache: HashMap::with_hasher(Default::default()),
            element_bindings_cache: HashMap::with_hasher(Default::default()),
            dyn_bindings_cache: HashMap::with_hasher(Default::default()),
            dyn_type_texts_cache: HashMap::with_hasher(Default::default()),
            nodes: Vec::new(),
            edges: Vec::new(),
            diagnostics: Vec::new(),
            seen_nodes: HashSet::with_hasher(Default::default()),
            truncated_sites: 0,
            truncated_candidates: 0,
            dependency_truncated_sites: 0,
            dependency_truncated_candidates: 0,
        }
    }

    /// Resolves the calls of `function` and records their edges. Every record
    /// that emitted an edge to a function record appends that record's
    /// position to `targets`, when the caller asked for them.
    pub(crate) fn add_function(
        &mut self,
        function: &FunctionRecord,
        mut targets: Option<&mut Vec<usize>>,
    ) {
        let (max_call_candidates, in_dependency) = self.caps.of(function);
        let Self {
            tables,
            trait_index,
            field_types,
            field_element_types,
            local_types,
            type_scopes,
            type_bindings_cache,
            element_bindings_cache,
            dyn_bindings_cache,
            dyn_type_texts_cache,
            nodes,
            edges,
            diagnostics,
            seen_nodes,
            truncated_sites,
            truncated_candidates,
            dependency_truncated_sites,
            dependency_truncated_candidates,
            ..
        } = self;
        let return_types = &tables.return_types;
        let interner = &tables.interner;
        let id_to_qualified = &tables.id_to_qualified;
        let context = ResolutionContext {
            local_index: &tables.local_index,
            trait_index,
            trait_method_candidates: &tables.trait_method_candidates,
            blanket_method_candidates: &tables.blanket_method_candidates,
            trait_dispatch_sets: &tables.trait_dispatch_sets,
            interner,
            name_facts: &tables.name_facts,
            field_types,
            field_element_types,
            return_types,
            local_types,
        };
        let no_type_scope = TypeScope::default();

        let bindings = type_bindings_cache
            .entry(function.declaration.id.clone())
            .or_insert_with(|| {
                infer_type_bindings(function, field_types, field_element_types, return_types)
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

        let type_scope = type_scopes
            .get(&function.file_path)
            .unwrap_or(&no_type_scope);
        for call in &function.direct_calls {
            let candidates = resolve_call_targets(
                call,
                &function.package_path,
                &function.declaration.qualified_name,
                type_scope,
                &context,
                bindings,
                element_bindings,
                dyn_bindings,
                dyn_type_texts,
                &function.generic_params,
                &tables.method_candidates,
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
                    .or_else(|| {
                        // A prelude function names its standard-library path.
                        (call.method_name.is_none())
                            .then(|| prelude_function_path(&call.callee_text))
                            .flatten()
                            .map(str::to_string)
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
                interner,
                id_to_qualified,
            );
            let emitted_count = emitted.len();
            if emitted_count < candidate_count {
                if in_dependency {
                    *dependency_truncated_sites += 1;
                    *dependency_truncated_candidates += candidate_count - emitted_count;
                } else {
                    *truncated_sites += 1;
                    *truncated_candidates += candidate_count - emitted_count;
                }
            }
            for candidate in emitted {
                if let Some(targets) = targets.as_deref_mut()
                    && let Some(position) = interner.position(candidate.target_id)
                {
                    targets.push(position);
                }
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

    /// Adds the node of a function, if the graph has none for it yet.
    pub(crate) fn add_node(&mut self, function: &FunctionRecord) {
        if self.seen_nodes.insert(function.declaration.id.clone()) {
            self.nodes.push(CallGraphNode {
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
    }

    /// Resolves the given functions on the run worker pool, one function per
    /// work item, sharing the index tables. The partial results merge in input
    /// order so the finished graph is the same as resolving them in a loop.
    pub(crate) fn add_functions_parallel(
        &mut self,
        records: &[&FunctionRecord],
        collect_targets: bool,
    ) -> Vec<usize> {
        if records.is_empty() {
            return Vec::new();
        }
        let tables = std::sync::Arc::clone(&self.tables);
        let functions = self.functions;
        let trait_index = self.trait_index;
        let field_types = self.field_types;
        let field_element_types = self.field_element_types;
        let local_types = self.local_types;
        let type_scopes = self.type_scopes;
        let caps = CandidateCaps {
            workspace: self.caps.workspace,
            dependency: self.caps.dependency,
            workspace_packages: self.caps.workspace_packages,
        };
        // The per-function receiver bindings are cached by declaration id in
        // input order, so two records that share an id read the bindings the
        // first one produced. Compute them here in order, then resolve each
        // function on the pool with its precomputed bindings.
        let return_types = &tables.return_types;
        let mut prepared = Vec::with_capacity(records.len());
        for record in records {
            let id = record.declaration.id.clone();
            let bindings = self
                .type_bindings_cache
                .entry(id.clone())
                .or_insert_with(|| {
                    infer_type_bindings(record, field_types, field_element_types, return_types)
                })
                .clone();
            let element = self
                .element_bindings_cache
                .entry(id.clone())
                .or_insert_with(|| infer_element_bindings(record))
                .clone();
            let dyn_names = self
                .dyn_bindings_cache
                .entry(id.clone())
                .or_insert_with(|| trait_object_binding_names(record))
                .clone();
            let dyn_types = self
                .dyn_type_texts_cache
                .entry(id.clone())
                .or_insert_with(|| trait_object_binding_types(record))
                .clone();
            prepared.push((*record, (bindings, element, dyn_names, dyn_types)));
        }
        let partials = parallel_map_collect(&prepared, |(record, precomputed)| {
            let mut builder = CallGraphBuilder::from_tables(
                functions,
                trait_index,
                field_types,
                field_element_types,
                local_types,
                type_scopes,
                CandidateCaps {
                    workspace: caps.workspace,
                    dependency: caps.dependency,
                    workspace_packages: caps.workspace_packages,
                },
                std::sync::Arc::clone(&tables),
            );
            let id = record.declaration.id.clone();
            builder
                .type_bindings_cache
                .insert(id.clone(), precomputed.0.clone());
            builder
                .element_bindings_cache
                .insert(id.clone(), precomputed.1.clone());
            builder
                .dyn_bindings_cache
                .insert(id.clone(), precomputed.2.clone());
            builder
                .dyn_type_texts_cache
                .insert(id, precomputed.3.clone());
            let mut targets = Vec::new();
            builder.add_function(
                record,
                if collect_targets {
                    Some(&mut targets)
                } else {
                    None
                },
            );
            FunctionPartial {
                nodes: builder.nodes,
                edges: builder.edges,
                diagnostics: builder.diagnostics,
                truncated_sites: builder.truncated_sites,
                truncated_candidates: builder.truncated_candidates,
                dependency_truncated_sites: builder.dependency_truncated_sites,
                dependency_truncated_candidates: builder.dependency_truncated_candidates,
                targets,
            }
        });
        let mut all_targets = Vec::new();
        for partial in partials {
            for node in partial.nodes {
                if self.seen_nodes.insert(node.id.clone()) {
                    self.nodes.push(node);
                }
            }
            self.edges.extend(partial.edges);
            self.diagnostics.extend(partial.diagnostics);
            self.truncated_sites += partial.truncated_sites;
            self.truncated_candidates += partial.truncated_candidates;
            self.dependency_truncated_sites += partial.dependency_truncated_sites;
            self.dependency_truncated_candidates += partial.dependency_truncated_candidates;
            all_targets.extend(partial.targets);
        }
        all_targets
    }

    /// Adds a node for every record and returns the finished graph.
    pub(crate) fn finish(mut self) -> CallGraph {
        for function in self.functions {
            self.add_node(function);
        }
        let mut diagnostics = self.diagnostics;
        let mut nodes = self.nodes;
        let mut edges = self.edges;
        if self.truncated_sites > 0 {
            diagnostics.push(Diagnostic {
                kind: "resolution".to_string(),
                message: format!(
                    "{} ambiguous call sites were truncated to at most \
                     {} candidate edges each, dropping {} \
                     over-approximated edges; affected edges carry candidateCount and \
                     candidatesTruncated. Raise --max-call-candidates (0 disables the cap) to emit \
                     the full candidate set",
                    self.truncated_sites, self.caps.workspace, self.truncated_candidates
                ),
                package_path: None,
                file_path: None,
                position: None,
            });
        }
        if self.dependency_truncated_sites > 0 {
            diagnostics.push(Diagnostic {
                kind: "resolution".to_string(),
                message: format!(
                    "{} ambiguous call sites inside dependency functions were truncated to at \
                     most {} candidate edges each, dropping {} over-approximated edges; \
                     affected edges carry candidateCount and candidatesTruncated. Raise \
                     --max-dep-call-candidates (0 disables the cap) to emit the full candidate \
                     set",
                    self.dependency_truncated_sites,
                    self.caps.dependency,
                    self.dependency_truncated_candidates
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
}

struct FunctionPartial {
    nodes: Vec<CallGraphNode>,
    edges: Vec<CallGraphEdge>,
    diagnostics: Vec<Diagnostic>,
    truncated_sites: usize,
    truncated_candidates: usize,
    dependency_truncated_sites: usize,
    dependency_truncated_candidates: usize,
    targets: Vec<usize>,
}

pub(crate) fn build_call_graph(
    functions: &[FunctionRecord],
    trait_index: &TraitImplIndex,
    field_types: &HashMap<String, String>,
    field_element_types: &HashMap<String, String>,
    local_types: &HashSet<String>,
    type_scopes: &HashMap<String, TypeScope>,
    max_call_candidates: usize,
) -> CallGraph {
    let mut builder = CallGraphBuilder::new(
        functions,
        trait_index,
        field_types,
        field_element_types,
        local_types,
        type_scopes,
        CandidateCaps {
            workspace: max_call_candidates,
            dependency: max_call_candidates,
            workspace_packages: None,
        },
    );
    let records: Vec<&FunctionRecord> = functions.iter().collect();
    builder.add_functions_parallel(&records, false);
    builder.finish()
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
pub(crate) fn truncate_candidates<'a>(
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
