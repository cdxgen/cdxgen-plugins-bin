use super::*;
use crate::type_names::Def;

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
    /// The functions of the `impl` blocks of a trait, by the trait and the name.
    trait_functions: HashMap<(Def, &'a str), Vec<u32>>,
    /// The functions by the file, the line and the column.
    places: HashMap<(&'a str, usize, usize), u32>,
}

impl<'a> CallResolutionTables<'a> {
    /// The target of a call of which the function is known. The same function
    /// can be written again for another platform.
    fn only(
        &self,
        file: &str,
        (line, column): (u32, u32),
        call: &SimplifiedCall,
        mut candidates: Vec<ResolvedCall>,
    ) -> Vec<ResolvedCall> {
        let Some(&handle) = self.places.get(&(file, line as usize, column as usize)) else {
            return candidates;
        };
        if let [found] = candidates.as_mut_slice()
            && found.target_id == handle
            && !matches!(
                found.provenance,
                CallProvenance::StaticOverapprox | CallProvenance::TraitOverapprox
            )
        {
            found.by_name = false;
            return candidates;
        }
        let name = |handle: u32| {
            let position = self.interner.position(handle)?;
            Some(self.name_facts[position].qualified_name)
        };
        let provenance = match call.method_name {
            Some(_) => CallProvenance::ReceiverTyped,
            None => CallProvenance::Static,
        };
        let mut handles: Vec<u32> = candidates.iter().map(|found| found.target_id).collect();
        handles.retain(|&other| other != handle && name(other) == name(handle));
        handles.push(handle);
        resolutions(&handles, provenance)
    }

    /// The targets of a call of a trait's function, on a trait object or a
    /// generic type: the functions of the `impl` blocks, and the body that the
    /// trait provides for the types that do not write the function.
    fn with_provided(
        &self,
        functions: &[FunctionRecord],
        body: &ProvidedBody,
        mut candidates: Vec<ResolvedCall>,
    ) -> Vec<ResolvedCall> {
        let (line, column) = body.at;
        let place = (&*body.file, line as usize, column as usize);
        let Some(&handle) = self.places.get(&place) else {
            return candidates;
        };
        if !body.is_certain {
            if candidates.iter().any(|found| !found.by_name) {
                return candidates;
            }
            candidates.push(ResolvedCall {
                target_id: handle,
                provenance: CallProvenance::TraitOverapprox,
                dispatch_trait: None,
                by_name: true,
                is_provided: true,
            });
            return candidates;
        }
        let of = body.of;
        let provided = &functions[handle as usize].declaration;
        // Where the trait of an `impl` block is not known, its name counts.
        candidates.retain_mut(|found| {
            let implements = self.interner.position(found.target_id).is_some_and(|at| {
                let function = &functions[at];
                match function.implemented_trait {
                    Some(implemented) => implemented == of,
                    None => {
                        implemented_trait(&function.declaration.qualified_name)
                            == provided.receiver.as_deref()
                    }
                }
            });
            let is_kept = !found.by_name || implements;
            found.by_name = false;
            is_kept
        });
        // An `impl` block that knows the trait by another name is not among
        // those found by the name.
        let has_none = candidates.is_empty();
        let written = self.trait_functions.get(&(of, provided.name.as_str()));
        for &other in written.into_iter().flatten() {
            let qualified = &functions[other as usize].declaration.qualified_name;
            if has_none || implemented_trait(qualified) != provided.receiver.as_deref() {
                candidates.extend(resolutions(&[other], CallProvenance::TraitImpl));
            }
        }
        let dispatch_trait = candidates
            .first()
            .and_then(|found| found.dispatch_trait.clone());
        candidates.push(ResolvedCall {
            target_id: handle,
            provenance: CallProvenance::TraitImpl,
            dispatch_trait,
            by_name: false,
            is_provided: true,
        });
        if candidates.len() > 1 {
            for found in &mut candidates {
                found.provenance = CallProvenance::TraitOverapprox;
            }
        }
        candidates
    }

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
        let mut places = HashMap::default();
        let mut trait_functions: HashMap<(Def, &str), Vec<u32>> = HashMap::default();
        for (handle, function) in functions.iter().enumerate() {
            let at = &function.declaration.position;
            if function.runs.is_none() {
                places.insert((&*function.file_path, at.line, at.column), handle as u32);
            }
            if let Some(of) = function.implemented_trait {
                let key = (of, function.declaration.name.as_str());
                trait_functions.entry(key).or_default().push(handle as u32);
            }
        }
        Self {
            trait_functions,
            places,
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
    /// The crates the reached code can hold a value of, when the run
    /// analyzes dependencies. `None` accepts every candidate.
    pub(crate) evidence: Option<std::sync::Arc<CrateEvidence<'a>>>,
    pub(crate) output: GraphOutput,
}

/// The nodes, edges and diagnostics a builder has written, and the call sites
/// it has not decided yet.
#[derive(Default)]
pub(crate) struct GraphOutput {
    nodes: Vec<CallGraphNode>,
    edges: Vec<CallGraphEdge>,
    diagnostics: Vec<Diagnostic>,
    seen_nodes: HashSet<String>,
    // Ambiguous call sites whose candidate list was truncated, reported once
    // in aggregate: one diagnostic per site would itself be tens of
    // thousands of records on a large workspace.
    truncated_sites: usize,
    truncated_candidates: usize,
    dependency_truncated_sites: usize,
    dependency_truncated_candidates: usize,
    /// Call sites with candidates in crates that are not present.
    pending: Vec<PendingSite>,
}

/// What a call site's edges carry besides their target.
struct CallSite {
    source_id: String,
    /// The qualified name of the calling function.
    caller: String,
    package_path: String,
    file_path: String,
    in_dependency: bool,
    max_call_candidates: usize,
    /// The name of the external node the call goes to when it has no target
    /// in the analyzed code.
    external_name: String,
    position: Position,
    callee_text: String,
    receiver: Option<String>,
    method: Option<String>,
    is_macro_call: bool,
    is_value: bool,
    /// Whether nothing but its name is known of the function.
    has_name_only: bool,
    expanded_from: Option<rusi_schema::ExpandedFrom>,
}

/// A call site and its candidates, split by whether they are possible yet.
struct PendingSite {
    site: CallSite,
    /// How many candidates are possible, before the ceiling.
    admitted: usize,
    /// The possible candidates under the ceiling, which get an edge. One that
    /// was chosen stays, so a function is never reached without its edge.
    chosen: Vec<ResolvedCall>,
    /// Candidates in crates that are not present.
    waiting: Vec<ResolvedCall>,
}

impl PendingSite {
    fn admit(
        &mut self,
        candidates: Vec<ResolvedCall>,
        interner: &FunctionIdInterner<'_>,
        id_to_qualified: &HashMap<&str, &str>,
    ) {
        self.admitted += candidates.len();
        let chosen = self.chosen.iter().filter(|found| !found.is_provided);
        let chosen = chosen.count();
        let room = match self.site.max_call_candidates {
            0 => 0,
            cap if chosen < cap => cap - chosen,
            _ => return,
        };
        let emitted = truncate_candidates(
            &candidates,
            room,
            &self.site.caller,
            interner,
            id_to_qualified,
        );
        self.chosen.extend(emitted.into_iter().cloned());
    }

    /// The function records of the chosen candidates from `from` on.
    fn positions<'p>(
        &'p self,
        from: usize,
        interner: &'p FunctionIdInterner<'_>,
    ) -> impl Iterator<Item = usize> + 'p {
        self.chosen[from..]
            .iter()
            .filter_map(|candidate| interner.position(candidate.target_id))
    }
}

impl GraphOutput {
    /// Records a call that leaves the analyzed code: a synthetic node, its
    /// edge and a diagnostic, so consumers still see the call.
    fn emit_external(&mut self, site: &CallSite) {
        let synthetic_id = stable_id("cg-node", &["external", &site.external_name]);
        if self.seen_nodes.insert(synthetic_id.clone()) {
            self.nodes.push(CallGraphNode {
                id: synthetic_id.clone(),
                name: last_segment(&site.external_name).to_string(),
                qualified_name: site.external_name.clone(),
                canonical_name: rusi_schema::canonical_name(&site.external_name),
                kind: "external-function".to_string(),
                package_path: inferred_package_path(&site.external_name),
                purl: String::new(),
                file_path: String::new(),
                local: false,
                external: true,
                receiver: None,
                position: site.position.clone(),
                runs: None,
            });
        }
        // A dependency macro's target is the macro path itself; reporting it
        // as an unresolved call would misread a target the analyzer does know.
        if !site.is_macro_call && !site.is_value {
            self.diagnostics.push(Diagnostic {
                kind: "resolution".to_string(),
                message: format!("unresolved or external call target {}", site.callee_text),
                package_path: Some(site.package_path.clone()),
                file_path: Some(site.file_path.clone()),
                position: Some(site.position.clone()),
            });
        }
        let call_type = if site.is_macro_call {
            "macro"
        } else if site.is_value {
            CallProvenance::HigherOrder.call_type()
        } else {
            CallProvenance::External.call_type()
        };
        let edge = site.edge(&synthetic_id, call_type);
        self.edges.push(edge);
    }

    /// Records a decided call site: one edge per chosen candidate, or the
    /// external call when none is possible.
    fn emit_site(&mut self, pending: &PendingSite, interner: &FunctionIdInterner<'_>) {
        let site = &pending.site;
        if pending.chosen.is_empty() {
            self.emit_external(site);
            return;
        }
        let candidate_count = pending.admitted;
        let emitted_count = pending.chosen.len();
        if emitted_count < candidate_count {
            if site.in_dependency {
                self.dependency_truncated_sites += 1;
                self.dependency_truncated_candidates += candidate_count - emitted_count;
            } else {
                self.truncated_sites += 1;
                self.truncated_candidates += candidate_count - emitted_count;
            }
        }
        for candidate in &pending.chosen {
            let mut edge = site.edge(
                interner.id(candidate.target_id),
                if site.is_value {
                    CallProvenance::HigherOrder.call_type()
                } else {
                    candidate.provenance.call_type()
                },
            );
            edge.candidate_count = (candidate_count > 1).then_some(candidate_count);
            // Present only for a truncated site, so its presence marks the
            // emitted edges as a sample.
            edge.emitted_candidate_count =
                (emitted_count < candidate_count).then_some(emitted_count);
            edge.matched_by_name =
                site.has_name_only && candidate.by_name && candidate.dispatch_trait.is_none();
            edge.dispatch_trait = candidate.dispatch_trait.clone();
            self.edges.push(edge);
        }
    }

    fn merge(&mut self, partial: GraphOutput) {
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
        self.pending.extend(partial.pending);
    }
}

impl CallSite {
    fn edge(&self, target_id: &str, call_type: &str) -> CallGraphEdge {
        let receiver = self.receiver.as_deref().unwrap_or_default();
        CallGraphEdge {
            // One id per candidate, so the edges of a site stay apart. Every
            // link of a method chain shares the chain's start position; the
            // receiver text is what tells `a.f(..).f(..)`'s two calls apart.
            id: stable_id(
                "cg-edge",
                &[
                    &self.source_id,
                    target_id,
                    &self.position.line.to_string(),
                    &self.position.column.to_string(),
                    receiver,
                ],
            ),
            source_id: self.source_id.clone(),
            target_id: target_id.to_string(),
            call_type: call_type.to_string(),
            line: self.position.line,
            column: self.position.column,
            callee_text: Some(self.callee_text.clone()),
            receiver: self.receiver.clone(),
            method: self.method.clone(),
            candidate_count: None,
            emitted_candidate_count: None,
            matched_by_name: false,
            dispatch_trait: None,
            properties: IndexMap::new(),
            target_purl: String::new(),
            expanded_from: self.expanded_from.clone(),
            cfg_disabled: false,
        }
    }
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
            evidence: None,
            output: GraphOutput::default(),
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
            functions,
            evidence,
            output,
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

            // A call that is known to leave the workspace rules out every local
            // function that merely has the same name.
            let candidates = match &call.receiver_crate_type {
                Some(path) => {
                    let mut candidates = candidates;
                    // Where the trait of an `impl` block is not known, its name counts.
                    let implements = |candidate: &ResolvedCall, of| {
                        let position = interner.position(candidate.target_id);
                        position.is_some_and(|position| {
                            let function = &functions[position];
                            match function.implemented_trait {
                                Some(implemented) => implemented == of,
                                None => {
                                    implemented_trait(&function.declaration.qualified_name)
                                        == path.rsplit("::").next()
                                }
                            }
                        })
                    };
                    match &call.local_targets {
                        LocalTargets::None | LocalTargets::Provided(..) => candidates.clear(),
                        LocalTargets::OfTrait(of) => {
                            candidates.retain(|found| !found.by_name || implements(found, *of));
                            // An `impl` block that knows the trait by another
                            // name is not among those found by the name.
                            let name = call.method_name.as_deref().unwrap_or_default();
                            let others = tables.trait_functions.get(&(*of, name));
                            for &handle in others.into_iter().flatten() {
                                let qualified =
                                    &functions[handle as usize].declaration.qualified_name;
                                if implemented_trait(qualified) != path.rsplit("::").next()
                                    && candidates.iter().all(|found| found.target_id != handle)
                                {
                                    candidates.extend(resolutions_by_name(
                                        &[handle],
                                        CallProvenance::TraitImpl,
                                    ));
                                }
                            }
                            if candidates.len() > 1 {
                                for found in candidates.iter_mut().filter(|found| found.by_name) {
                                    found.provenance = CallProvenance::TraitOverapprox;
                                }
                            }
                        }
                        LocalTargets::Resolved | LocalTargets::One(..) => {
                            if candidates.iter().all(|found| found.by_name) {
                                candidates.clear();
                            }
                        }
                    }
                    candidates
                }
                None => match &call.local_targets {
                    LocalTargets::None => Vec::new(),
                    LocalTargets::One(file, at) => tables.only(file, *at, call, candidates),
                    // Nothing can be behind an object of a trait that has none.
                    LocalTargets::Provided(..)
                        if candidates.is_empty()
                            && object_safety_violation(
                                call,
                                &context,
                                bindings,
                                element_bindings,
                                dyn_bindings,
                            )
                            .is_some() =>
                    {
                        candidates
                    }
                    LocalTargets::Provided(body) => {
                        tables.with_provided(functions, body, candidates)
                    }
                    LocalTargets::Resolved | LocalTargets::OfTrait(_) => candidates,
                },
            };

            // A call on a value of a dependency's type, of a trait's function,
            // or on a chain built from a dependency's constructor, names the
            // type or the trait, so `enc` reads
            // `context_impl_tojson::Client::enc` and carries that crate.
            let function_name = call
                .method_name
                .as_deref()
                .or_else(|| call.callee_text.rsplit("::").next());
            let external_name = call
                .receiver_crate_type
                .clone()
                .or_else(|| qualified_receiver_crate_type(call, &function.package_path))
                .zip(function_name)
                .map(|(path, name)| format!("{path}::{name}"))
                .or_else(|| {
                    // A prelude function names its standard-library path.
                    (call.method_name.is_none())
                        .then(|| prelude_function_path(&call.callee_text))
                        .flatten()
                        .map(str::to_string)
                })
                .unwrap_or_else(|| call.callee_text.clone());
            let site = CallSite {
                source_id: function.declaration.id.clone(),
                caller: function.declaration.qualified_name.clone(),
                package_path: function.package_path.clone(),
                file_path: function.file_path.clone(),
                in_dependency,
                max_call_candidates,
                external_name,
                position: call.position.clone(),
                callee_text: call.callee_text.clone(),
                receiver: call.receiver_text.clone(),
                method: call.method_name.clone(),
                is_macro_call: call.is_macro_call,
                is_value: call.is_value,
                has_name_only: call.receiver_crate_type.is_none()
                    && (call.method_name.is_some() || !call.callee_text.contains("::")),
                expanded_from: call.expanded_from.clone(),
            };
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
                    output.diagnostics.push(Diagnostic {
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
                output.emit_external(&site);
                continue;
            }

            // A candidate matched by name alone in a dependency the reached
            // code holds no value of cannot be the target. More of the crate
            // may be reached later, so the site waits for it.
            let (candidates, waiting): (Vec<ResolvedCall>, Vec<ResolvedCall>) = match evidence {
                Some(evidence) => candidates.into_iter().partition(|candidate| {
                    !candidate.by_name
                        || interner
                            .position(candidate.target_id)
                            .is_none_or(|position| {
                                evidence.contains(&functions[position].package_path)
                            })
                }),
                None => (candidates, Vec::new()),
            };
            let mut pending = PendingSite {
                site,
                admitted: 0,
                chosen: Vec::new(),
                waiting,
            };
            pending.admit(candidates, interner, id_to_qualified);
            if let Some(targets) = targets.as_deref_mut() {
                targets.extend(pending.positions(0, interner));
            }
            if pending.waiting.is_empty() {
                output.emit_site(&pending, interner);
            } else {
                output.pending.push(pending);
            }
        }
    }

    /// Offers the waiting candidates of every open call site to `evidence`,
    /// and returns the functions the sites now name.
    pub(crate) fn admit_waiting(&mut self, evidence: &CrateEvidence<'_>) -> Vec<usize> {
        let interner = &self.tables.interner;
        let functions = self.functions;
        let mut targets = Vec::new();
        for pending in &mut self.output.pending {
            let (admitted, waiting): (Vec<ResolvedCall>, Vec<ResolvedCall>) =
                std::mem::take(&mut pending.waiting)
                    .into_iter()
                    .partition(|candidate| {
                        interner
                            .position(candidate.target_id)
                            .is_none_or(|position| {
                                evidence.contains(&functions[position].package_path)
                            })
                    });
            pending.waiting = waiting;
            if admitted.is_empty() {
                continue;
            }
            let from = pending.chosen.len();
            pending.admit(admitted, interner, &self.tables.id_to_qualified);
            targets.extend(pending.positions(from, interner));
        }
        targets
    }

    /// Adds the node of a function, if the graph has none for it yet.
    pub(crate) fn add_node(&mut self, function: &FunctionRecord) {
        if self
            .output
            .seen_nodes
            .insert(function.declaration.id.clone())
        {
            self.output.nodes.push(CallGraphNode {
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
                runs: function.runs.map(|runs| runs.name().to_string()),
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
        let evidence = &self.evidence;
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
            builder.evidence = evidence.clone();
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
            (builder.output, targets)
        });
        let mut all_targets = Vec::new();
        for (output, targets) in partials {
            self.output.merge(output);
            all_targets.extend(targets);
        }
        all_targets
    }

    /// Adds a node for every record and returns the finished graph.
    pub(crate) fn finish(mut self) -> CallGraph {
        for function in self.functions {
            self.add_node(function);
        }
        // What still waits is in crates the reached code never holds a value
        // of, so the sites are decided by the candidates they have.
        for pending in std::mem::take(&mut self.output.pending) {
            self.output.emit_site(&pending, &self.tables.interner);
        }
        let GraphOutput {
            mut nodes,
            mut edges,
            mut diagnostics,
            truncated_sites,
            truncated_candidates,
            dependency_truncated_sites,
            dependency_truncated_candidates,
            ..
        } = self.output;
        if truncated_sites > 0 {
            diagnostics.push(Diagnostic {
                kind: "resolution".to_string(),
                message: format!(
                    "{} ambiguous call sites were truncated to at most \
                     {} candidate edges each, dropping {} \
                     over-approximated edges; affected edges carry candidateCount and \
                     candidatesTruncated. Raise --max-call-candidates (0 disables the cap) to emit \
                     the full candidate set",
                    truncated_sites, self.caps.workspace, truncated_candidates
                ),
                package_path: None,
                file_path: None,
                position: None,
            });
        }
        if dependency_truncated_sites > 0 {
            diagnostics.push(Diagnostic {
                kind: "resolution".to_string(),
                message: format!(
                    "{} ambiguous call sites inside dependency functions were truncated to at \
                     most {} candidate edges each, dropping {} over-approximated edges; \
                     affected edges carry candidateCount and candidatesTruncated. Raise \
                     --max-dep-call-candidates (0 disables the cap) to emit the full candidate \
                     set",
                    dependency_truncated_sites,
                    self.caps.dependency,
                    dependency_truncated_candidates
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_call_graph(
    functions: &[FunctionRecord],
    trait_index: &TraitImplIndex,
    field_types: &HashMap<String, String>,
    field_element_types: &HashMap<String, String>,
    local_types: &HashSet<String>,
    type_scopes: &HashMap<String, TypeScope>,
    max_call_candidates: usize,
    evidence: Option<CrateEvidence<'_>>,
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
    builder.evidence = evidence.map(std::sync::Arc::new);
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
/// The body that a trait provides is always kept, and is not counted.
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
    let provided = candidates.iter().filter(|found| found.is_provided).count();
    let uncapped = max_call_candidates == 0 || candidates.len() - provided <= max_call_candidates;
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
    let mut room = max_call_candidates;
    ordered.retain(|candidate| {
        let is_kept = candidate.is_provided || room > 0;
        room -= usize::from(is_kept && !candidate.is_provided);
        is_kept
    });
    ordered
}

/// The last name of the trait in `m::<impl a::Trait<T> for Type>::function`.
fn implemented_trait(qualified_name: &str) -> Option<&str> {
    let (_, written) = qualified_name.rsplit_once("<impl ")?;
    let end = written.find(['<', ' '])?;
    written[..end].rsplit("::").next()
}
