use super::*;

pub(crate) struct SourceCollector {
    pub(crate) file_ctx: FileContext,
    pub(crate) imports: Vec<ImportUsage>,
    /// Every `use` of the file with the module and block it was written in,
    /// collected before any call is matched so a `use` below the call that
    /// needs it still binds. The unsafe API inventory matcher reads only
    /// the entries that are in scope at the call: see
    /// [`resolve_scoped_imports`].
    pub(crate) scoped_imports: Vec<ScopedImport>,
    /// The blocks the visitor is inside within the current module, outermost
    /// first, each named by the position of its opening brace.
    pub(crate) block_scopes: Vec<String>,
    pub(crate) declarations: Vec<Declaration>,
    pub(crate) usages: Vec<LibraryUsage>,
    pub(crate) security_signals: Vec<SecuritySignal>,
    pub(crate) crypto: CryptoEvidence,
    /// What the crypto rules need while walking the file.
    pub(crate) crypto_scope: CryptoScope,
    pub(crate) functions: Vec<FunctionRecord>,
    pub(crate) current_function: Option<FunctionFrame>,
    pub(crate) trait_impl_records: Vec<TraitImplRecord>,
    pub(crate) trait_def_records: Vec<TraitDefRecord>,
    /// `"<TypeToken>::<field>" -> <TypeToken of the field>`, so a receiver
    /// written `self.sink` can be typed once `self`'s type is known. Ordered
    /// so the file's analyzed result encodes to the same bytes every run.
    pub(crate) field_types: BTreeMap<String, String>,
    /// Element type of each container-typed struct field, keyed like
    /// [`SourceCollector::field_types`].
    pub(crate) field_element_types: BTreeMap<String, String>,
    /// Type names declared in this file (`struct`/`enum`/`union`/`trait`/
    /// `type`), keyed by module path and name (see [`module_item_key`]),
    /// which is how an impl's self type is told apart from an imported one.
    pub(crate) local_type_names: HashSet<String>,
    /// Macro invocations whose token stream could not be recovered as Rust, so
    /// the gap is reported instead of silently swallowed.
    pub(crate) unanalyzed_macros: BTreeSet<String>,
    pub(crate) macro_diagnostics: Vec<Diagnostic>,
    pub(crate) hygiene_renamed: bool,
    pub(crate) static_initializers: Vec<StaticInitializer>,
    /// The names of the `static` items in the file, kept whether or not
    /// bodies are collected. The initializers are kept only with bodies, and
    /// the body stage uses the names to find the file whose initializer a
    /// reached function reads.
    pub(crate) static_names: Vec<String>,
    /// The components behind every record id that names this file's display
    /// path (see [`AnalyzedFile::id_components`]), kept only when
    /// `record_id_components` is set.
    pub(crate) id_components: Vec<(String, Vec<String>)>,
    pub(crate) record_id_components: bool,
    /// `(function id, global name)` for every store into a global, kept
    /// whether or not bodies are collected.
    pub(crate) global_writes: Vec<(String, String)>,
    /// Whether to record function bodies (operations and direct calls).
    ///
    /// Off for a dependency at the lighter tier: its declarations, imports,
    /// impls, and usage evidence are cheap and useful, while its bodies are the
    /// bulk of the memory and are only needed for taint to flow *through* the
    /// dependency.
    pub(crate) collect_bodies: bool,
    /// Every `use` in the file, kept for package-wide import resolution.
    pub(crate) use_records: Vec<UseRecord>,
    pub(crate) evaluator: std::sync::Arc<CfgEvaluator>,
    /// Trait being implemented by the enclosing `impl` block, if any. Part of a
    /// method's identity: `impl Section for T` and `impl ComponentSection for T`
    /// can both define `fn id(&self) -> u8`, identical in name and signature.
    pub(crate) current_impl_trait: Option<String>,
    /// The qualified name of the enclosing `impl` block's type or of the
    /// enclosing trait, which an associated constant's name begins with.
    pub(crate) associated_prefix: Option<String>,
    /// The macro that gets the code being walked as its argument, when it is
    /// not one that the collector expands.
    pub(crate) given_to: Option<String>,
    /// The `#[cfg(...)]` gates of the enclosing items, innermost last. Only
    /// enabled items are visited, so this describes evidence that is real but
    /// conditional.
    pub(crate) cfg_gates: Vec<String>,
    /// Workspace macro definitions and their scoping, collected by the
    /// pre-pass before this collector runs.
    pub(crate) macro_table: std::sync::Arc<macro_expand::MacroScopeTable>,
    /// Which expansion budget this file charges: the analyzed project's own,
    /// or the one the dependency packages share.
    pub(crate) expansion_scope: macro_expand::ExpansionScope,
    /// One frame per macro expansion being visited, innermost last.
    pub(crate) expansion_stack: Vec<ExpansionFrame>,
    /// Source of the per-invocation suffix that keeps transcriber-literal
    /// bindings apart across two invocations of the same macro.
    pub(crate) expansion_counter: usize,
    /// Tokens produced so far by the outermost expansion being visited and
    /// everything nested in it, against `MAX_EXPANSION_TOKENS`.
    pub(crate) expansion_tokens: usize,
    /// Expansion work (tokens produced plus a tenth of the matcher steps)
    /// spent in this file.
    pub(crate) file_work: usize,
    /// Expansions made ahead of the walk, to give an expression-position
    /// invocation a value; the walk takes them instead of expanding again.
    pub(crate) expansion_cache:
        HashMap<(usize, usize, usize, u64), (macro_expand::Expansion, usize)>,
    /// What the outermost invocations of workspace macros write. Collected for
    /// the files of the workspace.
    pub(crate) expansions: crate::item_model::Expansions,
    /// The `unsafe impl` facts of this file, the inventory the memory-safety
    /// SEND rule reads. Collected on every run; the report keeps them only
    /// in memory-safety mode.
    pub(crate) unsafe_impl_facts: Vec<memsafe_stable::UnsafeImplFact>,
    /// The calls the unsafe API inventory matched, as low-confidence
    /// `unsafe-code` signals. Collected on every run for the same cache
    /// reason, and appended to the report only in memory-safety mode.
    pub(crate) memory_api_signals: Vec<SecuritySignal>,
    /// The unsafe API inventory the call matching runs against: the
    /// compiled-in entries, plus whatever `--memory-api-config` replaced.
    pub(crate) memory_apis: std::sync::Arc<rusi_schema::memsafe::MemoryApiInventory>,
}

/// An expansion being visited: what to stamp on the evidence it produces.
#[derive(Debug, Clone)]
pub(crate) struct ExpansionFrame {
    pub(crate) expanded_from: rusi_schema::ExpandedFrom,
    /// The invocation site, which stays the position of everything the
    /// expansion produces (transcribed tokens carry no real positions).
    pub(crate) position: Position,
    /// The raw start of the outermost hand-written invocation, which macro
    /// paths inside the expansion resolve against.
    pub(crate) site: macro_expand::Pos,
    /// Per-file sequence number of this expansion. Transcribed tokens get
    /// their line and column from the transcriber text, so two invocations
    /// of one macro repeat them; this number keeps their evidence ids and
    /// closure names apart.
    pub(crate) sequence: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct TraitImplRecord {
    pub(crate) trait_name: String,
    pub(crate) impl_type: String,
    pub(crate) method_ids: Vec<String>,
    pub(crate) method_names: Vec<String>,
    /// True for a blanket impl (`impl<T: Read> MyExt for T`), where the self
    /// type is one of the impl's own generic parameters.
    ///
    /// Such a method applies to *any* receiver type, including types from
    /// other crates, so it cannot be matched by comparing the receiver's type
    /// against the impl's self type.
    pub(crate) is_blanket: bool,
    /// The trait's generic arguments as written (`ApiCtx` of
    /// `ToJson<ApiCtx>`), whitespace-normalized. Two impls of one trait for
    /// one type under different context arguments are different impls, so
    /// the arguments are part of what tells them apart.
    pub(crate) trait_args: Vec<String>,
    /// The impl's own generic type parameters.
    pub(crate) impl_generic_params: Vec<String>,
    /// The self type qualified to the crate that owns it (`fakeuuid::Uuid`),
    /// which is what a qualified call or a receiver type is matched against.
    pub(crate) impl_type_qualified: String,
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
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct TraitDefRecord {
    pub(crate) name: String,
    /// Why the trait is *clearly* not object safe, one entry per violating
    /// method. Empty for an object-safe trait. Deliberately conservative:
    /// only unambiguous violations are reported, and a `where Self: Sized`
    /// bound excuses its method (such methods are simply excluded from the
    /// vtable).
    pub(crate) non_object_safety_reasons: Vec<String>,
}

/// Reads a trait definition and reports why it is clearly not object safe.
///
/// A method is exempt when it carries `where Self: Sized`; rustc excludes such
/// methods from the vtable, so they say nothing about object safety. Lifetime
/// generics are fine; only type and const parameters are violations.
pub(crate) fn non_object_safety_reasons(trait_item: &syn::ItemTrait) -> Vec<String> {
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
pub(crate) fn returns_self_type(output_tokens: &str) -> bool {
    let tokens: Vec<&str> = output_tokens.split_whitespace().collect();
    tokens
        .iter()
        .enumerate()
        .any(|(index, token)| *token == "Self" && tokens.get(index + 1).copied() != Some("::"))
}

pub(crate) fn supertrait_requires_sized(trait_item: &syn::ItemTrait) -> bool {
    trait_item.supertraits.iter().any(|bound| {
        matches!(bound, syn::TypeParamBound::Trait(path_bound)
            if path_bound.path.get_ident().map(|ident| ident == "Sized").unwrap_or(false))
    })
}

pub(crate) fn where_clause_requires_sized(where_clause: &Option<syn::WhereClause>) -> bool {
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

pub(crate) fn receiver_takes_self_by_value(sig: &syn::Signature) -> bool {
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
pub(crate) fn type_text_is_trait_object(type_text: &str) -> bool {
    type_text.split_whitespace().any(|token| token == "dyn")
}

/// Function parameters and annotated `let` bindings whose written type is a
/// trait object, by binding name.
///
/// This is the dyn-ness evidence the resolver cannot recover later: bindings
/// store reduced type tokens, and `dyn Store` and `impl Store` reduce to the
/// same `Store`, while only the former dispatches through a vtable.
pub(crate) fn trait_object_binding_names(function: &FunctionRecord) -> HashSet<String> {
    trait_object_binding_types(function).into_keys().collect()
}

/// Each binding whose written type is a trait object, with the type as
/// written (`j: &dyn ToJson<ApiCtx>` binds `j` to `&dyn ToJson<ApiCtx>`).
/// The written arguments are what disambiguates the impls of the trait: the
/// reduced token alone has already lost them.
pub(crate) fn trait_object_binding_types(function: &FunctionRecord) -> HashMap<String, String> {
    let mut texts = HashMap::with_hasher(Default::default());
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
pub(crate) fn written_trait_object_type(type_text: &str) -> Option<(String, Vec<String>)> {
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
pub(crate) struct FunctionFrame {
    pub(crate) declaration_id: String,
    pub(crate) operations: Vec<Operation>,
    pub(crate) direct_calls: Vec<SimplifiedCall>,
    // Carried on the frame for future use; the emitted record derives these
    // separately, so they are not read back off the frame yet.
    #[allow(dead_code)]
    pub(crate) receiver_type: Option<String>,
    /// Loop regions closed so far in this frame.
    pub(crate) loop_regions: Vec<LoopRegion>,
    /// Where each loop still being walked started, innermost last.
    pub(crate) open_loops: Vec<usize>,
    /// Channel transmitter/receiver pairs declared inside this frame.
    /// Populated by visit_stmt when it sees `let (tx, rx) = ... channel()`.
    pub(crate) channel_pairs: Vec<(String, String)>,
    /// Types written explicitly on `let` bindings in this frame.
    pub(crate) declared_types: BTreeMap<String, String>,
    /// The type text as written for each annotated `let` binding, alongside
    /// [`FunctionFrame::declared_types`]' reduced tokens. `dyn Store` and
    /// `impl Store` reduce to the same token; only the written text says which
    /// one it was.
    pub(crate) declared_type_texts: BTreeMap<String, String>,
    /// The type text written on each parameter (`v` to `Vec<u8>`), which
    /// types a receiver written as a bare parameter name.
    pub(crate) param_type_texts: BTreeMap<String, String>,
    /// Element type of each binding whose written type is a container
    /// (`Vec<Box<dyn Store>>` → `Store`), from the same annotations.
    pub(crate) declared_element_types: BTreeMap<String, String>,
    /// `(loop variable, iterable receiver path)` pairs from `for` loops in this
    /// frame, so the loop variable can be typed as the iterable's element.
    pub(crate) loop_iterables: Vec<(String, String)>,
    /// Whether body detail is kept. A dependency at the lighter tier is still
    /// walked — its imports, usages, crypto, and signals are cheap and useful,
    /// but the per-statement trees, which are the bulk of the memory, are not
    /// retained.
    pub(crate) collect_bodies: bool,
    /// Closures bound to a local of this frame (`let f = |u| ..`), in binding
    /// order. Calls through the binding are rewritten to the closure's own
    /// record when the frame finishes (see [`FunctionFrame::apply_bound_closures`]).
    pub(crate) bound_closures: Vec<BoundClosure>,
    /// The upper-case globals this function stores into, kept whether or not
    /// bodies are collected, so the body stage can find the writers of a
    /// global a reached function reads.
    pub(crate) global_writes: Vec<String>,
    /// When the code runs, for the code of an item outside of functions.
    pub(crate) runs: Option<Runs>,
    /// Where the body mentions a path as a value.
    pub(crate) values: Vec<(usize, usize)>,
    /// The paths that an expansion mentions as values.
    pub(crate) expanded_values: Vec<ExpandedValue>,
}

/// A closure bound to a local, and where in its frame the binding took effect.
#[derive(Debug, Clone)]
pub(crate) struct BoundClosure {
    /// The local the closure is bound to, which is what call sites name.
    pub(crate) binding: String,
    /// The closure record's qualified name, which the call graph and the
    /// summaries resolve.
    pub(crate) callee: String,
    /// Variables the closure body reads from its enclosing function. They are
    /// appended to the closure's parameters and to every call through the
    /// binding, so a captured value's taint rides the ordinary argument path.
    pub(crate) captures: Vec<String>,
    /// Index of the first frame operation recorded after the binding: earlier
    /// operations name whatever the identifier meant before it.
    pub(crate) first_operation: usize,
    /// Same, for the frame's call records.
    pub(crate) first_call: usize,
}

impl FunctionFrame {
    pub(crate) fn new(declaration_id: &str, collect_bodies: bool) -> Self {
        Self {
            declaration_id: declaration_id.to_string(),
            operations: Vec::new(),
            direct_calls: Vec::new(),
            receiver_type: None,
            loop_regions: Vec::new(),
            open_loops: Vec::new(),
            channel_pairs: Vec::new(),
            declared_types: BTreeMap::new(),
            declared_type_texts: BTreeMap::new(),
            param_type_texts: BTreeMap::new(),
            declared_element_types: BTreeMap::new(),
            loop_iterables: Vec::new(),
            collect_bodies,
            bound_closures: Vec::new(),
            global_writes: Vec::new(),
            runs: None,
            values: Vec::new(),
            expanded_values: Vec::new(),
        }
    }
    /// Rewrites calls through a closure binding to the closure record itself.
    ///
    /// Scoped to this frame and to the operations after the binding: a local
    /// name is not a crate-wide symbol, so resolving `f(x)` through a global
    /// alias would bind every same-named call in the crate to this closure.
    pub(crate) fn apply_bound_closures(&mut self) {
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

    /// An expression of this frame made readable outside it: the local its
    /// receiver chain starts from is replaced by the value it was last
    /// assigned, until it starts from a call or from a name whose type is
    /// written. Returns that type under the name.
    pub(crate) fn outer_value(&self, expr: SimpleExpr) -> (SimpleExpr, BTreeMap<String, String>) {
        fn root(expr: &mut SimpleExpr) -> &mut SimpleExpr {
            match expr {
                SimpleExpr::MethodCall { receiver, .. } => root(receiver),
                SimpleExpr::Reference { expr, .. } => root(expr),
                SimpleExpr::Field { base, .. } => root(base),
                other => other,
            }
        }
        let mut expr = expr;
        let mut before = self.operations.len();
        loop {
            let start = root(&mut expr);
            let SimpleExpr::Var(name) = &*start else {
                return (expr, BTreeMap::new());
            };
            let written = self
                .declared_type_texts
                .get(name)
                .or_else(|| self.param_type_texts.get(name).filter(|_| name != "self"))
                .or_else(|| self.receiver_type.as_ref().filter(|_| name == "self"));
            let assigned = self.operations[..before].iter().rposition(
                |operation| matches!(operation, Operation::Assign { target, .. } if target == name),
            );
            match (written, assigned) {
                (Some(written), _) => {
                    let types = BTreeMap::from([(name.clone(), written.clone())]);
                    return (expr, types);
                }
                (None, Some(index)) => {
                    let Operation::Assign { value, .. } = &self.operations[index] else {
                        return (expr, BTreeMap::new());
                    };
                    *start = value.clone();
                    before = index;
                }
                (None, None) => return (expr, BTreeMap::new()),
            }
        }
    }

    pub(crate) fn record_operation(&mut self, operation: Operation) {
        if let Some(name) = global_stored_to(&operation) {
            self.global_writes.push(name.to_string());
        }
        if self.collect_bodies {
            self.operations.push(operation);
        }
    }

    pub(crate) fn open_loop(&mut self) {
        if self.collect_bodies {
            self.open_loops.push(self.operations.len());
        }
    }

    pub(crate) fn close_loop(&mut self) {
        if let Some(start) = self.open_loops.pop() {
            let end = self.operations.len();
            if end > start {
                self.loop_regions.push(LoopRegion { start, end });
            }
        }
    }

    pub(crate) fn record_call(&mut self, call: SimplifiedCall) {
        if self.collect_bodies {
            self.direct_calls.push(call);
        }
    }

    pub(crate) fn record_channel_pair(&mut self, pair: (String, String)) {
        if self.collect_bodies {
            self.channel_pairs.push(pair);
        }
    }
}

impl SourceCollector {
    /// The type text a receiver's root local carries, when the source wrote
    /// it: a parameter's type, or a `let` binding's type annotation. The
    /// stable backend has no inference beyond what the syntax spells out, so
    /// a receiver whose type nothing wrote comes back `None`. Only a bare
    /// local (behind borrow, dereference or parentheses) and a chain of
    /// pointer-preserving methods on one (`p.add(1).add(2)`) have the type of
    /// that local; `self.buf` and `ptrs.len()` do not have the type of `self`
    /// or `ptrs`.
    pub(crate) fn receiver_type_text(&self, receiver: Option<&Expr>) -> Option<String> {
        let root = pointer_chain_root(receiver?)?;
        let frame = self.current_function.as_ref()?;
        frame
            .param_type_texts
            .get(&root)
            .or_else(|| frame.declared_types.get(&root))
            .or_else(|| frame.declared_type_texts.get(&root))
            .cloned()
    }

    /// The `use` declarations in scope for a call at the collector's
    /// current position: the imports of the enclosing module and of the
    /// blocks around the call, in the order the matcher reads back to front,
    /// so the nearest binding is found first. An ancestor module's `use`
    /// does not bind in a child module; see [`resolve_scoped_imports`].
    pub(crate) fn imports_in_scope(&self) -> Vec<ImportUsage> {
        resolve_scoped_imports(
            &self.scoped_imports,
            &self.file_ctx.module_path,
            &self.block_scopes,
        )
    }

    /// The low-confidence signal for one call the unsafe API inventory
    /// matched. The compiler backend's memory-safety passes read the same
    /// call from MIR; the stable backend's record says only that a call
    /// spelled like an inventory API happened here.
    /// `position` and `site_key` say where the call's own token is: a method
    /// call chain shares one start across its calls, so the method name's
    /// position is what tells `p.add(1).add(2)` apart.
    pub(crate) fn record_memory_api_call(
        &mut self,
        call: &SimplifiedCall,
        receiver: Option<&Expr>,
        position: Position,
        site_key: String,
    ) {
        let receiver_type = self.receiver_type_text(receiver);
        let imports = self.imports_in_scope();
        // The entry's data is copied out before the mutable borrows below:
        // the matcher's borrow of the inventory would otherwise hold across
        // the id computation.
        let (api_name, breaks, restores) = {
            let Some(entry) = inventory_match(
                &self.memory_apis,
                &call.callee_text,
                receiver_type.as_deref(),
                call.method_name.is_some(),
                &imports,
            ) else {
                return;
            };
            (
                entry.name.clone(),
                entry.breaks.clone(),
                entry.restores.clone(),
            )
        };
        let path = self.file_ctx.relative_file_path.clone();
        let id = self.path_dependent_id("signal", &[&path, "unsafe-api-call", &site_key]);
        let description = format!("unsafe standard-library API {} called", api_name);
        let mut properties = IndexMap::new();
        properties.insert("api".to_string(), api_name);
        properties.insert("path".to_string(), call.callee_text.clone());
        properties.insert("function".to_string(), self.current_function_name());
        if let Some(breaks) = breaks {
            properties.insert("breaks".to_string(), breaks);
        }
        if let Some(restores) = restores {
            properties.insert("restores".to_string(), restores);
        }
        self.memory_api_signals.push(SecuritySignal {
            id,
            category: "unsafe-code".to_string(),
            severity: "low".to_string(),
            confidence: "low".to_string(),
            description,
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            file_path: path,
            position,
            cfg_gate: self.current_cfg_gate(),
            properties,
            expanded_from: call.expanded_from.clone(),
        });
    }

    /// Emits the trusted-proxy-config signal when an expression's text uses
    /// axum-client-ip's `ClientIpSource`: the enum the crate's README passes
    /// into `Router::layer` to choose which header the `ClientIp` extractor
    /// reads. The variant names the header family, and `ConnectInfo` is the
    /// socket address rather than a header, so it turns the signal off rather
    /// than naming one. The signal records that the application resolves the
    /// client IP from a header the client could have sent; whether the proxy
    /// in front actually passes such headers through is a deployment fact a
    /// source scan cannot see.
    pub(crate) fn trusted_proxy_signal_for_receiver(&mut self, receiver_text: &str, span: Span) {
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
        let evidence_key = self.evidence_span_key(span);
        let path = self.file_ctx.relative_file_path.clone();
        let signal_id =
            self.path_dependent_id("signal", &[&path, "trusted-proxy-config", &evidence_key]);
        self.security_signals.push(SecuritySignal {
            id: signal_id,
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
    pub(crate) fn open_loop(&mut self) {
        if let Some(frame) = self.current_function.as_mut() {
            frame.open_loop();
        }
    }

    /// Ends the innermost open loop region in the current function's frame.
    pub(crate) fn close_loop(&mut self) {
        if let Some(frame) = self.current_function.as_mut() {
            frame.close_loop();
        }
    }

    /// Everything a `for` loop records, walked inside its loop region.
    pub(crate) fn visit_for_loop_parts<'ast>(&mut self, node: &'ast syn::ExprForLoop)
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

    pub(crate) fn new(
        file_ctx: FileContext,
        evaluator: std::sync::Arc<CfgEvaluator>,
        collect_bodies: bool,
        macro_table: std::sync::Arc<macro_expand::MacroScopeTable>,
        expansion_scope: macro_expand::ExpansionScope,
        memory_apis: std::sync::Arc<rusi_schema::memsafe::MemoryApiInventory>,
    ) -> Self {
        Self {
            file_ctx,
            collect_bodies,
            use_records: Vec::new(),
            evaluator,
            current_impl_trait: None,
            associated_prefix: None,
            given_to: None,
            cfg_gates: Vec::new(),
            imports: Vec::new(),
            scoped_imports: Vec::new(),
            block_scopes: Vec::new(),
            declarations: Vec::new(),
            usages: Vec::new(),
            security_signals: Vec::new(),
            crypto: CryptoEvidence::default(),
            crypto_scope: CryptoScope::default(),
            functions: Vec::new(),
            current_function: None,
            trait_impl_records: Vec::new(),
            trait_def_records: Vec::new(),
            field_types: BTreeMap::new(),
            field_element_types: BTreeMap::new(),
            local_type_names: HashSet::with_hasher(Default::default()),
            unanalyzed_macros: BTreeSet::new(),
            macro_diagnostics: Vec::new(),
            hygiene_renamed: false,
            static_initializers: Vec::new(),
            static_names: Vec::new(),
            global_writes: Vec::new(),
            id_components: Vec::new(),
            record_id_components: false,
            unsafe_impl_facts: Vec::new(),
            memory_api_signals: Vec::new(),
            memory_apis,
            macro_table,
            expansion_scope,
            expansion_stack: Vec::new(),
            expansion_counter: 0,
            expansion_tokens: 0,
            file_work: 0,
            expansion_cache: HashMap::with_hasher(Default::default()),
            expansions: Default::default(),
        }
    }

    /// Moves the evidence of a function that an expansion produced to the
    /// invocation site. The tokens of an expansion carry positions from the
    /// transcriber text, which every invocation of one macro repeats and which
    /// lie in no real file, so no operation or call keeps them.
    pub(crate) fn stamp_expansion(&self, frame: &mut FunctionFrame) {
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
    pub(crate) fn current_expansion(&self) -> Option<&ExpansionFrame> {
        self.expansion_stack.last()
    }

    /// What `expanded_from` evidence from this position carries. Absent for
    /// hand-written code.
    pub(crate) fn current_expanded_from(&self) -> Option<rusi_schema::ExpandedFrom> {
        self.current_expansion()
            .map(|frame| frame.expanded_from.clone())
    }

    /// The position evidence from this position carries: the innermost
    /// expansion's invocation site, or the token's own span.
    pub(crate) fn evidence_position(&self, span: Span) -> Position {
        match self.current_expansion() {
            Some(frame) => frame.position.clone(),
            None => position_from_span(&self.file_ctx.relative_file_path, span),
        }
    }

    /// The identity key for evidence at this position. Inside an expansion
    /// it combines the invocation site, the expansion's sequence number and
    /// the token's own span, so two calls of one name inside one expansion,
    /// and the same transcriber token in two invocations, stay distinct.
    pub(crate) fn evidence_span_key(&self, span: Span) -> String {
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

    /// Computes a record id whose components name this file's display path,
    /// and keeps the components beside it: the id is their digest, and the
    /// cache loader recomputes such ids from a rebased path when a stored
    /// value moves between directories.
    pub(crate) fn path_dependent_id(&mut self, prefix: &str, components: &[&str]) -> String {
        let id = stable_id(prefix, components);
        if !self.record_id_components {
            return id;
        }
        self.id_components.push((
            id.clone(),
            components
                .iter()
                .map(|component| component.to_string())
                .collect(),
        ));
        id
    }

    /// An impl's self type qualified to the crate and module that own it,
    /// which is how rustc names the impl: a type this module imports (`Uuid`
    /// under `use fakeuuid::Uuid`) is `fakeuuid::Uuid`, a type declared in
    /// this module is `app::model::Err`, a `crate::`, `self::` or `super::`
    /// path is made absolute, and anything else (a primitive, a prelude
    /// type) stays as written. Generic arguments are carried along untouched.
    pub(crate) fn qualified_self_type(&self, self_type: &str) -> String {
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
    pub(crate) fn module_qualified(&self, name: &str) -> String {
        let mut segments = vec![self.file_ctx.crate_path.clone()];
        segments.extend(self.file_ctx.module_path.iter().cloned());
        segments.push(name.to_string());
        segments.join("::")
    }

    /// Records the type names an item list declares, under the current
    /// module path, before any of the items is visited, so an impl written
    /// above its type's declaration still finds it.
    pub(crate) fn record_local_type_names(&mut self, items: &[Item]) {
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
    pub(crate) fn closure_name(&self, span: Span) -> String {
        let name = closure_symbol_name(span);
        match self.current_expansion() {
            Some(frame) => format!(
                "{name}_in_{}_{}_{}",
                frame.position.line, frame.position.column, frame.sequence
            ),
            None => name,
        }
    }

    pub(crate) fn push_declaration(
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
    pub(crate) fn push_named_declaration(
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
    pub(crate) fn visit_macro_body(&mut self, mac: &syn::Macro) {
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
        let mut resolved = None;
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
                resolved = Some(path.clone());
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

        let Some(code) = MacroCode::read(&tokens) else {
            if !explained {
                self.unanalyzed_macros.insert(format!("{path}!"));
            }
            return;
        };
        let given_to = self.given_to.replace(last_segment(&path).to_string());
        match code {
            MacroCode::Arguments(arguments) => {
                for argument in &arguments {
                    self.visit_macro_argument(argument, resolved.as_deref());
                }
            }
            MacroCode::Block(block) => syn::visit::visit_block(self, &block),
            MacroCode::Items(items) => {
                for item in &items {
                    self.visit_item(item);
                }
            }
        }
        self.given_to = given_to;
    }

    /// Emits the `macro` declaration for a `macro_rules!` definition the
    /// pre-pass collected. The definition body itself is never walked.
    pub(crate) fn declare_macro_rules(
        &mut self,
        name: Option<&proc_macro2::Ident>,
        mac: &syn::Macro,
    ) {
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
    pub(crate) fn expand_workspace_macro(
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
        // Work already spent in this file or on the file's side stops every
        // later invocation before it costs anything; the diagnostic was
        // emitted when the ceiling was reached.
        if self.file_work > macro_expand::MAX_FILE_EXPANSION_WORK
            || self.macro_table.expansion_exhausted(self.expansion_scope)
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
                        "the invocation of `{written_path}!`, or the code it writes, nests deeper than the expander reads"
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
        let in_function = self.is_in_function();
        let given_to = self.given_to.take();
        if self.expansion_stack.is_empty()
            && matches!(
                self.expansion_scope,
                macro_expand::ExpansionScope::Workspace
            )
        {
            self.expansions
                .insert(crate::item_model::site_of(mac), expanded.to_string());
        }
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
        self.given_to = given_to;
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
    pub(crate) fn record_dependency_macro_call(&mut self, resolved_path: &str, mac: &syn::Macro) {
        let name = format!("{resolved_path}!");
        let evidence_key = self.evidence_span_key(mac.path.span());
        let path = self.file_ctx.relative_file_path.clone();
        let usage_id = self.path_dependent_id("usage", &[&path, &name, &evidence_key]);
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
            cfg_disabled: false,
            target_purl: String::new(),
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
                closure_id: None,
                is_macro_call: true,
                qualified_trait_call: None,
                expanded_from: call_expanded_from,
                receiver_crate_type: None,
                local_targets: Default::default(),
                is_value: false,
            });
        }
    }

    /// Records a bare invocation that more than one `#[macro_use] extern
    /// crate` could supply: the candidates are named, the target is not
    /// guessed, and no purl is attributed.
    pub(crate) fn record_ambiguous_macro_call(
        &mut self,
        mac: &syn::Macro,
        written_path: &str,
        candidates: &[String],
    ) {
        let name = format!("{written_path}!");
        let evidence_key = self.evidence_span_key(mac.path.span());
        let path = self.file_ctx.relative_file_path.clone();
        let usage_id = self.path_dependent_id("usage", &[&path, &name, &evidence_key]);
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
            cfg_disabled: false,
            target_purl: String::new(),
        });
    }

    /// Walks the value expressions inside a `serde_json::json!` body, which
    /// is not Rust. Returns false when the body does not read as JSON with
    /// Rust value expressions, so the caller can fall back to recovery.
    pub(crate) fn visit_json_macro_body(&mut self, tokens: &proc_macro2::TokenStream) -> bool {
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

    /// Adds expansion work to this file's total and to the budget of the
    /// side the file belongs to, and says so once when either ceiling is
    /// passed. Returns whether the expansion may still be walked.
    pub(crate) fn charge_expansion_work(&mut self, mac: &syn::Macro, work: usize) -> bool {
        let written_path = path_to_string(&mac.path);
        let was_within_file = self.file_work <= macro_expand::MAX_FILE_EXPANSION_WORK;
        self.file_work = self.file_work.saturating_add(work);
        let charge = self
            .macro_table
            .charge_expansion(self.expansion_scope, work);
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
        if let macro_expand::ExpansionCharge::Exhausted { budget, reported } = charge {
            if reported {
                let message = match budget {
                    macro_expand::ExpansionBudget::Workspace => format!(
                        "the macro expansions of the workspace passed the work budget {} at \
                         `{written_path}!`; later invocations in any file are not expanded",
                        budget.ceiling()
                    ),
                    macro_expand::ExpansionBudget::Package => format!(
                        "the macro expansions of the package {} passed the work budget {} at \
                         `{written_path}!`; later invocations in any file of this package are \
                         not expanded",
                        self.file_ctx.package_name,
                        budget.ceiling()
                    ),
                    macro_expand::ExpansionBudget::Guard => format!(
                        "the macro expansions of the dependency packages passed the work \
                         budget {} at `{written_path}!`; later invocations in any file are \
                         not expanded",
                        budget.ceiling()
                    ),
                };
                self.push_macro_diagnostic(mac, message);
            }
            return false;
        }
        true
    }

    pub(crate) fn current_expansion_sequence(&self) -> usize {
        self.expansion_stack
            .last()
            .map_or(0, |frame| frame.sequence)
    }

    pub(crate) fn sync_expansion_sequence(&self) {
        EXPANSION_SEQUENCE.with(|sequence| sequence.set(self.current_expansion_sequence()));
    }

    /// Expands the workspace macro invocations in expression position inside
    /// `block` ahead of the walk, and leaves each one's value for
    /// `simple_expr`. The walk records a statement's assignment before it
    /// reaches the macro inside it, so without this a value read inside a
    /// macro (`let v = get!();`) reaches the data-flow pass as unknown. The
    /// expansion itself is kept and used by the walk, so nothing is expanded
    /// twice.
    pub(crate) fn prescan_expression_macros(&mut self, block: &syn::Block) {
        let mut finder = MacroFinder::default();
        finder.visit_block(block);
        for found in finder.found {
            self.prescan_macro(&found);
        }
    }

    /// The same for an initializer expression, such as a `static`'s.
    pub(crate) fn prescan_expression_macros_in(&mut self, expr: &Expr) {
        let mut finder = MacroFinder::default();
        finder.visit_expr(expr);
        for found in finder.found {
            self.prescan_macro(&found);
        }
    }

    pub(crate) fn prescan_macro(&mut self, mac: &syn::Macro) {
        let path = path_to_string(&mac.path);
        if path == "macro_rules"
            || self.expansion_stack.len()
                >= self.macro_table.recursion_limit(&self.file_ctx.crate_path)
            || self.file_work > macro_expand::MAX_FILE_EXPANSION_WORK
            || self.macro_table.expansion_exhausted(self.expansion_scope)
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
    pub(crate) fn invocation_site(&self, mac: &syn::Macro) -> macro_expand::Pos {
        match self.expansion_stack.first() {
            Some(frame) => frame.site,
            None => {
                let start = mac.path.span().start();
                (start.line.max(1), start.column)
            }
        }
    }

    pub(crate) fn push_macro_diagnostic(&mut self, mac: &syn::Macro, message: String) {
        self.macro_diagnostics.push(Diagnostic {
            kind: "macro".to_string(),
            message,
            package_path: Some(self.file_ctx.package_path.clone()),
            file_path: Some(self.file_ctx.relative_file_path.clone()),
            position: Some(self.evidence_position(mac.path.span())),
        });
    }

    /// The conjunction of the `#[cfg(...)]` gates currently in scope.
    pub(crate) fn current_cfg_gate(&self) -> Option<String> {
        if self.cfg_gates.is_empty() {
            return None;
        }
        Some(self.cfg_gates.join(" && "))
    }

    pub(crate) fn current_declaration_id(&self) -> Option<String> {
        self.current_function
            .as_ref()
            .map(|frame| frame.declaration_id.clone())
    }

    pub(crate) fn current_function_name(&self) -> String {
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

    pub(crate) fn push_crypto_library(
        &mut self,
        provider: &str,
        family: &str,
        span: Span,
        evidence: &str,
    ) {
        let file_path = self.file_ctx.relative_file_path.clone();
        let mut properties = IndexMap::new();
        properties.insert("evidence".to_string(), evidence.to_string());
        properties.insert("confidence".to_string(), "medium".to_string());
        let library = CryptoLibrary {
            id: self.path_dependent_id("crypto-library", &[provider, &file_path]),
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

    pub(crate) fn push_crypto_component(
        &mut self,
        detection: &CryptoDetection,
        span: Span,
        evidence: &str,
    ) {
        let rule = &detection.rule;
        let library_path = classify_crypto_import_path(&detection.symbol);
        let family = library_path.map_or(rule.kind, |(_, family)| family);
        self.push_crypto_library(rule.provider, family, span, evidence);
        let file_path = self.file_ctx.relative_file_path.clone();
        let position = self.evidence_position(span);
        let mut properties = IndexMap::new();
        properties.insert("evidence".to_string(), evidence.to_string());
        properties.insert("confidence".to_string(), "medium".to_string());
        properties.extend(detection.properties.clone());
        let evidence_key = self.evidence_span_key(span);
        let (argument_kind, argument_key) = detection.choice.fields();
        let component = CryptoComponent {
            id: self.path_dependent_id(
                "crypto-component",
                &[&detection.symbol, &file_path, &evidence_key],
            ),
            kind: rule.kind.to_string(),
            algorithm: rule.algorithm.clone(),
            provider: rule.provider.to_string(),
            operation: detection.operation.to_string(),
            symbol: detection.symbol.clone(),
            package_path: self.file_ctx.package_path.clone(),
            file_path: file_path.clone(),
            position: position.clone(),
            properties,
            algorithm_argument_kind: argument_kind.clone(),
            algorithm_argument_key: argument_key.clone(),
        };
        if !self
            .crypto
            .components
            .iter()
            .any(|existing| existing.id == component.id)
        {
            self.crypto.components.push(component);
        }
        if let Some((category, summary)) = rule.finding {
            let evidence_key = self.evidence_span_key(span);
            let finding = CryptoFinding {
                id: stable_id(
                    "crypto-finding",
                    &[category, &detection.symbol, &evidence_key],
                ),
                category: category.to_string(),
                severity: "high".to_string(),
                confidence: "medium".to_string(),
                summary: summary.to_string(),
                package_path: self.file_ctx.package_path.clone(),
                file_path,
                position,
                properties: IndexMap::new(),
                algorithm_argument_kind: argument_kind,
                algorithm_argument_key: argument_key,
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

    pub(crate) fn push_crypto_material(&mut self, span: Span, kind: &str, name: &str) {
        if !looks_like_secret_name(name) {
            return;
        }
        let file_path = self.file_ctx.relative_file_path.clone();
        let evidence_key = self.evidence_span_key(span);
        let material = CryptoMaterial {
            id: self.path_dependent_id("crypto-material", &[kind, name, &file_path, &evidence_key]),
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
    pub(crate) fn initializer_expr(&self, expr: &Expr) -> SimpleExpr {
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
    pub(crate) fn alias_closure_parameter(&mut self, closure_id: &str, alias: &str) {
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

    /// Records which iterator the closure `closure_id` takes its parameter
    /// from, when the parameter is a plain name with no written type.
    pub(crate) fn record_closure_element(
        &mut self,
        closure_id: &str,
        closure: &ExprClosure,
        iterator: &Expr,
    ) {
        if !self.collect_bodies {
            return;
        }
        let Some(param) = closure.inputs.first().and_then(|input| match input {
            Pat::Ident(_) | Pat::Reference(_) => loop_pattern_ident(input),
            _ => None,
        }) else {
            return;
        };
        let Some(frame) = &self.current_function else {
            return;
        };
        let (source, outer_types) = frame.outer_value(simple_expr(iterator));
        if let Some(record) = self
            .functions
            .iter_mut()
            .rev()
            .find(|record| record.declaration.id == closure_id)
        {
            record.closure_element = Some(ClosureElement {
                param,
                source,
                outer_types,
            });
        }
    }

    pub(crate) fn collect_inline_closure(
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
                closure_id: Some(id.clone()),
                is_macro_call: false,
                qualified_trait_call: None,
                expanded_from: closure_expanded_from,
                receiver_crate_type: None,
                local_targets: Default::default(),
                is_value: false,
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
            param_type_texts: BTreeMap::new(),
            declared_element_types: BTreeMap::new(),
            loop_iterables: Vec::new(),
            collect_bodies: self.collect_bodies,
            bound_closures: Vec::new(),
            global_writes: Vec::new(),
            runs: None,
            values: Vec::new(),
            expanded_values: Vec::new(),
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
        self.global_writes.extend(
            finished
                .global_writes
                .iter()
                .map(|name| (declaration.id.clone(), name.clone())),
        );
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
            closure_element: None,
            implemented_trait: None,
            has_body: self.collect_bodies,
            runs: None,
            is_provided: false,
            values: finished.values.clone(),
            expanded_values: finished.expanded_values.clone(),
            expanded_from: self.current_expanded_from(),
        });
        self.current_function = previous;
        id
    }
}

impl<'ast> Visit<'ast> for SourceCollector {
    fn visit_file(&mut self, node: &'ast syn::File) {
        self.scoped_imports = collect_scoped_imports(
            node,
            &self.evaluator,
            &self.file_ctx.module_path,
            &self.file_ctx.package_path,
            &self.file_ctx.relative_file_path,
        );
        self.record_local_type_names(&node.items);
        self.prepare_crypto_scope(node);
        syn::visit::visit_file(self, node);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        let first = self.crypto.components.len();
        syn::visit::visit_local(self, node);
        self.bind_components(&node.pat, first);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        self.detect_crypto_path(node);
        syn::visit::visit_path(self, node);
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.block_scopes.push(block_scope_id(node));
        syn::visit::visit_block(self, node);
        self.block_scopes.pop();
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
            param_type_texts: function_parameters(&node.sig)
                .into_iter()
                .zip(function_parameter_types(&node.sig))
                .collect(),
            declared_element_types: BTreeMap::new(),
            loop_iterables: Vec::new(),
            collect_bodies: self.collect_bodies,
            bound_closures: Vec::new(),
            global_writes: Vec::new(),
            runs: None,
            values: Vec::new(),
            expanded_values: Vec::new(),
        });
        self.visit_constants_of_types(|found| found.visit_signature(&node.sig));
        self.prescan_expression_macros(&node.block);
        self.visit_block(&node.block);
        let mut finished = self.current_function.take().expect("function frame exists");
        if let Some(tail_expr) = block_tail_expr(&node.block) {
            finished.operations.push(Operation::Return(tail_expr));
        }
        finished.apply_bound_closures();
        self.global_writes.extend(
            finished
                .global_writes
                .iter()
                .map(|name| (declaration.id.clone(), name.clone())),
        );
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
            closure_element: None,
            implemented_trait: None,
            has_body: self.collect_bodies,
            runs: None,
            is_provided: false,
            values: finished.values.clone(),
            expanded_values: finished.expanded_values.clone(),
            expanded_from: self.current_expanded_from(),
        });
        self.current_function = previous;
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        let receiver = node.self_ty.to_token_stream().to_string().replace(' ', "");
        let trait_name = node.trait_.as_ref().map(|(path, _)| path_to_string(path));
        // An `unsafe impl` is the inventory the memory-safety SEND rule
        // reads; the stable backend records it as a signal so the analysis
        // sees it without the compiler backend's MIR.
        if let Some(unsafety) = node.unsafety.as_ref() {
            let scope = format!(
                "impl {}for {}",
                trait_name
                    .as_deref()
                    .map(|trait_text| format!("{trait_text} "))
                    .unwrap_or_default(),
                receiver
            );
            let module_symbol = self.module_qualified(&scope);
            let id = self.path_dependent_id("signal", &[&module_symbol, "unsafe-impl"]);
            let description = format!("unsafe impl detected: {scope}");
            self.security_signals.push(SecuritySignal {
                id,
                category: "unsafe-code".to_string(),
                severity: "medium".to_string(),
                confidence: "high".to_string(),
                description,
                package_path: self.file_ctx.package_path.clone(),
                purl: String::new(),
                file_path: self.file_ctx.relative_file_path.clone(),
                position: position_from_span(&self.file_ctx.relative_file_path, node.span()),
                cfg_gate: self.current_cfg_gate(),
                properties: IndexMap::new(),
                expanded_from: self.current_expanded_from(),
            });
            // The same impl as a fact, with the parts the SEND rule reads:
            // the trait, the type parameters, and the ones no Send or Sync
            // clause bounds.
            if let Some(fact) = memsafe_stable::UnsafeImplFact::from_item_impl(
                &self.file_ctx.relative_file_path,
                node,
                self.evidence_position(unsafety.span),
            ) {
                self.unsafe_impl_facts.push(fact);
            }
        }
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
        let previous_prefix = self.associated_prefix.replace(
            method_qualified_prefix
                .clone()
                .unwrap_or_else(|| self.module_qualified(&receiver)),
        );
        self.visit_impl_header(
            node,
            &match trait_with_args.as_deref() {
                Some(trait_text) => format!("<impl {trait_text} for {impl_type_qualified}>"),
                None => format!("<impl {receiver}>"),
            },
        );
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
                    param_type_texts: function_parameters(&method.sig)
                        .into_iter()
                        .zip(function_parameter_types(&method.sig))
                        .collect(),
                    declared_element_types: BTreeMap::new(),
                    loop_iterables: Vec::new(),
                    collect_bodies: self.collect_bodies,
                    bound_closures: Vec::new(),
                    global_writes: Vec::new(),
                    runs: None,
                    values: Vec::new(),
                    expanded_values: Vec::new(),
                });
                self.visit_constants_of_types(|found| found.visit_signature(&method.sig));
                self.prescan_expression_macros(&method.block);
                self.visit_block(&method.block);
                let mut finished = self.current_function.take().expect("method frame exists");
                if let Some(tail_expr) = block_tail_expr(&method.block) {
                    finished.operations.push(Operation::Return(tail_expr));
                }
                finished.apply_bound_closures();
                self.global_writes.extend(
                    finished
                        .global_writes
                        .iter()
                        .map(|name| (declaration.id.clone(), name.clone())),
                );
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
                    closure_element: None,
                    implemented_trait: None,
                    has_body: self.collect_bodies,
                    runs: None,
                    is_provided: false,
                    values: finished.values.clone(),
                    expanded_values: finished.expanded_values.clone(),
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
        self.associated_prefix = previous_prefix;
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
            let outer_blocks = std::mem::take(&mut self.block_scopes);
            self.record_local_type_names(items);
            syn::visit::visit_item_mod(self, node);
            self.block_scopes = outer_blocks;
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
        let mut declared = None;
        match node {
            Item::Struct(item) => {
                declared = Some(self.push_declaration(
                    &item.ident.to_string(),
                    "struct",
                    item.to_token_stream().to_string(),
                    None,
                    item.ident.span(),
                ));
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
            Item::Static(item) => self.static_names.push(item.ident.to_string()),
            Item::Enum(item) => {
                declared = Some(self.push_declaration(
                    &item.ident.to_string(),
                    "enum",
                    item.to_token_stream().to_string(),
                    None,
                    item.ident.span(),
                ));
            }
            Item::Trait(item) => {
                declared = Some(self.push_declaration(
                    &item.ident.to_string(),
                    "trait",
                    item.to_token_stream().to_string(),
                    None,
                    item.ident.span(),
                ));
                if item.unsafety.is_some() {
                    let symbol = self.module_qualified(&item.ident.to_string());
                    let id = self.path_dependent_id("signal", &[&symbol, "unsafe-trait"]);
                    let description = format!("unsafe trait {} detected", item.ident);
                    self.security_signals.push(SecuritySignal {
                        id,
                        category: "unsafe-code".to_string(),
                        severity: "medium".to_string(),
                        confidence: "high".to_string(),
                        description,
                        package_path: self.file_ctx.package_path.clone(),
                        purl: String::new(),
                        file_path: self.file_ctx.relative_file_path.clone(),
                        position: position_from_span(
                            &self.file_ctx.relative_file_path,
                            item.span(),
                        ),
                        cfg_gate: self.current_cfg_gate(),
                        properties: IndexMap::new(),
                        expanded_from: self.current_expanded_from(),
                    });
                }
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
        self.visit_item_code(node, declared);
        if gate.is_some() {
            self.cfg_gates.pop();
        }
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        let start = start_of_call(&node.attrs, &node.func);
        let callee_name = callee_text_from_expr(&node.func);
        let qualified_trait_call = qualified_trait_call_parts(&node.func);
        let in_tls_config = self.enter_tls(&Expr::Call(node.clone()));
        if in_tls_config {
            self.link_tls_arguments(node.args.iter());
        }
        self.detect_crypto_call(node);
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
                let evidence_key = self.evidence_span_key(start);
                let path = self.file_ctx.relative_file_path.clone();
                let signal_id =
                    self.path_dependent_id("signal", &[&path, "env-mutation", &evidence_key]);
                self.security_signals.push(SecuritySignal {
                    id: signal_id,
                    category: "env-mutation".to_string(),
                    severity: "low".to_string(),
                    confidence: "high".to_string(),
                    description: format!("environment mutation via {suffix}"),
                    package_path: self.file_ctx.package_path.clone(),
                    purl: String::new(),
                    file_path: self.file_ctx.relative_file_path.clone(),
                    position: self.evidence_position(start),
                    cfg_gate: self.current_cfg_gate(),
                    properties: IndexMap::new(),
                    expanded_from: self.current_expanded_from(),
                });
            }
        }
        let evidence_key = self.evidence_span_key(start);
        let path = self.file_ctx.relative_file_path.clone();
        let usage_id = self.path_dependent_id("usage", &[&path, &callee_name, &evidence_key]);
        self.usages.push(LibraryUsage {
            id: usage_id,
            kind: "call".to_string(),
            name: callee_name.clone(),
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            enclosing_declaration: self.current_declaration_id(),
            position: self.evidence_position(start),
            properties: IndexMap::new(),
            expanded_from: self.current_expanded_from(),
            cfg_disabled: false,
            target_purl: String::new(),
        });

        let (call_position, expanded_from) =
            (self.evidence_position(start), self.current_expanded_from());
        // A trait-form qualified call (`ToJson::<RpcCtx>::to_json(&id)`)
        // names no self type; its first argument is the receiver, and its
        // type narrows the impls the call can reach.
        let trait_form = qualified_trait_call
            .as_ref()
            .is_some_and(|parts| parts.self_type.is_none());
        let call = SimplifiedCall {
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
            closure_id: None,
            is_macro_call: false,
            qualified_trait_call: qualified_trait_call.clone(),
            expanded_from: expanded_from.clone(),
            receiver_crate_type: None,
            local_targets: Default::default(),
            is_value: false,
        };
        let (position, site_key) = (
            call.position.clone(),
            self.evidence_span_key(node.func.span()),
        );
        let receiver = trait_form.then(|| node.args.first()).flatten();
        self.record_memory_api_call(&call, receiver, position, site_key);
        if let Some(frame) = self.current_function.as_mut() {
            let args = node.args.iter().map(simple_expr).collect::<Vec<_>>();
            let expr = SimpleExpr::Call {
                callee: callee_name.clone(),
                args: args.clone(),
                position: call_position.clone(),
            };
            frame.record_operation(Operation::Expr(expr));
            frame.record_call(call);
        }
        match &*node.func {
            // The function that is called is no value.
            Expr::Path(path) => syn::visit::visit_expr_path(self, path),
            function => syn::visit::visit_expr(self, function),
        }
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
        self.leave_tls(in_tls_config);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let callee_name = method_call_callee(&node.receiver, &node.method.to_string());
        let receiver_text = receiver_text(&node.receiver);
        let start = start_of_call(&node.attrs, &node.receiver);
        let in_tls_config = self.enter_tls(&node.receiver);
        if in_tls_config {
            self.link_tls_arguments(node.args.iter());
        }
        self.trusted_proxy_signal_for_receiver(&receiver_text, start);
        let evidence_key = self.evidence_span_key(start);
        let path = self.file_ctx.relative_file_path.clone();
        let usage_id = self.path_dependent_id("usage", &[&path, &callee_name, &evidence_key]);
        let mut properties = IndexMap::new();
        properties.insert("receiver".to_string(), receiver_text.clone());
        self.usages.push(LibraryUsage {
            id: usage_id,
            kind: "method-call".to_string(),
            name: callee_name.clone(),
            package_path: self.file_ctx.package_path.clone(),
            purl: String::new(),
            enclosing_declaration: self.current_declaration_id(),
            position: self.evidence_position(start),
            properties,
            expanded_from: self.current_expanded_from(),
            cfg_disabled: false,
            target_purl: String::new(),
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
            self.evidence_position(start),
            self.current_expanded_from(),
        );
        let simplified = SimplifiedCall {
            callee_text: callee_name.clone(),
            position: call_position.clone(),
            receiver_text: Some(receiver_text.clone()),
            receiver_expr: Some(simple_expr(&node.receiver)),
            method_name: Some(node.method.to_string()),
            is_higher_order: false,
            closure_id: None,
            is_macro_call: false,
            qualified_trait_call: None,
            expanded_from: expanded_from.clone(),
            receiver_crate_type: None,
            local_targets: Default::default(),
            is_value: false,
        };
        let site_key = self.evidence_span_key(node.method.span());
        self.record_memory_api_call(
            &simplified,
            Some(&node.receiver),
            method_position.clone(),
            site_key,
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
            frame.record_operation(Operation::Expr(call));
            frame.record_call(simplified);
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
                if index == 0 && ELEMENT_CLOSURE_METHODS.contains(&method_name.as_str()) {
                    self.record_closure_element(&closure_id, closure, &node.receiver);
                }
                if index == 0
                    && let Some(global) = &local_key
                {
                    self.alias_closure_parameter(&closure_id, global);
                }
            } else {
                syn::visit::visit_expr(self, arg);
            }
        }
        self.leave_tls(in_tls_config);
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
        self.visit_macro_item(&node.mac);
    }

    fn visit_impl_item_macro(&mut self, node: &'ast syn::ImplItemMacro) {
        self.visit_macro_item(&node.mac);
    }

    fn visit_trait_item_macro(&mut self, node: &'ast syn::TraitItemMacro) {
        self.visit_macro_item(&node.mac);
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        self.visit_associated_constant(&node.ident, &node.attrs, |collector| {
            syn::visit::visit_impl_item_const(collector, node);
        });
    }

    fn visit_trait_item_const(&mut self, node: &'ast syn::TraitItemConst) {
        self.visit_associated_constant(&node.ident, &node.attrs, |collector| {
            syn::visit::visit_trait_item_const(collector, node);
        });
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        let prefix = self.module_qualified(&node.ident.to_string());
        let previous = self.associated_prefix.replace(prefix);
        syn::visit::visit_item_trait(self, node);
        self.associated_prefix = previous;
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if !self.is_workspace_file() || self.is_in_function() {
            return syn::visit::visit_trait_item_fn(self, node);
        }
        let gate = CfgExpr::from_attrs(&node.attrs);
        if !self.evaluator.is_enabled(&gate) {
            return;
        }
        match &node.default {
            Some(block) => self.collect_provided_method(node, block, gate.display()),
            None => syn::visit::visit_trait_item_fn(self, node),
        }
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if self.is_workspace_file() && self.current_function.is_some() {
            let expanded = self
                .current_expanded_from()
                .map(|expanded_from| ExpandedValue {
                    position: self.evidence_position(node.span()),
                    path: callee_text_from_expr(&Expr::Path(node.clone())),
                    expanded_from,
                });
            if let Some(frame) = self.current_function.as_mut() {
                let start = node.span().start();
                match expanded {
                    Some(value) => frame.expanded_values.push(value),
                    None => frame.values.push((start.line, start.column + 1)),
                }
            }
        }
        syn::visit::visit_expr_path(self, node);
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
        let evidence_key = self.evidence_span_key(node.span());
        let path = self.file_ctx.relative_file_path.clone();
        let signal_id = self.path_dependent_id("signal", &[&path, "unsafe-block", &evidence_key]);
        self.security_signals.push(SecuritySignal {
            id: signal_id,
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
pub(crate) fn rename_binding_in_operation(operation: &mut Operation, from: &str, to: &str) {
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

pub(crate) fn rename_binding_in_expr(expr: &mut SimpleExpr, from: &str, to: &str) {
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
pub(crate) fn closure_captures(record: &FunctionRecord) -> Vec<String> {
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
pub(crate) fn collect_expr_vars(expr: &SimpleExpr, out: &mut BTreeSet<String>) {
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
pub(crate) fn bound_closure_in_effect<'a>(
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
pub(crate) fn rewrite_bound_closure_operation(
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

pub(crate) fn rewrite_bound_closure_expr(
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
pub(crate) fn impl_is_blanket(node: &ItemImpl) -> bool {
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

pub(crate) fn flatten_use_tree(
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
pub(crate) fn function_parameters(sig: &Signature) -> Vec<String> {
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
pub(crate) fn parameter_pattern_bindings<'p>(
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

pub(crate) fn signature_patterns(sig: &Signature) -> impl Iterator<Item = Option<&Pat>> {
    sig.inputs.iter().map(|input| match input {
        FnArg::Typed(pat_type) => Some(pat_type.pat.as_ref()),
        FnArg::Receiver(_) => None,
    })
}

pub(crate) fn function_parameter_types(sig: &Signature) -> Vec<String> {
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

pub(crate) fn function_return_type(sig: &Signature) -> String {
    match &sig.output {
        ReturnType::Default => "()".to_string(),
        ReturnType::Type(_, ty) => ty.to_token_stream().to_string(),
    }
}

pub(crate) fn closure_parameters(closure: &ExprClosure) -> Vec<String> {
    closure
        .inputs
        .iter()
        .enumerate()
        .map(|(index, input)| closure_parameter_name(input, index))
        .collect()
}

pub(crate) fn closure_parameter_types(closure: &ExprClosure) -> Vec<String> {
    closure
        .inputs
        .iter()
        .map(|input| match input {
            Pat::Type(PatType { ty, .. }) => ty.to_token_stream().to_string(),
            _ => "_".to_string(),
        })
        .collect()
}

pub(crate) fn closure_parameter_name(input: &Pat, index: usize) -> String {
    match input {
        Pat::Ident(ident) => ident.ident.to_string(),
        Pat::Type(PatType { pat, .. }) => match &**pat {
            Pat::Ident(ident) => ident.ident.to_string(),
            _ => format!("arg_{index}"),
        },
        _ => format!("arg_{index}"),
    }
}

pub(crate) fn closure_source_categories(
    closure: &ExprClosure,
    category: &str,
) -> BTreeMap<usize, String> {
    let mut sources = BTreeMap::new();
    for (index, _) in closure.inputs.iter().enumerate() {
        sources.insert(index, category.to_string());
    }
    sources
}

pub(crate) fn closure_return_type(_closure: &ExprClosure) -> String {
    "_".to_string()
}

pub(crate) fn closure_symbol_name(span: Span) -> String {
    let start = span.start();
    format!("closure_{}_{}", start.line, start.column + 1)
}

pub(crate) fn visit_callable_body<'ast, V: Visit<'ast>>(visitor: &mut V, body: &'ast Expr) {
    match body {
        Expr::Block(ExprBlock { block, .. }) => visitor.visit_block(block),
        Expr::Async(ExprAsync { block, .. }) => visitor.visit_block(block),
        other => syn::visit::visit_expr(visitor, other),
    }
}

/// The value a closure argument contributes to a combinator's result: its
/// tail expression, with its own parameters blanked out. The parameters are
/// bound by the combinator (to the receiver's element, whose data the
/// receiver already carries), so a same-named variable of the enclosing
/// function must not be read in their place.
pub(crate) fn closure_value_expr(closure: &ExprClosure) -> SimpleExpr {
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

pub(crate) fn blank_binding_in_expr(expr: &mut SimpleExpr, name: &str) {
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

pub(crate) fn callable_body_tail_expr(body: &Expr) -> Option<SimpleExpr> {
    match body {
        Expr::Block(ExprBlock { block, .. }) => block_tail_expr(block),
        Expr::Async(ExprAsync { block, .. }) => block_tail_expr(block),
        Expr::Return(_) => None,
        other => Some(simple_expr(other)),
    }
}

pub(crate) fn http_source_type_patterns() -> &'static [&'static str] {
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
pub(crate) fn proxy_derived_source_type_patterns() -> &'static [&'static str] {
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

pub(crate) fn http_route_attr_names() -> &'static [&'static str] {
    &[
        "get", "post", "put", "delete", "patch", "head", "options", "route", "routes", "handler",
        "endpoint", "oai", "method", "trace",
    ]
}

pub(crate) fn looks_like_http_payload_type(normalized: &str) -> bool {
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

pub(crate) fn looks_like_injected_framework_state(normalized: &str) -> bool {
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

pub(crate) fn infer_param_source_categories(param_types: &[String]) -> BTreeMap<usize, String> {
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

pub(crate) fn infer_param_source_categories_with_attrs(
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

pub(crate) fn inline_closure_source_category_for_call(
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

pub(crate) fn inline_closure_source_category_for_method_call(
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
pub(crate) fn count_tokens(tokens: &proc_macro2::TokenStream) -> usize {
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

pub(crate) fn override_operation_position(operation: &mut Operation, position: &Position) {
    match operation {
        Operation::Assign { value, .. }
        | Operation::AssignField { value, .. }
        | Operation::AssignDeref { value, .. }
        | Operation::Expr(value)
        | Operation::Return(value) => override_expr_position(value, position),
    }
}

pub(crate) fn override_expr_position(expr: &mut SimpleExpr, position: &Position) {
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
pub(crate) fn collect_json_values(tokens: &[TokenTree], out: &mut Vec<Expr>) -> bool {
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

pub(crate) fn collect_json_expression(tokens: &[TokenTree], out: &mut Vec<Expr>) -> bool {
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
pub(crate) fn split_top_level_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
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

pub(crate) fn rewrite_static_ref_tokens(
    tokens: proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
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
pub(crate) const WRITE_MACRO_CALLEE: &str = "write!#io";

/// The pseudo-call a `write!`/`writeln!` macro lowers to, from its raw tokens:
/// `[writer, values..]`, with the format string replaced by the variables its
/// inline placeholders name (`"{secret}"`). The position is the macro name's,
/// so the statement-form and expression-form records of one macro produce one
/// sink node.
pub(crate) fn write_macro_simple_expr(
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
pub(crate) fn format_macro_values(mut args: impl Iterator<Item = Expr>) -> Vec<SimpleExpr> {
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
pub(crate) fn inline_format_captures(template: &str) -> Vec<String> {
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

pub(crate) fn parse_macro_like_call(expr: &ExprMacro) -> Option<SimpleExpr> {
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
pub(crate) fn looks_like_sql_text(text: &str) -> bool {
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

pub(crate) fn optional_crypto_evidence(crypto: &CryptoEvidence) -> Option<CryptoEvidence> {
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

pub(crate) fn looks_like_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "key", "secret", "password", "token", "nonce", "salt", "iv", "seed",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub(crate) fn classify_secret_name_kind(name: &str) -> &'static str {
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

pub(crate) fn built_in_sanitizer_patterns() -> &'static [&'static str] {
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

pub(crate) fn is_sanitizer_call(callee: &str) -> bool {
    let normalized = normalize_pattern_text(callee);
    built_in_sanitizer_patterns()
        .iter()
        .any(|pattern| pattern_matches_callee(&normalized, pattern))
}

pub(crate) fn method_call_callee(receiver: &Expr, method: &str) -> String {
    // The text of a long chain is only written out where it can matter.
    if !matches!(method, "body" | "html") {
        return method.to_string();
    }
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
