use super::*;

/// Function name (qualified, stripped of its package, and bare) -> the ids
/// of the records that declare it.
pub(crate) fn build_local_function_index(
    functions: &[FunctionRecord],
) -> HashMap<String, Vec<String>> {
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

/// Where the type names a file uses come from, read from its `use` items.
///
/// A receiver's type reaches the resolver as a bare token (`Mutex`), and every
/// crate in the closure may declare a type of that name. The imports of the
/// file the call sits in say which one the token means: a name imported from
/// `std`, `core` or `alloc` is the standard library's, and a name imported from
/// another crate is that crate's. A name neither imported nor imported through
/// `crate`/`self`/`super` belongs to the caller's own crate.
#[derive(Debug, Default)]
pub(crate) struct TypeScope {
    /// Names the file imports from the standard library.
    pub(crate) std_types: HashSet<String>,
    /// Names the file imports from a crate other than the caller's own and
    /// the standard library.
    pub(crate) external_types: HashSet<String>,
}

impl TypeScope {
    /// The scope of one file, or `None` when it imports nothing that names a
    /// type. Glob imports are not read: a glob can only supply
    /// names the file does not declare or import itself.
    pub(crate) fn of_file(use_records: &[UseRecord], module_path: &[String]) -> Option<Self> {
        let mut scope = Self::default();
        for record in use_records {
            // Imports inside an inline module of the file count too: the
            // call sites are not told apart by module, so a name imported
            // two ways anywhere in the file is not decided.
            if record.is_glob || !record.module_path.starts_with(module_path) {
                continue;
            }
            let name = record
                .alias
                .as_deref()
                .unwrap_or_else(|| last_segment(&record.path));
            match record.path.split("::").next().unwrap_or_default() {
                "std" | "core" | "alloc" => scope.std_types.insert(name.to_string()),
                "crate" | "self" | "super" => false,
                _ => scope.external_types.insert(name.to_string()),
            };
        }
        // A name imported from two places is not decided by either.
        let ambiguous: Vec<String> = scope
            .std_types
            .intersection(&scope.external_types)
            .cloned()
            .collect();
        for name in ambiguous {
            scope.std_types.remove(&name);
        }
        (!scope.std_types.is_empty() || !scope.external_types.is_empty()).then_some(scope)
    }
}

/// The name facts of one function record, read once per build.
///
/// Receiver-type filtering asks two questions of each candidate's qualified
/// name: does it declare the receiver's type token, and is its last segment
/// the method's name. Both answers are fixed for the whole build, so the
/// segments are split out of the name (on `::` outside generic arguments)
/// once per record rather than once per candidate of every call site.
#[derive(Debug, Clone)]
pub(crate) struct FunctionNameFacts<'a> {
    /// The generic-free segments the name declares, sorted for a binary
    /// search. For a name spelled after an impl block these are the segments
    /// of the impl's self type, with the self type as written added; for
    /// every other name they are the name's own segments.
    pub(crate) declares: Vec<&'a str>,
    /// The name's text after its last `::`.
    pub(crate) last_segment: &'a str,
    /// The whole qualified name.
    pub(crate) qualified_name: &'a str,
    /// How a call may name the function, read from its declaration.
    pub(crate) shape: CallShape,
}

/// How a call may name a function, read from its declaration.
///
/// The call syntax decides what a call can reach: `value.name(..)` only
/// names a method that takes `self`, and a bare `name(..)` only names a free
/// function (or something the index does not hold, such as a tuple-struct
/// constructor or a prelude function).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallShape {
    /// A free function, `fn name(..)` outside any impl or trait.
    Free,
    /// An impl or trait function whose first parameter is `self`.
    SelfMethod,
    /// Any other declaration: an associated function without `self`, a
    /// closure, and so on. Reached only through a path.
    Other,
}

impl CallShape {
    pub(crate) fn of(declaration: &Declaration) -> Self {
        match declaration.kind.as_str() {
            "function" | "unsafe-function" if declaration.receiver.is_none() => Self::Free,
            "method" | "unsafe-method" if signature_takes_self(&declaration.signature) => {
                Self::SelfMethod
            }
            _ => Self::Other,
        }
    }
}

/// Whether a signature as written (`fn get (& mut self , key : & str)`) has a
/// `self` first parameter. The parameter list opens at the first `(` outside
/// any generic parameter list, whose bounds may hold parentheses of their own.
pub(crate) fn signature_takes_self(signature: &str) -> bool {
    let mut depth = 0usize;
    let mut params = None;
    for (index, ch) in signature.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            '(' if depth == 0 => {
                params = Some(&signature[index + 1..]);
                break;
            }
            _ => {}
        }
    }
    let Some(params) = params else {
        return false;
    };
    let mut rest = params.trim_start();
    loop {
        let trimmed = rest
            .strip_prefix('&')
            .or_else(|| rest.strip_prefix("mut "))
            .map(str::trim_start);
        if let Some(trimmed) = trimmed {
            rest = trimmed;
            continue;
        }
        // A lifetime on the reference: `& 'a self`.
        if let Some(after_tick) = rest.strip_prefix('\'') {
            rest = after_tick
                .trim_start_matches(|ch: char| ch.is_alphanumeric() || ch == '_')
                .trim_start();
            continue;
        }
        break;
    }
    rest.strip_prefix("self")
        .is_some_and(|after| !after.starts_with(|ch: char| ch.is_alphanumeric() || ch == '_'))
}

impl FunctionNameFacts<'_> {
    /// Whether the name declares `type_token` and ends with `method`, the
    /// two questions the receiver-type filter asks of every candidate.
    pub(crate) fn declares_and_ends_with(&self, type_token: &str, method: &str) -> bool {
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
pub(crate) fn name_facts_of(qname: &str) -> FunctionNameFacts<'_> {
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
        qualified_name: qname,
        shape: CallShape::Other,
    }
}

/// Reads the name facts of every record, from the record's own qualified
/// name, so the slices borrow rather than copy.
pub(crate) fn build_function_name_facts(
    functions: &[FunctionRecord],
) -> Vec<FunctionNameFacts<'_>> {
    functions
        .iter()
        .map(|function| FunctionNameFacts {
            shape: CallShape::of(&function.declaration),
            ..name_facts_of(function.declaration.qualified_name.as_str())
        })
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
pub(crate) struct FunctionIdInterner<'a> {
    pub(crate) strings: Vec<&'a str>,
    pub(crate) lookup: HashMap<&'a str, u32>,
    pub(crate) record_count: usize,
}

impl<'a> FunctionIdInterner<'a> {
    /// Interns every record id in position order, then every id the trait
    /// indexes mention that is not a record's, so a handle resolves without
    /// a hash lookup.
    pub(crate) fn build(
        functions: &'a [FunctionRecord],
        trait_index: &'a TraitImplIndex,
    ) -> FunctionIdInterner<'a> {
        let mut interner = FunctionIdInterner {
            strings: Vec::with_capacity(functions.len()),
            lookup: HashMap::with_capacity_and_hasher(functions.len(), Default::default()),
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
    pub(crate) fn position(&self, handle: u32) -> Option<usize> {
        ((handle as usize) < self.record_count).then_some(handle as usize)
    }

    /// The id text a handle stands for.
    pub(crate) fn id(&self, handle: u32) -> &'a str {
        self.strings[handle as usize]
    }

    /// The handle of an id the indexes are known to hold.
    pub(crate) fn handle_of(&self, id: &str) -> u32 {
        self.lookup[id]
    }

    /// The handle of the function record with this id, if the build has one.
    pub(crate) fn record_handle(&self, id: &str) -> Option<u32> {
        self.lookup
            .get(id)
            .copied()
            .filter(|handle| self.position(*handle).is_some())
    }
}

/// Function name (qualified, stripped of its package, and bare) -> the
/// positions of the records that declare it, which are also their ids'
/// [`FunctionIdInterner`] handles.
pub(crate) fn build_local_position_index(
    functions: &[FunctionRecord],
) -> HashMap<String, Vec<u32>> {
    let mut index: HashMap<String, Vec<u32>> = HashMap::with_hasher(Default::default());
    for (position, function) in functions.iter().enumerate() {
        if !function.has_callable_name() {
            continue;
        }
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

pub(crate) fn resolve_call_target(
    callee: &str,
    package_path: &str,
    local_index: &HashMap<String, Vec<String>>,
    trait_index: Option<&TraitImplIndex>,
) -> Option<String> {
    resolve_call_target_by(callee, package_path, local_index, trait_index).map(|(id, _)| id)
}

/// [`resolve_call_target`], with whether the last segment of the callee is all
/// that matched the target.
pub(crate) fn resolve_call_target_by(
    callee: &str,
    package_path: &str,
    local_index: &HashMap<String, Vec<String>>,
    trait_index: Option<&TraitImplIndex>,
) -> Option<(String, bool)> {
    stats::work()
        .resolve_call_target_calls
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let normalized = normalize_local_path(callee, package_path);
    if let Some(ids) = local_index.get(&normalized)
        && ids.len() == 1
    {
        return Some((ids[0].clone(), false));
    }
    if let Some(ids) = local_index.get(callee)
        && ids.len() == 1
    {
        return Some((ids[0].clone(), !callee.contains("::")));
    }
    if let Some(ids) = local_index.get(last_segment(callee))
        && ids.len() == 1
    {
        return Some((ids[0].clone(), true));
    }
    if let Some(trait_index) = trait_index {
        let last = last_segment(callee);
        if let Some(impl_ids) = trait_index.method_to_impls.get(last)
            && impl_ids.len() == 1
        {
            return Some((impl_ids[0].clone(), true));
        }
        if let Some(impl_ids) = trait_index.method_to_impls.get(callee)
            && impl_ids.len() == 1
        {
            return Some((impl_ids[0].clone(), true));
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
pub(crate) enum CallProvenance {
    /// One local target, named by a fully-qualified path or by a bare
    /// free-function name.
    Static,
    /// Several local candidates, or one picked by a method name alone with
    /// the receiver's type unknown; emitted as a sound over-approximation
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
    pub(crate) fn call_type(self) -> &'static str {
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
pub(crate) struct ResolvedCall {
    pub(crate) target_id: u32,
    pub(crate) provenance: CallProvenance,
    /// Trait whose vtable dispatches the call, when the receiver is a trait
    /// object resolved through that trait's impls. `None` for every other
    /// resolution shape.
    pub(crate) dispatch_trait: Option<String>,
    /// Whether the target was found by a method's or trait's name with no
    /// type to confirm it. Such a target in a dependency is possible only
    /// when the reached code can hold a value of that crate.
    pub(crate) by_name: bool,
    /// Whether the target is the body that a trait provides, which is one more
    /// target beside the `impl` blocks and takes no place of theirs.
    pub(crate) is_provided: bool,
}

/// The candidates of one method name: what the local index and the trait
/// impls hold for it, and their union with the locals first and the traits
/// the locals do not already carry.
///
/// Every call site of the same method name reads the same three lists, so
/// they are built once per name and shared through `Arc` instead of being
/// cloned apart per site.
#[derive(Debug, Clone)]
pub(crate) struct MethodCandidates {
    pub(crate) local: std::sync::Arc<Vec<u32>>,
    pub(crate) trait_candidates: std::sync::Arc<Vec<u32>>,
    pub(crate) combined: std::sync::Arc<Vec<u32>>,
}

/// The workspace-wide indexes call resolution consults.
///
/// Grouped because they are always used together and always live as long as one
/// call-graph build: a resolver needs all of them to answer a single call site.
pub(crate) struct ResolutionContext<'a> {
    /// Function name (qualified, stripped, and bare) -> id handles.
    pub(crate) local_index: &'a HashMap<String, Vec<u32>>,
    pub(crate) trait_index: &'a TraitImplIndex,
    /// Trait-impl method ids by method name, as handles.
    pub(crate) trait_method_candidates: &'a HashMap<&'a str, std::sync::Arc<Vec<u32>>>,
    /// Blanket-impl method ids by method name, as handles.
    pub(crate) blanket_method_candidates: &'a HashMap<&'a str, std::sync::Arc<Vec<u32>>>,
    /// Trait-impl method ids by dispatching trait, as handles: the set a
    /// trait-object receiver's vtable can reach.
    pub(crate) trait_dispatch_sets: &'a HashMap<&'a str, std::sync::Arc<HashSet<u32>>>,
    /// The id handles' texts and record positions.
    pub(crate) interner: &'a FunctionIdInterner<'a>,
    /// Per-record name facts for the receiver-type filter.
    pub(crate) name_facts: &'a [FunctionNameFacts<'a>],
    /// `"<TypeToken>::<field>" -> field's type token`.
    pub(crate) field_types: &'a HashMap<String, String>,
    /// `"<TypeToken>::<field>" -> field's element type token`, for container
    /// fields whose elements dispatch (`handlers: Vec<Box<dyn Handler>>`).
    pub(crate) field_element_types: &'a HashMap<String, String>,
    pub(crate) return_types: &'a ReturnTypeIndex,
    /// Type names declared in the analyzed code. Membership is what lets a
    /// missing method be read as "this call leaves the analyzed code" rather
    /// than "we do not know".
    pub(crate) local_types: &'a HashSet<String>,
}

/// The locals, the trait impls, and their union for one method name, read
/// from the indexes once per name instead of once per call site.
///
/// Only a method that takes `self` can be named by `value.method(..)`: a free
/// function or an associated function of the same name cannot be the target of
/// the call, so neither is a candidate. An id with no record in the build (an
/// impl method of a dependency at the lighter tier) is kept, since nothing says
/// what it takes.
pub(crate) fn build_method_candidates(
    method: &str,
    context: &ResolutionContext<'_>,
) -> MethodCandidates {
    let callable_as_method = |handle: &u32| {
        context
            .interner
            .position(*handle)
            .is_none_or(|position| context.name_facts[position].shape == CallShape::SelfMethod)
    };
    let local: Vec<u32> = context
        .local_index
        .get(method)
        .map(|handles| {
            handles
                .iter()
                .copied()
                .filter(|handle| callable_as_method(handle))
                .collect()
        })
        .unwrap_or_default();
    let trait_candidates: Vec<u32> = context
        .trait_method_candidates
        .get(method)
        .map(|candidates| {
            candidates
                .iter()
                .copied()
                .filter(|handle| callable_as_method(handle))
                .collect()
        })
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
///    - Only methods that take `self` are candidates.
///    - If the receiver type is known, the candidates are filtered by it (and
///      by the caller's imports) → ReceiverTyped.
///    - Receiver type unknown: any local same-name match → StaticOverapprox,
///      even a single one, since the name alone proves nothing.
///    - Trait dispatch via method_to_impls, with the same receiver-type
///      filter attempted first; one impl → TraitImpl, many →
///      TraitOverapprox.
/// 3. Bare name (no method_name): free functions only, those of the caller's
///    crate first; a prelude function (`drop`) is the standard library's
///    unless the caller's module declares one.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_call_targets(
    call: &SimplifiedCall,
    package_path: &str,
    caller_qualified_name: &str,
    type_scope: &TypeScope,
    context: &ResolutionContext<'_>,
    type_bindings: &HashMap<String, String>,
    element_bindings: &HashMap<String, String>,
    dyn_bindings: &HashSet<String>,
    dyn_type_texts: &HashMap<String, String>,
    caller_generic_params: &[String],
    method_candidates_cache: &HashMap<String, MethodCandidates>,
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
        // The closure body this call was made for, when its id is known.
        if let Some(handle) = call
            .closure_id
            .as_deref()
            .and_then(|id| interner.record_handle(id))
        {
            return resolutions(&[handle], CallProvenance::HigherOrder);
        }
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
        let fallback;
        let method_candidates = match method_candidates_cache.get(method) {
            Some(cached) => cached,
            None => {
                fallback = build_method_candidates(method, context);
                &fallback
            }
        };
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
                narrow_by_type_scope(
                    &mut filtered,
                    receiver_type,
                    type_scope,
                    caller_qualified_name,
                    context,
                );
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
                    1 => resolutions_by_name(blanket_candidates, CallProvenance::TraitImpl),
                    _ => resolutions_by_name(blanket_candidates, CallProvenance::TraitOverapprox),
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
            if local_types.contains(receiver_type)
                || is_std_type(receiver_type)
                || type_scope.std_types.contains(last_segment(receiver_type))
            {
                return Vec::new();
            }
        }

        // The receiver's type is unknown, so every same-named candidate is
        // still possible. Emit one edge per candidate, preferring local statics
        // over trait impls when both exist (a local method is more likely the
        // intended target than a trait-method-family explosion).
        //
        // The match is by name alone, so it is an over-approximation even when
        // a single method carries the name: `value.into()` names whatever
        // `Into` impl the value's type has, and the one `into` the analyzed
        // code declares is not evidence that it is that one.
        if !local_candidates.is_empty() {
            return resolutions_by_name(local_candidates, CallProvenance::StaticOverapprox);
        }
        if !trait_candidates.is_empty() {
            return resolutions_by_name(trait_candidates, CallProvenance::TraitOverapprox);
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
    //
    // A bare name is a free function, so methods that happen to share the name
    // are not candidates: `drop(guard)` calls `std::mem::drop`, not the `drop` of
    // every `Drop` impl. A prelude function is a free function of the caller's
    // own module or it is the standard library's.
    if !callee.contains("::")
        && let Some(ids) = local_index.get(last_segment(callee))
    {
        let qualified_name_of = |handle: u32| {
            interner
                .position(handle)
                .map(|position| &name_facts[position])
                .filter(|facts| facts.shape == CallShape::Free)
                .map(|facts| facts.qualified_name)
        };
        let mut free: Vec<u32> = ids
            .iter()
            .copied()
            .filter(|handle| qualified_name_of(*handle).is_some())
            .collect();
        if prelude_function_path(callee).is_some() {
            free.retain(|handle| {
                qualified_name_of(*handle)
                    .is_some_and(|name| function_is_in_scope_of(name, caller_qualified_name))
            });
        }
        // A bare name the import pass left alone is, more often than not, an
        // item of the caller's own crate; another crate's function of the same
        // name is a candidate only when the caller's crate has none.
        let caller_crate = caller_qualified_name.split("::").next().unwrap_or_default();
        let in_caller_crate: Vec<u32> = free
            .iter()
            .copied()
            .filter(|handle| {
                qualified_name_of(*handle)
                    .is_some_and(|name| name.split("::").next() == Some(caller_crate))
            })
            .collect();
        if !in_caller_crate.is_empty() {
            free = in_caller_crate;
        }
        if !free.is_empty() {
            return match free.len() {
                1 => resolutions_by_name(&free, CallProvenance::Static),
                _ => resolutions_by_name(&free, CallProvenance::StaticOverapprox),
            };
        }
    }

    // A bare name is never a trait's method: `name(..)` calls a free function,
    // and a method is reached with `value.name(..)` or a path.
    Vec::new()
}

/// Drops the candidates the file's imports rule out for a receiver of
/// `receiver_type`.
///
/// A type imported from the standard library has no inherent methods outside
/// it, so only trait impls (an extension trait implemented for it) can be
/// targets. A type the file does not import from another crate is the caller's
/// own crate's, so a same-named type of another crate is not a candidate, as
/// long as the caller's crate has one.
pub(crate) fn narrow_by_type_scope(
    filtered: &mut Vec<u32>,
    receiver_type: &str,
    type_scope: &TypeScope,
    caller_qualified_name: &str,
    context: &ResolutionContext<'_>,
) {
    let token = last_segment(receiver_type);
    if type_scope.std_types.contains(token) {
        filtered.retain(|handle| {
            context
                .trait_index
                .method_impls
                .contains_key(context.interner.id(*handle))
        });
        return;
    }
    if type_scope.external_types.contains(token) {
        return;
    }
    let caller_crate = caller_qualified_name.split("::").next().unwrap_or_default();
    let in_caller_crate = |handle: &u32| {
        context.interner.position(*handle).is_some_and(|position| {
            context.name_facts[position]
                .qualified_name
                .split("::")
                .next()
                == Some(caller_crate)
        })
    };
    if filtered.iter().any(in_caller_crate) {
        filtered.retain(in_caller_crate);
    }
}

/// The standard-library path of a function the prelude brings into scope
/// under its bare name.
pub(crate) fn prelude_function_path(callee: &str) -> Option<&'static str> {
    match callee {
        "drop" => Some("std::mem::drop"),
        _ => None,
    }
}

/// Whether the function with qualified name `function` is declared in a module
/// the caller sits in or below, which is where a bare call can name it without
/// an import.
pub(crate) fn function_is_in_scope_of(function: &str, caller: &str) -> bool {
    let module = function.rsplit_once("::").map_or("", |(module, _)| module);
    caller == module
        || caller
            .strip_prefix(module)
            .is_some_and(|rest| rest.starts_with("::"))
}

/// The trait's name as written with its generic arguments
/// (`context_impl_tojson::ToJson<ApiCtx>`), reduced to the trait's own last
/// path segment, which is the key the impl records are indexed by.
pub(crate) fn trait_name_of_written(trait_with_args: &str) -> String {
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
pub(crate) fn trait_arguments_compatible(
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
pub(crate) fn trait_argument_may_match(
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
pub(crate) fn type_text_shape(text: &str) -> String {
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
pub(crate) fn resolve_qualified_trait_target_ids(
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
pub(crate) fn resolve_qualified_trait_call(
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
    let matched: Vec<u32> =
        resolve_qualified_trait_target_ids(&written_parts, trait_index, caller_generic_params)
            .iter()
            .map(|id| interner.handle_of(id))
            .collect();
    let provenance = match matched.len() {
        1 => CallProvenance::TraitImpl,
        _ => CallProvenance::TraitOverapprox,
    };
    // With no self type every impl of the trait fits, in any crate.
    if written_parts.self_type.is_none() {
        resolutions_by_name(&matched, provenance)
    } else {
        resolutions(&matched, provenance)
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
pub(crate) fn qualified_receiver_crate_type(
    call: &SimplifiedCall,
    package_path: &str,
) -> Option<String> {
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
pub(crate) const STD_CHAIN_METHODS: &[&str] = &[
    "and_then",
    "as_deref",
    "as_mut",
    "as_ref",
    "borrow",
    "borrow_mut",
    "clone",
    "cloned",
    "collect",
    "copied",
    "err",
    "expect",
    "expect_err",
    "inspect_err",
    "into",
    "into_inner",
    "into_iter",
    "is_err",
    "is_none",
    "is_none_or",
    "is_ok",
    "is_ok_and",
    "is_some",
    "is_some_and",
    "iter",
    "map",
    "map_err",
    "map_or",
    "map_or_else",
    "ok",
    "ok_or",
    "ok_or_else",
    "or_else",
    "to_owned",
    "to_string",
    "to_vec",
    "transpose",
    "try_into",
    "unwrap",
    "unwrap_err",
    "unwrap_or",
    "unwrap_or_default",
    "unwrap_or_else",
];

pub(crate) fn resolutions(ids: &[u32], provenance: CallProvenance) -> Vec<ResolvedCall> {
    ids.iter()
        .map(|handle| ResolvedCall {
            target_id: *handle,
            provenance,
            dispatch_trait: None,
            by_name: false,
            is_provided: false,
        })
        .collect()
}

/// Like [`resolutions`], for targets matched by name alone.
pub(crate) fn resolutions_by_name(ids: &[u32], provenance: CallProvenance) -> Vec<ResolvedCall> {
    ids.iter()
        .map(|handle| ResolvedCall {
            target_id: *handle,
            provenance,
            dispatch_trait: None,
            by_name: true,
            is_provided: false,
        })
        .collect()
}

/// Like [`resolutions`], but records the trait dispatching the call: a trait
/// object's single vtable belongs to its principal trait, so the trait names
/// exactly which set of impls the call can reach.
pub(crate) fn resolutions_via_trait(
    ids: &[u32],
    provenance: CallProvenance,
    dispatch_trait: &str,
) -> Vec<ResolvedCall> {
    ids.iter()
        .map(|handle| ResolvedCall {
            target_id: *handle,
            provenance,
            dispatch_trait: Some(dispatch_trait.to_string()),
            by_name: true,
            is_provided: false,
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
pub(crate) const CLOSURE_VALUE_METHODS: &[&str] = &[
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

pub(crate) const RECEIVER_MUTATING_METHODS: &[&str] = &[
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
pub(crate) const TYPE_PRESERVING_METHODS: &[&str] = &[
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
pub(crate) const UNWRAPPING_METHODS: &[&str] = &[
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
pub(crate) const STD_CONSTRUCTOR_RETURNS: &[(&str, &str)] = &[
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
pub(crate) const EXTERNAL_BUILDER_METHODS: &[(&str, &[&str])] = &[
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
pub(crate) const EXTERNAL_METHOD_RETURNS: &[(&str, &str, &str)] = &[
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
pub(crate) fn external_method_return(receiver_type: &str, method: &str) -> Option<String> {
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
pub(crate) fn is_typing_wrapper(token: &str) -> bool {
    matches!(last_segment_of_path(token), "Result" | "Option")
}

pub(crate) fn unwrap_typing_wrapper(return_type: &str) -> Option<String> {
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
pub(crate) struct ReturnTypeIndex {
    /// `(receiver type token, method name) -> return type token`.
    pub(crate) by_type_method: HashMap<(String, String), String>,
    /// Free function, by bare name.
    pub(crate) by_name: HashMap<String, String>,
    /// Free function, by qualified name.
    pub(crate) by_qualified: HashMap<String, String>,
    /// The element types of the containers the functions return, `Local` for
    /// a function returning `Vec<Local>`.
    pub(crate) elements: ElementReturns,
}

/// Element types of returned containers. A key is dropped when two functions
/// disagree on it, one that returns no container included.
#[derive(Debug, Default)]
pub(crate) struct ElementReturns {
    by_type_method: HashMap<(String, String), Option<String>>,
    by_name: HashMap<String, Option<String>>,
    by_qualified: HashMap<String, String>,
}

impl ElementReturns {
    fn insert(&mut self, function: &FunctionRecord, receiver: Option<String>) {
        fn agree<K: std::hash::Hash + Eq>(
            map: &mut HashMap<K, Option<String>>,
            key: K,
            element: &Option<String>,
        ) {
            map.entry(key)
                .and_modify(|known| {
                    if known != element {
                        *known = None;
                    }
                })
                .or_insert_with(|| element.clone());
        }
        let written = function.return_type.as_str();
        let element =
            container_element_type_of(unwrapped_type_text(written)).filter(|token| token != "Self");
        let name = function.declaration.name.clone();
        match receiver {
            Some(receiver) => agree(&mut self.by_type_method, (receiver, name), &element),
            None => {
                agree(&mut self.by_name, name, &element);
                if let Some(element) = element {
                    self.by_qualified
                        .insert(function.declaration.qualified_name.clone(), element);
                }
            }
        }
    }

    fn free_function(&self, callee: &str) -> Option<String> {
        // A path that is not in the index names a function outside it, which
        // a function of the same name says nothing about.
        match self.by_qualified.get(callee) {
            Some(element) => Some(element.clone()),
            None if callee.contains("::") => None,
            None => self.by_name.get(callee).and_then(Option::clone),
        }
    }

    fn method(&self, receiver_type: &str, method: &str) -> Option<String> {
        self.by_type_method
            .get(&(receiver_type.to_string(), method.to_string()))
            .and_then(Option::clone)
    }
}

/// The type text inside a `Result` or `Option`, or the text itself.
fn unwrapped_type_text(text: &str) -> &str {
    let trimmed = text.trim();
    let Some(open) = trimmed.find('<').filter(|_| trimmed.ends_with('>')) else {
        return trimmed;
    };
    if !is_typing_wrapper(&trimmed[..open]) {
        return trimmed;
    }
    split_generic_arguments(&trimmed[open + 1..trimmed.len() - 1])
        .into_iter()
        .find(|argument| !argument.trim_start().starts_with('\''))
        .map_or(trimmed, unwrapped_type_text)
}

impl ReturnTypeIndex {
    pub(crate) fn build(functions: &[FunctionRecord]) -> Self {
        let mut index = Self::default();
        // Keys seen with conflicting return types, tracked so a later agreeing
        // entry cannot resurrect them.
        let mut poisoned_type_method: HashSet<(String, String)> =
            HashSet::with_hasher(Default::default());
        let mut poisoned_name: HashSet<String> = HashSet::with_hasher(Default::default());

        for function in functions {
            if !function.has_callable_name() {
                continue;
            }
            if function.declaration.kind != "closure" {
                let receiver = function
                    .receiver_type
                    .as_deref()
                    .and_then(bare_type_token)
                    .filter(|token| token != "Self");
                index.elements.insert(function, receiver);
            }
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

    pub(crate) fn free_function(&self, callee: &str) -> Option<&str> {
        self.by_qualified
            .get(callee)
            .or_else(|| self.by_name.get(last_segment(callee)))
            .map(String::as_str)
    }

    pub(crate) fn method(&self, receiver_type: &str, method: &str) -> Option<&str> {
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
pub(crate) fn infer_expr_type(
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
            // `queue.pop()` hands out an element of the container.
            if ELEMENT_METHODS.contains(&method_name)
                && let Some(element) =
                    infer_element_type(receiver, bindings, field_types, None, return_types)
            {
                return Some(element);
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

/// Methods of the standard containers and iterators that hand out one element,
/// itself or in an `Option`.
pub(crate) const ELEMENT_METHODS: &[&str] = &[
    "back",
    "back_mut",
    "find",
    "first",
    "first_mut",
    "front",
    "front_mut",
    "get",
    "get_mut",
    "last",
    "last_mut",
    "max_by_key",
    "min_by_key",
    "next",
    "next_back",
    "nth",
    "peek",
    "pop",
    "pop_back",
    "pop_front",
    "remove",
    "swap_remove",
];

/// Methods whose result holds the same elements as their receiver.
const ELEMENT_KEEPING_METHODS: &[&str] = &[
    "as_mut_slice",
    "as_slice",
    "by_ref",
    "cloned",
    "copied",
    "drain",
    "filter",
    "fuse",
    "inspect",
    "into_iter",
    "into_values",
    "iter",
    "iter_mut",
    "peekable",
    "rev",
    "skip",
    "skip_while",
    "step_by",
    "take",
    "take_while",
    "to_vec",
    "values",
    "values_mut",
];

/// Iterator methods that pass each element to their closure argument.
pub(crate) const ELEMENT_CLOSURE_METHODS: &[&str] = &[
    "all",
    "any",
    "filter",
    "filter_map",
    "find",
    "find_map",
    "flat_map",
    "for_each",
    "inspect",
    "map",
    "map_while",
    "max_by_key",
    "min_by_key",
    "partition",
    "position",
    "skip_while",
    "take_while",
    "try_for_each",
];

/// The key a binding table keeps the element type of the container `name`
/// under. No binding is spelled this way.
pub(crate) fn element_key(name: &str) -> String {
    format!("{name}[]")
}

/// The type of the elements an expression holds or iterates over: `Local` for
/// `mk().iter()` when `mk` returns `Vec<Local>`.
pub(crate) fn infer_element_type(
    expr: &SimpleExpr,
    bindings: &HashMap<String, String>,
    field_types: &HashMap<String, String>,
    field_element_types: Option<&HashMap<String, String>>,
    return_types: &ReturnTypeIndex,
) -> Option<String> {
    match expr {
        SimpleExpr::Var(name) => bindings.get(&element_key(name)).cloned(),
        SimpleExpr::Reference { expr, .. } => infer_element_type(
            expr,
            bindings,
            field_types,
            field_element_types,
            return_types,
        ),
        SimpleExpr::Field { base, field } => {
            let base_type = infer_expr_type(base, bindings, field_types, return_types)?;
            field_element_types?
                .get(&format!("{base_type}::{field}"))
                .cloned()
        }
        SimpleExpr::Call { callee, .. } => return_types.elements.free_function(callee),
        SimpleExpr::MethodCall {
            receiver, method, ..
        } => {
            let method = last_segment(method);
            let receiver_type = infer_expr_type(receiver, bindings, field_types, return_types);
            if let Some(receiver_type) = &receiver_type
                && !is_std_type(receiver_type)
            {
                return return_types.elements.method(receiver_type, method);
            }
            // A map iterates over pairs; only its values are typed here.
            let is_map = matches!(receiver_type.as_deref(), Some("HashMap" | "BTreeMap"));
            let keeps = ELEMENT_KEEPING_METHODS.contains(&method)
                || TYPE_PRESERVING_METHODS.contains(&method)
                || UNWRAPPING_METHODS.contains(&method);
            if !keeps || (is_map && !method.contains("values") && method != "clone") {
                return None;
            }
            infer_element_type(
                receiver,
                bindings,
                field_types,
                field_element_types,
                return_types,
            )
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
pub(crate) fn resolve_receiver_type(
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
pub(crate) fn filter_by_receiver_type(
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

/// The implementing type of a qualified name spelled after an impl block
/// (`fakeuuid::Uuid` of
/// `app::<impl ToJson<ApiCtx> for fakeuuid::Uuid>::to_json`), when the name
/// has that shape.
pub(crate) fn qualified_impl_self_type(qname: &str) -> Option<&str> {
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
pub(crate) fn matching_angle_close(text: &str) -> Option<usize> {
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
pub(crate) fn top_level_separator(text: &str, needle: &str) -> Option<usize> {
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
pub(crate) fn split_qualified_segments(qname: &str) -> impl Iterator<Item = &str> {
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
pub(crate) fn infer_type_bindings(
    function: &FunctionRecord,
    field_types: &HashMap<String, String>,
    field_element_types: &HashMap<String, String>,
    return_types: &ReturnTypeIndex,
) -> HashMap<String, String> {
    let mut bindings = HashMap::with_hasher(Default::default());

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

    // The parameter of a closure given to an iterator is one of the elements.
    if let Some(element) = &function.closure_element
        && !bindings.contains_key(&element.param)
    {
        let mut outer: HashMap<String, String> = HashMap::with_hasher(Default::default());
        for (name, written) in &element.outer_types {
            if let Some(token) = bare_type_token(written) {
                outer.insert(name.clone(), token);
            }
            if let Some(token) = container_element_type_of(written) {
                outer.insert(element_key(name), token);
            }
        }
        if let Some(token) = infer_element_type(
            &element.source,
            &outer,
            field_types,
            Some(field_element_types),
            return_types,
        ) {
            bindings.insert(element.param.clone(), token);
        }
    }

    for (name, element) in infer_element_bindings(function) {
        bindings.insert(element_key(&name), element);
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
            if let Some(element) = infer_element_type(
                value,
                &bindings,
                field_types,
                Some(field_element_types),
                return_types,
            ) && !function.declared_element_types.contains_key(&var)
            {
                bindings.insert(element_key(&var), element);
            }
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
pub(crate) fn infer_element_bindings(function: &FunctionRecord) -> HashMap<String, String> {
    let mut element_bindings = HashMap::with_hasher(Default::default());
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
pub(crate) fn element_of_dotted_path(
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
pub(crate) fn strip_index_suffix(receiver: &str) -> Option<&str> {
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
pub(crate) fn receiver_names_trait_object(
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
pub(crate) fn object_safety_violation(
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

pub(crate) fn binding_from_simple_expr(
    target: &str,
    value: &SimpleExpr,
) -> Option<(String, String)> {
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

pub(crate) fn bare_ident(name: &str) -> Option<String> {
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
pub(crate) const DEREF_TRANSPARENT_WRAPPERS: &[&str] = &[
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
pub(crate) const KNOWN_STD_TYPES: &[&str] = &[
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
pub(crate) fn is_std_type(token: &str) -> bool {
    KNOWN_STD_TYPES.contains(&token)
}

/// The type a known standard-library constructor produces, already unwrapped.
pub(crate) fn std_constructor_return(callee: &str) -> Option<&'static str> {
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
pub(crate) fn bare_type_token(ty: &str) -> Option<String> {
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
pub(crate) fn top_level_plus(text: &str) -> Option<usize> {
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
pub(crate) fn strip_matched_parens(text: &str) -> Option<&str> {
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
pub(crate) fn container_element_type_of(ty: &str) -> Option<String> {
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
pub(crate) fn last_tuple_member(text: &str) -> &str {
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
pub(crate) const CONTAINER_TYPES: &[&str] = &[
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
pub(crate) fn loop_pattern_ident(pat: &Pat) -> Option<String> {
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
pub(crate) fn pattern_bindings(pat: &Pat) -> Vec<String> {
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
pub(crate) fn destructured_value(value: SimpleExpr) -> SimpleExpr {
    SimpleExpr::Compose(vec![value])
}

/// The dotted receiver path a `for` loop's iterable draws from, when it has one.
///
/// Recognized shapes: a plain path (`shapes`, `self.handlers`), optionally
/// behind `&`/parentheses, optionally through the standard iterator
/// constructors (`shapes.iter()`, `self.handlers().into_iter()`). Anything
/// else — `a.chain(b)`, `xs.map(f)`, a range — has no element type this
/// analysis can name, and returning one would mistype the loop variable.
pub(crate) fn for_loop_iterable_path(expr: &Expr) -> Option<String> {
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
pub(crate) fn dotted_ident_path(expr: &Expr) -> Option<String> {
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
pub(crate) const GUARD_ACCESSOR_METHODS: &[&str] = &[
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
pub(crate) fn deref_write_target(expr: &Expr) -> Option<String> {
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
pub(crate) fn binary_op_assigns(op: &syn::BinOp) -> bool {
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
pub(crate) fn last_segment_of_path(path: &str) -> &str {
    path.trim()
        .rsplit("::")
        .next()
        .unwrap_or_default()
        .trim()
        .trim_end_matches(|c: char| c == '>' || c.is_whitespace())
        .trim()
}

/// Split generic arguments on top-level commas.
pub(crate) fn split_generic_arguments(inner: &str) -> Vec<&str> {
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

pub(crate) fn constructor_type(callee: &str) -> Option<String> {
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

pub(crate) fn normalize_local_path(callee: &str, package_path: &str) -> String {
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

pub(crate) fn last_segment(value: &str) -> &str {
    value.rsplit("::").next().unwrap_or(value)
}

pub(crate) fn inferred_package_path(callee: &str) -> String {
    if callee.contains("::") {
        callee.split("::").next().unwrap_or(callee).to_string()
    } else {
        String::new()
    }
}
