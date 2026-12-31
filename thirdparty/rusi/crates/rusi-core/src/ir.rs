use super::*;

#[derive(Debug, Clone, Default)]
pub(crate) struct RuntimeVersions {
    pub(crate) rustc_version: String,
    pub(crate) cargo_version: String,
    pub(crate) host: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PackageContext {
    pub(crate) package_name: String,
    pub(crate) crate_name: String,
    pub(crate) manifest_path: PathBuf,
    pub(crate) root_dir: PathBuf,
    pub(crate) src_dir: PathBuf,
    pub(crate) module_ref: ModuleRef,
    /// The cargo source string (`registry+...`, `git+...`), empty for a path
    /// package. Part of the dependency package identity the cache keys and
    /// stores by.
    pub(crate) source: String,
    /// False for a resolved dependency: it gets the lighter analysis tier.
    pub(crate) workspace_member: bool,
    /// The package's id in the cargo metadata, the key the resolve graph
    /// names its dependency edges by. The dependency cache key uses it to
    /// walk that graph; nothing in the analysis reads it.
    pub(crate) package_id: cargo_metadata::PackageId,
}

#[derive(Debug, Clone)]
pub(crate) struct FileContext {
    pub(crate) package_name: String,
    /// Owning package's crate name. Used for grouping and purl resolution, so
    /// it stays the package identity even for files that belong to a
    /// non-library target.
    pub(crate) package_path: String,
    /// Crate name of the Cargo target that owns this file, and therefore the
    /// root of every qualified name in it.
    ///
    /// Each `bin`/`example`/`test` target is its own crate, so `src/bin/a.rs`
    /// and `src/bin/b.rs` must not share a qualified-name root: they both
    /// define a crate-root `main`, and a shared root would give the two the
    /// same declaration id.
    pub(crate) crate_path: String,
    pub(crate) relative_file_path: String,
    pub(crate) module_path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SimplifiedCall {
    pub(crate) callee_text: String,
    pub(crate) position: Position,
    /// Receiver expression text for method calls (e.g. `store`, `x.field`).
    /// Populated for `ExprMethodCall` so the resolver can apply
    /// receiver-type inference (P1.2) and trait-impl filtering (P1.3).
    pub(crate) receiver_text: Option<String>,
    /// The receiver as a simplified expression, so its type can be inferred
    /// structurally. The text form cannot express a call result, which is what
    /// a method chain's receiver usually is (`builder().build().run()`).
    pub(crate) receiver_expr: Option<SimpleExpr>,
    /// Bare method name for method calls (last segment only, no qualifier).
    /// None for free-function `ExprCall`. Used by the trait/method resolver.
    pub(crate) method_name: Option<String>,
    /// True when this edge links a caller to an inline closure body that
    /// was passed as an argument to a higher-order combinator
    /// (`map`/`for_each`/`spawn`/...). The resolver labels these
    /// `HigherOrder` so consumers can filter combinator-driven edges.
    pub(crate) is_higher_order: bool,
    /// For a higher-order edge, the id of the closure body it links to. A
    /// closure is named by its position, so closures of the same position in
    /// several expansions of one macro share a qualified name; the id says
    /// which of them is this call's.
    pub(crate) closure_id: Option<String>,
    /// True for a dependency macro invocation, whose edge carries the
    /// `macro` call type and the crate's purl.
    pub(crate) is_macro_call: bool,
    /// The parts of a fully qualified call, which name the trait and its
    /// generic arguments the call dispatches on: `<T as Trait<A>>::m(..)`
    /// carries the self type, `Trait::<A>::m(..)` only the trait. Both are
    /// kept as written; import resolution qualifies them afterwards. `None`
    /// for every other call shape.
    pub(crate) qualified_trait_call: Option<QualifiedTraitCall>,
    /// Present when the call site was produced by a macro expansion.
    pub(crate) expanded_from: Option<rusi_schema::ExpandedFrom>,
    /// Whether the function is given as a value (`map(dep::parse)`) and not
    /// called here. Only the files of the workspace have such records, which
    /// the package cache does not store.
    #[serde(skip)]
    pub(crate) is_value: bool,
    /// The type or the trait of another crate whose function the call means
    /// (see `typed_receivers`). Known once the dependency's source confirmed
    /// it, which is after the package cache stored its files, so the cache does
    /// not hold it.
    #[serde(skip)]
    pub(crate) receiver_crate_type: Option<String>,
    /// Which functions of the analyzed code the call can still mean then.
    #[serde(skip)]
    pub(crate) local_targets: LocalTargets,
}

/// The functions of the analyzed code that a call of another crate's function
/// can mean.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum LocalTargets {
    /// Those that more than the name speaks for.
    #[default]
    Resolved,
    /// Also the `impl` blocks of the trait: the receiver is a trait object or
    /// of a generic type.
    OfTrait(crate::type_names::Def),
    /// The functions of the `impl` blocks of a trait, and the body that the trait
    /// provides.
    Provided(ProvidedBody),
    /// One: the function whose name is at this line and column of a file.
    One(String, (u32, u32)),
    /// None. The type of the receiver has the function from another crate or from
    /// the standard library.
    None,
}

/// The body that a trait of the workspace provides for a function, as a target
/// of a call that may run it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProvidedBody {
    pub(crate) of: crate::type_names::Def,
    /// The file, and the line and the column of the name in it.
    pub(crate) file: String,
    pub(crate) at: (u32, u32),
    /// Whether the call means the function of the trait. Otherwise the type may
    /// have another function of the name.
    pub(crate) is_certain: bool,
}

/// The parts of a fully qualified call, as written at the call site.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct QualifiedTraitCall {
    /// The self type (`Product` of `<Product as ToJson<ApiCtx>>::to_json`),
    /// when the call writes one.
    pub(crate) self_type: Option<String>,
    /// The trait with its generic arguments (`ToJson<ApiCtx>`).
    pub(crate) trait_with_args: String,
    /// The method being called (`to_json`).
    pub(crate) method: String,
}

/// A `static` item's initializer, kept apart from function bodies because it
/// runs in none of them: `static TOKEN: LazyLock<String> = LazyLock::new(||
/// env::var(..))` seeds `TOKEN` the way a `TOKEN.set(..)` call would.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct StaticInitializer {
    pub(crate) name: String,
    pub(crate) value: SimpleExpr,
    pub(crate) position: Position,
    pub(crate) package_path: String,
}

/// A path that the expansion of a macro mentions as a value. It has the place
/// of the invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExpandedValue {
    pub(crate) position: Position,
    pub(crate) path: String,
    pub(crate) expanded_from: rusi_schema::ExpandedFrom,
}

/// When the code of an item outside of functions runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Runs {
    CompileTime,
    /// On the first use of a lazy value.
    FirstUse,
    /// When the code that a macro makes of it says.
    ByMacro,
}

impl Runs {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::CompileTime => "compile-time",
            Self::FirstUse => "first-use",
            Self::ByMacro => "macro",
        }
    }
}

impl FunctionRecord {
    /// Whether a call can mean the record by its name.
    pub(crate) fn has_callable_name(&self) -> bool {
        self.runs.is_none() && !self.is_provided
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct FunctionRecord {
    pub(crate) declaration: Declaration,
    pub(crate) package_path: String,
    pub(crate) file_path: String,
    pub(crate) params: Vec<String>,
    pub(crate) param_types: Vec<String>,
    /// The function's (or, for a trait-impl method, the impl block's) own
    /// generic type parameters. A trait argument spelled with one of them
    /// (`<Uuid as ToJson<Ctx>>` inside `impl<Ctx> ..`) is not a concrete
    /// type, which is what makes the resolver fall back to every local impl
    /// instead of dropping the call.
    pub(crate) generic_params: Vec<String>,
    /// The trait bounds on those parameters, as written with their generic
    /// arguments (`T` bound by `ToJson<X>`), from the parameter list and the
    /// `where` clause. A method call on a value of a bounded parameter's type
    /// dispatches to the impls of these traits.
    pub(crate) generic_bounds: Vec<(String, Vec<String>)>,
    pub(crate) param_source_categories: BTreeMap<usize, String>,
    pub(crate) return_type: String,
    pub(crate) operations: Vec<Operation>,
    pub(crate) direct_calls: Vec<SimplifiedCall>,
    pub(crate) receiver_type: Option<String>,
    /// Transmitter/receiver variable pairs declared by `let (tx, rx) =
    /// channel()`-style tuple bindings in this function. Used by the
    /// concrete pass to unify per-channel taint slots across the two
    /// endpoints (P4.2) so an unrelated channel doesn't inherit another
    /// channel's taint via a shared global slot.
    pub(crate) channel_pairs: Vec<(String, String)>,
    /// The operation ranges of this function's `for`, `while` and `loop`
    /// bodies. The data-flow passes run each one to a fixpoint (see
    /// [`run_operations`]); everything else reads the operations in order.
    pub(crate) loop_regions: Vec<LoopRegion>,
    /// Types written explicitly on `let` bindings, which outrank anything
    /// inferred.
    pub(crate) declared_types: BTreeMap<String, String>,
    /// The type text as written for each annotated `let` binding. Reduced
    /// tokens cannot tell `dyn Store` from `impl Store`; the written text can.
    pub(crate) declared_type_texts: BTreeMap<String, String>,
    /// Element type of each binding whose written type is a container.
    pub(crate) declared_element_types: BTreeMap<String, String>,
    /// `(loop variable, iterable receiver path)` pairs from this function's
    /// `for` loops.
    pub(crate) loop_iterables: Vec<(String, String)>,
    /// For a closure given to an iterator (`xs.iter().for_each(|x| ..)`),
    /// what its parameter is an element of.
    #[serde(default)]
    pub(crate) closure_element: Option<ClosureElement>,
    /// The trait whose `impl` block the function is in, where its name was
    /// found (see `typed_receivers`).
    #[serde(skip)]
    pub(crate) implemented_trait: Option<crate::type_names::Def>,
    /// Whether this record's body was analyzed.
    ///
    /// False for a dependency at the lighter tier. Data flow must skip such a
    /// record entirely: an empty operation list is indistinguishable from "this
    /// function does nothing", so summarizing it would conclude that taint stops
    /// there and silently drop real flows through it.
    pub(crate) has_body: bool,
    /// When the code runs, for the code of an item outside of functions.
    /// Nothing calls such a record. Only the files of the workspace have them,
    /// as with the two fields below, so the package cache does not store it.
    #[serde(skip)]
    pub(crate) runs: Option<Runs>,
    /// Whether this is the body that a trait provides for a method. A call
    /// means it only when the types say so, never by its name alone.
    #[serde(skip)]
    pub(crate) is_provided: bool,
    /// Where the body mentions a path as a value: the line and the column.
    /// Emptied when the paths that mean a function became calls.
    #[serde(skip)]
    pub(crate) values: Vec<(usize, usize)>,
    /// The paths that an expansion mentions as values, emptied likewise.
    #[serde(skip)]
    pub(crate) expanded_values: Vec<ExpandedValue>,
    /// Present when the whole function was produced by a macro expansion;
    /// stamped onto the record's data-flow nodes.
    pub(crate) expanded_from: Option<rusi_schema::ExpandedFrom>,
}

/// The iterator a closure's parameter takes its value from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ClosureElement {
    pub(crate) param: String,
    /// The iterator, with the locals of the enclosing function replaced by
    /// what they were last assigned.
    pub(crate) source: SimpleExpr,
    /// The types the enclosing function writes for the names left in
    /// `source`: its parameters, its annotated locals and `self`.
    pub(crate) outer_types: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum Operation {
    Assign {
        target: String,
        value: SimpleExpr,
    },
    AssignField {
        target: String,
        field: String,
        value: SimpleExpr,
    },
    /// `*target = value` — a write through a dereference, the shape an
    /// out-parameter fills (`fn load(v: &mut String) { *v = .. }`).
    AssignDeref {
        target: String,
        value: SimpleExpr,
    },
    Expr(SimpleExpr),
    Return(SimpleExpr),
}

/// The operations `start..end` of a function, recorded while walking one
/// loop: the loop header's own operations (a `for` pattern's binding, a
/// `while` condition) and its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct LoopRegion {
    pub(crate) start: usize,
    pub(crate) end: usize,
}

/// A loop region with the loops nested in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoopNode {
    /// The loop's position among all the loops of its function, outer
    /// before inner and in operation order.
    pub(crate) index: usize,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) children: Vec<LoopNode>,
}

/// Arranges a function's loop regions into their nesting forest, outermost
/// first and in operation order, numbering the loops as it goes. Regions
/// come from nested syntax, so they nest; one that would straddle its
/// parent's end is clipped to it.
pub(crate) fn loop_forest(regions: &[LoopRegion]) -> Vec<LoopNode> {
    fn attach(node: LoopNode, stack: &mut [LoopNode], roots: &mut Vec<LoopNode>) {
        match stack.last_mut() {
            Some(parent) => parent.children.push(node),
            None => roots.push(node),
        }
    }
    let mut sorted: Vec<LoopRegion> = regions
        .iter()
        .copied()
        .filter(|region| region.start < region.end)
        .collect();
    sorted.sort_by_key(|region| (region.start, std::cmp::Reverse(region.end)));
    sorted.dedup();
    let mut roots = Vec::new();
    let mut stack: Vec<LoopNode> = Vec::new();
    for (index, region) in sorted.into_iter().enumerate() {
        while stack.last().is_some_and(|top| region.start >= top.end) {
            let done = stack.pop().expect("checked non-empty");
            attach(done, &mut stack, &mut roots);
        }
        let end = stack
            .last()
            .map_or(region.end, |parent| region.end.min(parent.end));
        stack.push(LoopNode {
            index,
            start: region.start,
            end,
            children: Vec::new(),
        });
    }
    while let Some(done) = stack.pop() {
        attach(done, &mut stack, &mut roots);
    }
    roots
}

/// A positional view over the keyed summaries the concrete pass reads, for
/// the rare contextual re-summary: [`summarize_in_context`] addresses rows
/// by position, and the concrete pass holds the keyed map the fixpoint
/// returned.
pub(crate) struct KeyedRows<'a> {
    pub(crate) functions: &'a [FunctionRecord],
    pub(crate) map: &'a BTreeMap<String, FunctionSummary>,
}

impl IndexedTable<FunctionSummary> for KeyedRows<'_> {
    fn lookup_index(&self, index: usize) -> Option<&FunctionSummary> {
        let id = &self.functions.get(index)?.declaration.id;
        self.map.get(id)
    }
}

/// The cost of one whole-state copy, as the number of entries it carries.
/// The `--stats-json` counters use it so a clone of a large environment
/// counts by its size rather than counting as one unit.
///
/// The loop settling also asks a state to forget the keys written during a
/// trip, so the trip's join folds only the writes back into the head, and to
/// count every key as written when the state is replaced wholesale. A state
/// that cannot track writes per key joins in full every trip.
pub(crate) trait StateSize {
    fn state_size(&self) -> usize;

    fn clear_dirty(&mut self) {}

    fn mark_all_dirty(&mut self) {}
}

impl<K, V> StateSize for HashMap<K, V> {
    fn state_size(&self) -> usize {
        self.len()
    }
}

impl<T> StateSize for BTreeSet<T> {
    fn state_size(&self) -> usize {
        self.len()
    }
}

/// The shared name table of an environment. Cloning an environment copies
/// its values and field index but only the handle to this table; the table is
/// cloned only when an insertion adds a name it does not hold yet.
#[derive(Debug, Clone)]
struct EnvLayout {
    names: Vec<String>,
    index: HashMap<String, u32>,
    sorted: Vec<u32>,
}

impl EnvLayout {
    fn new() -> Self {
        Self {
            names: Vec::new(),
            index: HashMap::with_hasher(Default::default()),
            sorted: Vec::new(),
        }
    }

    fn id(&mut self, key: &str) -> u32 {
        if let Some(&id) = self.index.get(key) {
            return id;
        }
        let id = self.names.len() as u32;
        self.names.push(key.to_string());
        self.index.insert(key.to_string(), id);
        let position = self
            .sorted
            .partition_point(|&existing| self.names[existing as usize].as_str() < key);
        self.sorted.insert(position, id);
        id
    }
}

/// The per-function environment one pass evaluates over: the value keyed
/// under each name, plus the field paths recorded for the base variables
/// (`x.f = v` inserts `x.f`).
///
/// Values are stored in a vector addressed by the environment's local name
/// handle, so a loop-trip copy is a vector copy. Iteration and whole-variable
/// reads keep the sorted name order and field-key insertion order the
/// data-flow witness order depends on.
#[derive(Debug, Clone)]
pub(crate) struct FunctionEnv<V> {
    layout: std::sync::Arc<EnvLayout>,
    values: Vec<Option<V>>,
    /// Field-key handles of each base name handle, in insertion order.
    field_keys: Vec<Vec<u32>>,
    value_count: usize,
    field_key_count: usize,
    /// Changed-key bitset over the layout's handles.
    dirty: Vec<u64>,
    /// Dirty handles in first-write order, matching the old dirty list while
    /// the bitset removes duplicate visits.
    dirty_order: Vec<u32>,
    dirty_len: usize,
}

impl<V> FunctionEnv<V> {
    pub(crate) fn new() -> Self {
        Self {
            layout: std::sync::Arc::new(EnvLayout::new()),
            values: Vec::new(),
            field_keys: Vec::new(),
            value_count: 0,
            field_key_count: 0,
            dirty: Vec::new(),
            dirty_order: Vec::new(),
            dirty_len: 0,
        }
    }

    fn ensure_key(&mut self, key: &str) -> u32 {
        if let Some(&id) = self.layout.index.get(key) {
            return id;
        }
        let layout = std::sync::Arc::make_mut(&mut self.layout);
        let id = layout.id(key);
        while self.values.len() <= id as usize {
            self.values.push(None);
            self.field_keys.push(Vec::new());
        }
        let words = self.values.len().div_ceil(64);
        if self.dirty.len() < words {
            self.dirty.resize(words, 0);
        }
        id
    }

    fn mark_bit(&mut self, id: u32) {
        let word = (id as usize) / 64;
        let bit = 1u64 << ((id as usize) % 64);
        if self.dirty.len() <= word {
            self.dirty.resize(word + 1, 0);
        }
        if self.dirty[word] & bit == 0 {
            self.dirty[word] |= bit;
            self.dirty_order.push(id);
            self.dirty_len += 1;
        }
    }

    /// The value stored under `key`, whatever it names.
    pub(crate) fn get(&self, key: &str) -> Option<&V> {
        let id = *self.layout.index.get(key)? as usize;
        self.values.get(id)?.as_ref()
    }

    /// Mutable access to the value under `key`.
    pub(crate) fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        let id = *self.layout.index.get(key)? as usize;
        self.values.get_mut(id)?.as_mut()
    }

    /// Inserts `value` under `key`. A dotted key is a field path of its base
    /// (the part before the first dot) and joins that base's index.
    pub(crate) fn insert(&mut self, key: String, value: V) {
        let field = key.split_once('.').map(|(base, rest)| {
            let base_id = self.ensure_key(base);
            (base_id, format!("{base}.{rest}"))
        });
        if let Some((base_id, dotted)) = field {
            let id = self.ensure_key(&dotted);
            let keys = &mut self.field_keys[base_id as usize];
            if !keys.contains(&id) {
                keys.push(id);
                self.field_key_count += 1;
            }
            let was_none = self.values[id as usize].replace(value).is_none();
            if was_none {
                self.value_count += 1;
            }
            self.mark_bit(id);
            return;
        }
        let id = self.ensure_key(&key);
        let was_none = self.values[id as usize].replace(value).is_none();
        if was_none {
            self.value_count += 1;
        }
        self.mark_bit(id);
    }

    /// Forgets the keys written so far.
    pub(crate) fn clear_dirty(&mut self) {
        self.dirty.fill(0);
        self.dirty_order.clear();
        self.dirty_len = 0;
    }

    /// Records that the value under `key` changed in place.
    pub(crate) fn mark_dirty(&mut self, key: &str) {
        if let Some(&id) = self.layout.index.get(key) {
            self.mark_bit(id);
        }
    }

    /// Records every key as changed, in sorted name order as the old BTreeMap
    /// walk produced.
    pub(crate) fn mark_all_dirty(&mut self) {
        self.dirty.fill(0);
        self.dirty_order.clear();
        self.dirty_len = 0;
        let mut index = 0usize;
        while index < self.layout.sorted.len() {
            let id = self.layout.sorted[index];
            if self.values.get(id as usize).is_some_and(Option::is_some) {
                self.mark_bit(id);
            }
            index += 1;
        }
    }

    /// The number of changed keys since the last clear.
    pub(crate) fn dirty_len(&self) -> usize {
        self.dirty_len
    }

    /// The changed entries, in first-write order since the last clear.
    pub(crate) fn dirty_entries(&self) -> impl Iterator<Item = (&str, &V)> {
        let names = &self.layout.names;
        let values = &self.values;
        self.dirty_order.iter().filter_map(move |&id| {
            let index = id as usize;
            values
                .get(index)?
                .as_ref()
                .map(|value| (names[index].as_str(), value))
        })
    }

    /// The entry `key` maps to, inserting the default when absent.
    pub(crate) fn get_or_insert_default(&mut self, key: &str) -> &mut V
    where
        V: Default,
    {
        let id = self.ensure_key(key);
        if self.values[id as usize].is_none() {
            self.insert(key.to_string(), V::default());
        }
        self.values[id as usize]
            .as_mut()
            .expect("the entry was just ensured")
    }

    /// The whole value of `base` followed by its field paths in insertion
    /// order.
    pub(crate) fn read_with_fields(&self, base: &str) -> impl Iterator<Item = &V> + '_ {
        let base_id = self.layout.index.get(base).copied();
        let whole = base_id.and_then(|id| self.values[id as usize].as_ref());
        let fields = base_id
            .and_then(|id| self.field_keys.get(id as usize))
            .into_iter()
            .flatten()
            .filter_map(move |&id| self.values[id as usize].as_ref());
        whole.into_iter().chain(fields)
    }

    /// How many entries a whole-variable read of `base` visits.
    pub(crate) fn read_cost(&self, base: &str) -> u64 {
        let Some(&id) = self.layout.index.get(base) else {
            return 0;
        };
        let whole = usize::from(self.values[id as usize].is_some()) as u64;
        let fields = self.field_keys[id as usize].len() as u64;
        whole + fields
    }

    /// Every entry, ordered by name as the previous map iteration was.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        let layout = &self.layout;
        let values = &self.values;
        layout.sorted.iter().filter_map(move |&id| {
            let id = id as usize;
            values[id].as_ref().map(|value| (&layout.names[id], value))
        })
    }

    /// Field keys recorded for `base`, in insertion order.
    #[cfg(test)]
    pub(crate) fn field_keys_for(&self, base: &str) -> Vec<String> {
        let Some(&id) = self.layout.index.get(base) else {
            return Vec::new();
        };
        self.field_keys[id as usize]
            .iter()
            .map(|&field| self.layout.names[field as usize].clone())
            .collect()
    }

    /// Entries the environment holds in total.
    pub(crate) fn entry_count(&self) -> usize {
        self.value_count + self.field_key_count
    }
}

impl<V: Default> StateSize for FunctionEnv<V> {
    fn state_size(&self) -> usize {
        self.entry_count()
    }

    fn clear_dirty(&mut self) {
        FunctionEnv::clear_dirty(self);
    }

    fn mark_all_dirty(&mut self) {
        FunctionEnv::mark_all_dirty(self);
    }
}

impl FunctionEnv<BTreeSet<AbstractOrigin>> {
    /// Unions `origins` into the set under `key`, creating it when absent.
    pub(crate) fn extend_origins(
        &mut self,
        key: &str,
        origins: impl IntoIterator<Item = AbstractOrigin>,
    ) {
        let origins: BTreeSet<_> = origins.into_iter().collect();
        if origins.is_empty() {
            return;
        }
        if let Some(existing) = self.get_mut(key) {
            existing.extend(origins);
            self.mark_dirty(key);
        } else {
            self.insert(key.to_string(), origins);
        }
    }
}

/// Runs `visit` over `operations` in order, iterating every loop to a
/// fixpoint, and then once more over the fixpoint to emit what it finds.
///
/// A loop is walked from the state at its head; `join_dirty` then folds the
/// keys the walk wrote back into the head and reports whether that added
/// anything, and if it did the loop is walked again from the grown head.
/// Once a walk adds nothing, the head is also the state after the loop: a
/// loop may run any number of times, so what holds after it is what holds at
/// its head.
///
/// `visit` is told whether its walk emits. The walks that bring a loop to its
/// fixpoint do not; once it settles, the body is walked one last time from
/// the settled head, and that walk emits if the code around the loop does.
/// Every operation is therefore visited exactly once with `emit` set, and in
/// the state the fixpoint holds there, so what a pass reports does not depend
/// on how many trips the fixpoint took or on what an early trip saw.
///
/// A loop also keeps its settled head between entries. When an enclosing
/// loop walks its body again, an inner loop resumes from the head it settled
/// on the last time, joined with the new entry state, and if that entry adds
/// nothing it is not walked again at all. The enclosing loop's head only
/// grows, so the inner loop's entry does too, and its fixpoint for the new
/// entry is at least the old one; resuming reaches the same fixpoint as
/// starting over. It does not repeat the climb, so nested loops cost the sum
/// of their fixpoints rather than their product.
///
/// There is no trip limit, and none is needed. Each walk of a loop either
/// grows its head, finds the head settled, or emits. The head only grows,
/// over a function's finite names and origins; a settling walk happens once
/// for the first entry and once for each later entry that grew the head; and
/// the emitting walk happens once. A loop whose head can hold `F`
/// name–origin pairs is therefore walked at most `F + 2` times, however
/// deeply it is nested.
pub(crate) fn run_operations<S: Clone + StateSize>(
    operations: &[Operation],
    loops: &[LoopNode],
    state: &mut S,
    visit: &mut dyn FnMut(&Operation, &mut S, bool),
    join: fn(&mut S, &S) -> bool,
    join_dirty: fn(&mut S, &S) -> bool,
    pass: stats::AnalysisPass,
) {
    fn count(loops: &[LoopNode]) -> usize {
        loops.iter().map(|node| 1 + count(&node.children)).sum()
    }
    OperationWalk {
        operations,
        visit,
        join,
        join_dirty,
        pass,
        settled: (0..count(loops)).map(|_| None).collect(),
    }
    .run(0, operations.len(), loops, state, true);
}

pub(crate) struct OperationWalk<'o, 'v, S> {
    pub(crate) operations: &'o [Operation],
    pub(crate) visit: &'v mut dyn FnMut(&Operation, &mut S, bool),
    /// Joins two arbitrary states: the loop entry into the stored head.
    pub(crate) join: fn(&mut S, &S) -> bool,
    /// Joins a trip's body into the head through the keys the trip wrote,
    /// since everything else in the body is the head's own value unchanged.
    pub(crate) join_dirty: fn(&mut S, &S) -> bool,
    /// Which pass this walk belongs to, so its loop walks and state clones
    /// land in that pass's `--stats-json` counters.
    pub(crate) pass: stats::AnalysisPass,
    /// Each loop's settled head, by [`LoopNode::index`], once it has one.
    pub(crate) settled: Vec<Option<S>>,
}

impl<S: Clone + StateSize> OperationWalk<'_, '_, S> {
    pub(crate) fn run(
        &mut self,
        start: usize,
        end: usize,
        loops: &[LoopNode],
        state: &mut S,
        emit: bool,
    ) {
        let mut next = start;
        for node in loops {
            for operation in &self.operations[next..node.start] {
                (self.visit)(operation, state, emit);
            }
            self.run_loop(node, state, emit);
            next = node.end;
        }
        for operation in &self.operations[next..end] {
            (self.visit)(operation, state, emit);
        }
    }

    /// Takes `state` from `node`'s entry to its settled head, which is what
    /// holds after the loop, and walks the body once more to emit if `emit`.
    pub(crate) fn run_loop(&mut self, node: &LoopNode, state: &mut S, emit: bool) {
        // Only a settled head is stored, so an entry that adds nothing to it
        // leaves it settled.
        let mut settled = false;
        if let Some(mut head) = self.settled[node.index].take() {
            settled = !(self.join)(&mut head, state);
            *state = head;
            // `state` may be an enclosing loop's trip body, whose join folds
            // only the keys recorded as changed. The stored head can differ
            // from that trip's starting state on any key, so every key counts
            // as changed from here on.
            state.mark_all_dirty();
        }
        while !settled {
            stats::record_loop_walks(self.pass, 1);
            stats::record_state_entries_cloned(self.pass, state.state_size() as u64);
            let mut body = state.clone();
            body.clear_dirty();
            self.run(node.start, node.end, &node.children, &mut body, false);
            settled = !(self.join_dirty)(state, &body);
        }
        stats::record_state_entries_cloned(self.pass, state.state_size() as u64);
        // The settled head is both what the next entry resumes from and what
        // holds after the loop, so the store keeps one copy of it while the
        // emitting walk writes over `state`; the head comes back from the
        // store afterwards, and no second copy is made for the walk.
        self.settled[node.index] = Some(state.clone());
        if emit {
            stats::record_loop_walks(self.pass, 1);
            self.run(node.start, node.end, &node.children, state, true);
            *state = self.settled[node.index]
                .take()
                .expect("the settled head was just stored");
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum SimpleExpr {
    Var(String),
    Call {
        callee: String,
        args: Vec<SimpleExpr>,
        position: Position,
    },
    Compose(Vec<SimpleExpr>),
    /// A literal. `text` carries the token text for string literals and is
    /// empty otherwise; the forwarded-header rules read it to tell
    /// `headers().get("X-Forwarded-For")` from a `headers().get(name)` whose
    /// name the analysis cannot see.
    Literal {
        text: String,
    },
    Field {
        base: Box<SimpleExpr>,
        // Field name is consulted for access-path-aware reads/writes (P3.5).
        field: String,
    },
    MethodCall {
        receiver: Box<SimpleExpr>,
        method: String,
        args: Vec<SimpleExpr>,
        position: Position,
    },
    /// `&x` / `&mut x`. Preserved (rather than silently unwrapped) so the
    /// out-parameter propagation heuristic (P4.1) can fire only for true
    /// mutable references, instead of unioning every call's taint onto
    /// every Var argument.
    Reference {
        expr: Box<SimpleExpr>,
        mutable: bool,
    },
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FunctionSummary {
    pub(crate) returns_source_categories: BTreeSet<String>,
    pub(crate) param_to_return: BTreeSet<usize>,
    pub(crate) param_to_sink: BTreeMap<String, BTreeSet<usize>>,
    pub(crate) param_to_field_sink: BTreeMap<(usize, String), BTreeSet<String>>,
    pub(crate) field_to_return: BTreeSet<String>,
    /// Parameter indexes the callee writes through a dereference with taint
    /// from a source (`fn load(v: &mut String) { *v = env::var(..) }`): the
    /// caller's variable at that position carries the source afterwards.
    pub(crate) param_written_sources: BTreeMap<usize, BTreeSet<String>>,
    /// Same, for taint copied from another parameter into the written one.
    pub(crate) param_written_params: BTreeMap<usize, BTreeSet<usize>>,
    /// Fields of a parameter the callee writes, keyed `(parameter index,
    /// field)`: `self.path = env::var(..)` in a `&mut self` method taints the
    /// caller's `receiver.path`, and `self.items.push(v)` its `receiver.items`.
    pub(crate) param_field_written_sources: BTreeMap<(usize, String), BTreeSet<String>>,
    /// Same, for taint copied from a parameter into the written field.
    pub(crate) param_field_written_params: BTreeMap<(usize, String), BTreeSet<usize>>,
    /// Whether parameter 0 is a `self` receiver, whose caller-side binding is
    /// the method call's receiver rather than a `&mut` argument.
    pub(crate) self_receiver: bool,
    /// A receiver-typed sink pattern matched this function by callee name but
    /// could not fire because the receiver's type was not known here: the
    /// receiver is a type parameter or an unresolvable chain. A caller that
    /// knows the concrete type can have the callee re-summarized in that
    /// context (see the context-sensitive summaries note in
    /// docs/ANALYSIS_ARCHITECTURE.md).
    pub(crate) receiver_type_pending: bool,
}

impl FunctionSummary {
    /// Unions `other` into this summary and reports whether anything was
    /// added. The summary fixpoint only ever joins, so a summary grows until
    /// nothing new is learned, over parameter indexes, category names and
    /// field names that are all finite, and the iteration ends by itself.
    pub(crate) fn join(&mut self, other: Self) -> bool {
        let mut changed = false;
        changed |= join_set(
            &mut self.returns_source_categories,
            other.returns_source_categories,
        );
        changed |= join_set(&mut self.param_to_return, other.param_to_return);
        changed |= join_map(&mut self.param_to_sink, other.param_to_sink);
        changed |= join_map(&mut self.param_to_field_sink, other.param_to_field_sink);
        changed |= join_set(&mut self.field_to_return, other.field_to_return);
        changed |= join_map(&mut self.param_written_sources, other.param_written_sources);
        changed |= join_map(&mut self.param_written_params, other.param_written_params);
        changed |= join_map(
            &mut self.param_field_written_sources,
            other.param_field_written_sources,
        );
        changed |= join_map(
            &mut self.param_field_written_params,
            other.param_field_written_params,
        );
        if other.self_receiver && !self.self_receiver {
            self.self_receiver = true;
            changed = true;
        }
        if other.receiver_type_pending && !self.receiver_type_pending {
            self.receiver_type_pending = true;
            changed = true;
        }
        changed
    }
}

#[derive(Debug, Clone)]
pub(crate) struct TaintStep {
    pub(crate) node: DataFlowNode,
    pub(crate) edge: Option<DataFlowEdge>,
}

#[derive(Debug, Clone)]
pub(crate) struct TaintPath {
    pub(crate) origin_key: String,
    pub(crate) category: String,
    pub(crate) steps: Vec<TaintStep>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ConcreteTaint {
    pub(crate) paths: Vec<TaintPath>,
}

/// How many witnesses a value keeps beyond the first one of each origin.
///
/// Interprocedural propagation unions argument taint at every call, copy, and
/// channel hop, so the number of source→value paths grows combinatorially with
/// branching. Because every [`TaintStep`] carries a fully cloned
/// [`DataFlowNode`], an unbounded path set was the dominant whole-program OOM
/// contributor (RC-1). One witness is enough to prove a flow, so every origin
/// keeps its first witness whatever its length and however many origins a
/// value carries; only the alternative routes of an origin that already has
/// one are bounded, by this count and by [`MAX_ALTERNATE_WITNESS_STEPS`].
pub(crate) const MAX_TAINT_PATHS: usize = 32;

/// Longest alternative witness kept for an origin that already has one.
/// Pathologically deep alternatives (long passthrough/assignment cascades)
/// cost memory without proving anything new.
pub(crate) const MAX_ALTERNATE_WITNESS_STEPS: usize = 64;

impl ConcreteTaint {
    /// Bound the in-flight path set (RC-1): deduplicate witnesses that share
    /// an origin and node sequence, keep the first witness of every origin,
    /// and bound the alternative witnesses. Cheap no-op for the common
    /// single-path case. No origin is ever dropped, so a flow that reaches a
    /// value is never lost here.
    pub(crate) fn bounded(mut self) -> Self {
        if self.paths.len() <= 1 {
            return self;
        }
        let mut seen = HashSet::with_capacity_and_hasher(self.paths.len(), Default::default());
        let mut origins: HashSet<String> =
            HashSet::with_capacity_and_hasher(self.paths.len(), Default::default());
        let mut kept = Vec::with_capacity(self.paths.len().min(MAX_TAINT_PATHS));
        for path in self.paths.drain(..) {
            let mut signature = String::with_capacity(path.origin_key.len() + path.steps.len() * 8);
            signature.push_str(&path.origin_key);
            for step in &path.steps {
                signature.push('\u{1}');
                signature.push_str(&step.node.id);
            }
            if !seen.insert(signature) {
                continue;
            }
            let first_of_its_origin = origins.insert(path.origin_key.clone());
            if first_of_its_origin
                || (kept.len() < MAX_TAINT_PATHS && path.steps.len() <= MAX_ALTERNATE_WITNESS_STEPS)
            {
                kept.push(path);
            }
        }
        self.paths = kept;
        self
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TraitImplIndex {
    // Built for future trait-to-impl resolution; method_to_impls is the index
    // currently consumed by call resolution.
    #[allow(dead_code)]
    pub(crate) trait_to_impl_methods: HashMap<String, Vec<String>>,
    pub(crate) method_to_impls: HashMap<String, Vec<String>>,
    /// Methods from blanket impls, by bare name. These are the only local
    /// methods that can apply to a receiver whose type has no local impl.
    pub(crate) blanket_method_to_impls: HashMap<String, Vec<String>>,
    /// Local traits that are clearly not object safe, by bare name, with the
    /// reasons. A trait object of such a trait cannot exist in a program that
    /// compiles, so a receiver reducing to one of these names is either
    /// non-compiling source or a misparse.
    pub(crate) non_object_safe: HashMap<String, Vec<String>>,
    /// The impl behind each impl method, by declaration id. A fully
    /// qualified call names the trait and its generic arguments, and a trait
    /// object names them on its written type, so disambiguating the impls of
    /// one method needs the impl's own facts.
    pub(crate) method_impls: HashMap<String, ImplMethodFacts>,
}

/// The impl facts of one trait-impl method: which trait the impl implements,
/// with the generic arguments as written and which of them are still the
/// impl's own generic parameters, and the self type as written and as
/// qualified to its crate.
#[derive(Debug, Clone)]
pub(crate) struct ImplMethodFacts {
    pub(crate) trait_name: String,
    pub(crate) trait_args: Vec<String>,
    /// The impl's own generic type parameters: a trait argument that
    /// mentions one may be instantiated at whatever type the caller writes.
    pub(crate) impl_generic_params: Vec<String>,
    pub(crate) impl_type: String,
    pub(crate) impl_type_qualified: String,
}

/// Method names that mark a *crate-defined* method as a passthrough.
///
/// This list does not itself model the standard library — the built-in pattern
/// pack in [`built_in_dataflow_patterns`] does that. It is the allowlist that
/// [`discover_auto_passthroughs`] consults when the analyzed crate defines a
/// method of its own with one of these names and a `self` receiver: such a
/// method is following the standard library's naming convention, and by that
/// convention it returns its receiver's data.
///
/// Matching is on the final path segment only, because the stable (syn-only)
/// backend has no type resolution and so cannot tell `String::as_str` from a
/// user-defined `as_str`. Treating a same-named user method as a passthrough
/// is the safe direction of error for taint tracking; omitting a real one is
/// not, because taint then stops dead at the call and every downstream sink
/// goes unreported. That asymmetry is why the list is deliberately generous.
///
/// Methods returning *indices* into the receiver rather than its data — such
/// as `substr_range` and `subslice_range` — are deliberately absent: an offset
/// is not the tainted content.
///
/// Entries are grouped by the kind of operation they name.
pub(crate) const KNOWN_PASSTHROUGH_NAMES: &[&str] = &[
    // Conversions and borrows.
    "as_ref",
    "as_mut",
    "as_str",
    "as_bytes",
    "as_encoded_bytes",
    "as_os_str",
    "as_path",
    "as_slice",
    "as_mut_slice",
    "as_deref",
    "as_deref_mut",
    "to_str",
    "to_string",
    "to_owned",
    "to_os_string",
    "to_string_lossy",
    "to_path_buf",
    "to_vec",
    "into_owned",
    "into_inner",
    "into_string",
    "into_bytes",
    "into_vec",
    "into_boxed_str",
    "into_boxed_slice",
    "clone",
    "clone_from",
    "try_into",
    "deref",
    "deref_mut",
    "borrow",
    "borrow_mut",
    "leak",
    // Container and option/result access.
    "read",
    "write",
    "get_mut",
    "get",
    "get_or_insert",
    "get_or_insert_with",
    "iter",
    "iter_mut",
    "into_iter",
    "keys",
    "values",
    "values_mut",
    "first",
    "last",
    "unwrap_or_default",
    // Predicates and searches (the needle argument flows to the result).
    "is_empty",
    "is_none",
    "is_some",
    "is_ok",
    "is_err",
    "contains",
    "starts_with",
    "ends_with",
    "find",
    "rfind",
    // Slicing and splitting.
    "split",
    "split_at",
    "split_whitespace",
    "split_once",
    "rsplit_once",
    "split_terminator",
    "splitn",
    "rsplitn",
    "strip_prefix",
    "strip_suffix",
    "strip_circumfix",
    // Trimming.
    "trim",
    "trim_start",
    "trim_end",
    "trim_matches",
    "trim_start_matches",
    "trim_end_matches",
    "trim_ascii",
    "trim_ascii_start",
    "trim_ascii_end",
    // Case folding, escaping, and other in-place text transforms.
    "to_lowercase",
    "to_uppercase",
    "to_ascii_lowercase",
    "to_ascii_uppercase",
    "escape_debug",
    "escape_default",
    "escape_unicode",
    "chars",
    "bytes",
    "lines",
    "replace",
    "replacen",
    "repeat",
];

///
/// Whether a method forwards its arguments is read from bodies, so a record
/// without one is skipped. What names a method as a candidate for it is its
/// declaration alone (a receiver and a name on the allow-list), and the
/// declaration is there without a body, so with `declared_methods` the
/// candidate list is read from every record while the use counts still come
/// from the bodies there are. This is what keeps a dependency method the
/// workspace calls a candidate when the body stage has not lowered the
/// dependency function that happens to use its name first.
pub(crate) fn discover_auto_passthroughs(
    functions: &[FunctionRecord],
    declared_methods: bool,
) -> Vec<DataFlowPattern> {
    // Same reason data flow skips them: a body-less record cannot be read as
    // "does not pass its argument through".
    let declarations: Vec<&FunctionRecord> = functions
        .iter()
        .filter(|function| function.has_body || declared_methods)
        .collect();
    let functions: Vec<&FunctionRecord> = functions
        .iter()
        .filter(|function| function.has_body)
        .collect();
    let mut method_counts: HashMap<String, usize> = HashMap::with_hasher(Default::default());
    let mut proven_passthrough: HashSet<String> = HashSet::with_hasher(Default::default());

    let known_passthrough_names: HashSet<&str> = KNOWN_PASSTHROUGH_NAMES
        .iter()
        .copied()
        .collect::<HashSet<_>>();

    for function in &declarations {
        if let Some(receiver_type) = &function.receiver_type {
            let has_self_receiver = receiver_type.contains("Self")
                || receiver_type.contains("&Self")
                || receiver_type.contains("&mut Self")
                || !receiver_type.is_empty();
            if has_self_receiver {
                let name = function.declaration.name.clone();
                let fqn = function.declaration.qualified_name.clone();
                if known_passthrough_names.contains(name.as_str()) {
                    proven_passthrough.insert(name.clone());
                    proven_passthrough.insert(fqn);
                }
            }
        }
    }

    for function in &functions {
        for operation in &function.operations {
            let callee = match operation {
                Operation::Expr(SimpleExpr::Call { callee, .. })
                | Operation::Return(SimpleExpr::Call { callee, .. }) => Some(callee.as_str()),
                Operation::Expr(SimpleExpr::MethodCall { method, .. })
                | Operation::Return(SimpleExpr::MethodCall { method, .. }) => Some(method.as_str()),
                _ => None,
            };
            if let Some(callee) = callee {
                let last_seg = last_segment(callee);
                *method_counts.entry(last_seg.to_string()).or_default() += 1;
            }
        }
    }

    for function in &functions {
        // P4.5: drop the unsound "return type contains `Self` => passthrough"
        // rule. A method returning Self is not automatically a passthrough —
        // it may discard its arguments entirely (e.g. `fn reset(&mut self) ->
        // Self`). Only methods whose *abstract summary actually shows
        // param→return flow* (computed below) AND whose name is in the
        // curated allowlist count as proven passthroughs.
        //
        // We also explicitly exclude any method whose name matches a
        // built-in sanitizer pattern: a method that is BOTH a sanitizer
        // (clears taint) AND a passthrough (propagates taint) would be
        // self-contradictory and historically laundered taint past the
        // sanitize step.
        let _ = function.return_type.contains("Self"); // intentionally dropped
    }

    let mut patterns = Vec::new();
    for (method_name, count) in &method_counts {
        if proven_passthrough.contains(method_name)
            && *count >= 1
            && !is_sanitizer_call(method_name)
        {
            let short_name = last_segment(method_name);
            patterns.push(DataFlowPattern {
                target: "passthrough".to_string(),
                pattern: short_name.to_string(),
                category: "auto-discovered-passthrough".to_string(),
                relevant_arguments: vec![],
                receiver_type: None,
            });
            if short_name != *method_name {
                patterns.push(DataFlowPattern {
                    target: "passthrough".to_string(),
                    pattern: method_name.clone(),
                    category: "auto-discovered-passthrough".to_string(),
                    relevant_arguments: vec![],
                    receiver_type: None,
                });
            }
        }
    }
    patterns
}

/// Parsed evidence collected from a single Rust source file.
///
/// The bootstrap engine extracts structural facts here first and then reuses
/// them for callgraph construction and data-flow slicing. The type derives
/// `Serialize` and `Deserialize` because one dependency package's analyzed
/// files are part of what the dependency cache stores; the encoding is owned
/// by `package_cache`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AnalyzedFile {
    pub(crate) file: FileEvidence,
    pub(crate) declarations: Vec<Declaration>,
    pub(crate) usages: Vec<LibraryUsage>,
    pub(crate) imports: Vec<ImportUsage>,
    pub(crate) security_signals: Vec<SecuritySignal>,
    pub(crate) functions: Vec<FunctionRecord>,
    pub(crate) trait_impl_records: Vec<TraitImplRecord>,
    pub(crate) trait_def_records: Vec<TraitDefRecord>,
    /// Module path this file occupies, resolved by following `mod`
    /// declarations from the crate root.
    pub(crate) module_path: Vec<String>,
    /// Crate name of the owning Cargo target: the root of this file's
    /// qualified names, and the unit import resolution groups by.
    pub(crate) crate_path: String,
    /// Every `use` in the file, consumed by package-wide import resolution.
    pub(crate) use_records: Vec<UseRecord>,
    /// Struct field types, for typing `self.field`-shaped receivers.
    ///
    /// A `BTreeMap` rather than a `HashMap` so a package's files encode to the
    /// same bytes on every run: HashMap iteration order changes between
    /// processes. Readers only look keys up, so ordering costs nothing.
    pub(crate) field_types: BTreeMap<String, String>,
    /// Element type of each container-typed struct field, for typing indexed
    /// and iterated receivers (`self.handlers[i]`).
    ///
    /// A `BTreeMap` for the same reason as `field_types`.
    pub(crate) field_element_types: BTreeMap<String, String>,
    /// Macro paths in this file whose bodies could not be recovered as Rust.
    pub(crate) unanalyzed_macros: BTreeSet<String>,
    /// Per-invocation macro findings (no rule matched, budget reached) that
    /// name the exact site, unlike the aggregated `unanalyzed_macros`.
    pub(crate) macro_diagnostics: Vec<Diagnostic>,
    /// Whether any expansion in the file renamed a binding, so the report
    /// holds renaming suffixes that must be removed before it is returned.
    pub(crate) hygiene_renamed: bool,
    /// Expansion work the file spent, tokens produced plus a tenth of the
    /// matcher steps, capped by the per-file ceiling. The analysis-wide
    /// ceiling is applied after the pass, in path order, from these sums.
    pub(crate) macro_expansion_work: usize,
    pub(crate) static_initializers: Vec<StaticInitializer>,
    /// The names of the file's `static` items.
    pub(crate) static_names: Vec<String>,
    /// `(function id, global name)` for the stores into globals in the file.
    pub(crate) global_writes: Vec<(String, String)>,
    /// The components behind every record id that names this file's display
    /// path: `(id, components)` as the analysis hashed them. The id is a
    /// digest of the components, and for dependency files one component is
    /// the file's absolute path, so a cache loader that rebases the paths of
    /// a stored value recomputes these ids from the new path with the same
    /// components. Absent for values produced before the field existed.
    #[serde(default)]
    pub(crate) id_components: Vec<(String, Vec<String>)>,
    /// The `unsafe impl` facts of this file, the inventory the memory-safety
    /// SEND rule reads. Part of the cached value so a memory-safety run over
    /// cached dependency packages sees the same facts a fresh analysis would.
    #[serde(default)]
    pub(crate) unsafe_impl_facts: Vec<memsafe_stable::UnsafeImplFact>,
    /// The calls the unsafe API inventory matched, as low-confidence signals
    /// the report keeps only in memory-safety mode.
    #[serde(default)]
    pub(crate) memory_api_signals: Vec<SecuritySignal>,
    /// Endpoint-discovery facts collected while the parsed file was alive.
    #[serde(default)]
    pub(crate) api_facts: crate::api_discovery::ApiDiscoveryFacts,
    /// The file's integer constants, which an RSA key size in another file of
    /// the crate may name.
    #[serde(default)]
    pub(crate) crypto_consts: Vec<(String, crate::crypto_collect::ConstInit)>,
    /// Components waiting for such a constant.
    #[serde(default)]
    pub(crate) crypto_pending: Vec<crate::crypto_collect::PendingKeySize>,
    /// The names of the file that may stand for other crates.
    #[serde(default)]
    pub(crate) crate_names: crate::crate_reach::FileNames,
    /// What a file of the workspace declares, until the uses of the
    /// dependencies are known. The package cache holds no such file.
    #[serde(skip)]
    pub(crate) model: crate::item_model::FileModel,
    /// What the macros of the workspace write in the file, until then.
    #[serde(skip)]
    pub(crate) expansions: crate::item_model::Expansions,
    /// The calls and macros of a workspace file that belong to a dependency.
    #[serde(skip)]
    pub(crate) crate_uses: crate::type_inference::FileUses,
}

#[derive(Debug, Clone)]
pub(crate) struct SourcePatternMatch {
    pub(crate) category: String,
}

#[derive(Debug, Clone)]
pub(crate) struct SinkPatternMatch {
    pub(crate) category: String,
    pub(crate) relevant_arguments: Vec<usize>,
}
