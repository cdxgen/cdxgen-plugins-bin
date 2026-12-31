//! The crates that method calls, trait functions and derives mean.
//!
//! `grid.insert_row(..)` names no crate, but the sources say which type `grid`
//! has: a signature, a field, or the function that returned it. The walk of
//! [`crate::type_inference`] follows the types through the code of the
//! workspace, with what the sources of the workspace and of its dependencies
//! declare. A call gets the crate of the type that has the method, or that of
//! the trait when only a trait has it (`Args::parse()` of a type that derives
//! `clap::Parser`).
//!
//! On a value of an unknown type, a method can still come from a trait that the
//! code imports from a dependency (`use unicode_segmentation::UnicodeSegmentation;
//! text.graphemes(true)`). The call gets the crate of the import when exactly
//! one import in scope brings a trait with the method, and nothing else in
//! reach has a method of that name: see [`Attribution::is_certain`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, LazyLock};

use cargo_metadata::{Metadata, PackageId};

use crate::cfg::CfgEvaluator;
use crate::crate_purls::CratePurls;
use crate::item_model::{
    Conditions, Expansions, FileModel, TypeKind, read_file, traits_quoted, types_used,
};
use crate::module_tree::DiscoveryPool;
use crate::planning::FileAnalysisTask;
use crate::type_inference::{CallUse, FileUses, Target, Use, VALUE, file_uses};
use crate::type_names::{CrateItems, Names, Place, WorkspaceCrate, World};
use crate::{
    AnalyzedFile, HashMap, HashSet, LocalTargets, NameStyle, Position, ProvidedBody,
    SimplifiedCall, relative_display_path, stable_id,
};

/// The methods of the standard library's types and traits, by name only. The
/// list is part of the program, so that a report does not depend on the
/// toolchain of the host. A method that a later release adds is missing until
/// the list is made again from the `pub fn` and `trait` items of `core`,
/// `alloc` and `std`.
pub(crate) static STD_METHODS: LazyLock<HashSet<&str>> =
    LazyLock::new(|| include_str!("std_methods.txt").lines().collect());

/// The functions of the types of the standard library, for the types whose
/// functions no macro writes. Each line has the name of a type and its
/// functions, from the same source as [`STD_METHODS`].
static STD_TYPE_METHODS: LazyLock<HashMap<&str, HashSet<&str>>> = LazyLock::new(|| {
    include_str!("std_type_methods.txt")
        .lines()
        .filter_map(|line| {
            let mut names = line.split(' ');
            Some((names.next()?, names.collect()))
        })
        .collect()
});

/// Whether the functions of a type of the standard library are listed.
pub(crate) fn has_std_list(ty: &str) -> bool {
    STD_TYPE_METHODS.contains_key(ty)
}

/// Whether a type of the standard library may have a function of its own with
/// the name.
pub(crate) fn may_have_std_function(ty: &str, name: &str, methods: bool) -> bool {
    match STD_TYPE_METHODS.get(ty) {
        Some(functions) => functions.contains(name),
        // Only the methods of all types are listed.
        None => !methods || STD_METHODS.contains(name),
    }
}

/// The functions that the traits of the standard library declare. Each line has
/// the name of a trait and its functions.
pub(crate) static STD_TRAIT_FUNCTIONS: LazyLock<HashMap<&str, HashSet<&str>>> =
    LazyLock::new(|| {
        include_str!("std_trait_functions.txt")
            .lines()
            .filter_map(|line| {
                let mut names = line.split(' ');
                Some((names.next()?, names.collect()))
            })
            .collect()
    });

/// The standard library as far as its methods pass a type on.
pub(crate) fn std_model() -> CrateItems {
    let evaluator = CfgEvaluator::new(Default::default(), false);
    let model = syn::parse_file(include_str!("std_model.txt"))
        .map(|file| {
            read_file(
                &file,
                Conditions::Dependency(&evaluator),
                &Expansions::default(),
            )
        })
        .unwrap_or_default();
    CrateItems::assemble(vec![(Vec::new(), model)])
}

/// What a file of the workspace declares.
pub(crate) fn read_model(
    file: &syn::File,
    evaluator: &CfgEvaluator,
    expansions: &Expansions,
) -> FileModel {
    FileModel {
        types_used: types_used(file),
        traits_quoted: traits_quoted(file),
        ..read_file(file, Conditions::Workspace(evaluator), expansions)
    }
}

/// Finds the uses of the dependencies in the files of the workspace, on the
/// threads that hold their syntax trees.
pub(crate) fn find_uses(
    analyzed_files: &mut [AnalyzedFile],
    tasks: &[FileAnalysisTask],
    analysis_root: &Path,
    metadata: &Metadata,
    pool: &DiscoveryPool,
) -> Arc<World> {
    let tasks: HashMap<String, &FileAnalysisTask> = tasks
        .iter()
        .filter(|task| task.package_ctx.workspace_member)
        .map(|task| (relative_display_path(analysis_root, &task.path), task))
        .collect();
    let editions: HashMap<&PackageId, cargo_metadata::Edition> = metadata
        .packages
        .iter()
        .map(|package| (&package.id, package.edition))
        .collect();
    let mut crates: BTreeMap<(&PackageId, &Option<String>), WorkspaceCrate> = BTreeMap::new();
    let mut named: HashSet<String> = HashSet::default();
    // The files with the crate and the path of their module.
    let mut files = Vec::new();
    for (index, analyzed) in analyzed_files.iter_mut().enumerate() {
        let Some(&task) = tasks.get(&analyzed.file.path) else {
            continue;
        };
        for name in &analyzed.crate_names.items {
            named.extend(name.split("::").map(str::to_string));
        }
        let key = (&task.package_ctx.package_id, &task.own_crate);
        let mut model = std::mem::take(&mut analyzed.model);
        model.path = Some(analyzed.file.path.clone());
        // Older editions write a trait object without `dyn`.
        let edition = editions.get(&task.package_ctx.package_id);
        if edition.is_none_or(|edition| *edition < cargo_metadata::Edition::E2021) {
            model.types_used.clear();
        }
        let member = crates.entry(key).or_insert_with(|| WorkspaceCrate {
            package: task.package_ctx.package_id.clone(),
            is_library: task.own_crate.is_none(),
            files: Vec::new(),
        });
        member.files.push((task.module_path.clone(), model));
        files.push((index, key, task));
    }
    // The standard library has the number 0.
    let numbers: HashMap<_, usize> = crates
        .keys()
        .enumerate()
        .map(|(at, key)| (*key, at + 1))
        .collect();
    let world = Arc::new(World::new(metadata, crates.into_values().collect()));
    world.preload(&named);
    let (reply, replies) = std::sync::mpsc::channel();
    for (index, key, task) in files {
        let (Some(parse_id), Some(&krate)) = (task.parse_id, numbers.get(&key)) else {
            continue;
        };
        let Some(module) = world.items(krate).find_module(&task.module_path) else {
            continue;
        };
        let place = Place { krate, module };
        let world = Arc::clone(&world);
        let evaluator = Arc::clone(&task.evaluator);
        let path = relative_display_path(analysis_root, &task.path);
        let expansions = std::mem::take(&mut analyzed_files[index].expansions);
        let reply = reply.clone();
        pool.with_syntax(parse_id, move |syntax| {
            let uses = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                file_uses(
                    &Names::new(&world),
                    syntax,
                    place,
                    &path,
                    &evaluator,
                    &expansions,
                )
            }));
            let _ = reply.send((index, uses));
        });
    }
    drop(reply);
    for (index, uses) in replies {
        match uses {
            Ok(uses) => analyzed_files[index].crate_uses = uses,
            Err(panic) => std::panic::resume_unwind(panic),
        }
        add_function_values(&mut analyzed_files[index]);
    }
    world
}

/// Adds a call record for each function that a body gives as a value
/// (`map(dep::parse)`), and drops the items outside of functions that turn out
/// to call nothing.
fn add_function_values(analyzed: &mut AnalyzedFile) {
    let found: HashMap<(usize, usize), String> = std::mem::take(&mut analyzed.crate_uses.values)
        .into_iter()
        .collect();
    // Of the paths of an expansion that look the same, all have to mean a
    // function, and the walk has to have seen as many as the body has.
    let mut expanded: HashMap<((usize, usize), String), (usize, bool)> = HashMap::default();
    for (at, path, is_function) in std::mem::take(&mut analyzed.crate_uses.expanded_values) {
        let (count, are_functions) = expanded.entry((at, path)).or_insert((0, true));
        *count += 1;
        *are_functions &= is_function;
    }
    let mut left: HashMap<((usize, usize), String), usize> = HashMap::default();
    for value in analyzed
        .functions
        .iter()
        .flat_map(|function| &function.expanded_values)
    {
        let at = (value.position.line, value.position.column);
        *left.entry((at, value.path.clone())).or_default() += 1;
    }
    expanded.retain(|key, (count, are_functions)| *are_functions && left.get(key) == Some(count));
    let file = &analyzed.file.path;
    let mut empty: HashSet<String> = HashSet::default();
    for function in &mut analyzed.functions {
        for at in std::mem::take(&mut function.values) {
            if let Some(path) = found.get(&at) {
                let position = Position {
                    filename: file.clone(),
                    line: at.0,
                    column: at.1,
                };
                function
                    .direct_calls
                    .push(value_call(path.clone(), position, None));
            }
        }
        for value in std::mem::take(&mut function.expanded_values) {
            let key = ((value.position.line, value.position.column), value.path);
            if expanded.contains_key(&key) {
                function.direct_calls.push(value_call(
                    key.1,
                    value.position,
                    Some(value.expanded_from),
                ));
            }
        }
        if function.runs.is_some() && function.direct_calls.is_empty() {
            empty.insert(function.declaration.id.clone());
        }
    }
    if empty.is_empty() {
        return;
    }
    for usage in &analyzed.usages {
        if let Some(id) = &usage.enclosing_declaration {
            empty.remove(id);
        }
    }
    analyzed
        .functions
        .retain(|function| !empty.contains(&function.declaration.id));
    analyzed
        .declarations
        .retain(|declaration| !empty.contains(&declaration.id));
}

/// The record of a function that is given as a value.
fn value_call(
    path: String,
    position: Position,
    expanded_from: Option<rusi_schema::ExpandedFrom>,
) -> SimplifiedCall {
    SimplifiedCall {
        callee_text: path,
        position,
        receiver_text: None,
        receiver_expr: None,
        method_name: None,
        is_higher_order: false,
        closure_id: None,
        is_macro_call: false,
        qualified_trait_call: None,
        expanded_from,
        is_value: true,
        receiver_crate_type: None,
        local_targets: Default::default(),
    }
}

/// The derives and attribute macros of a file as usages, for those that a
/// dependency provides.
pub(crate) fn macro_usages(
    uses: &FileUses,
    package_path: &str,
    file: &str,
    purls: &CratePurls,
) -> Vec<rusi_schema::LibraryUsage> {
    let owner = purls.owner(package_path, file);
    uses.macros
        .iter()
        .filter(|used| {
            let purl = purls.external(&used.target.path, file, NameStyle::Source, &|_, _| true);
            !purl.is_empty() && purl != owner
        })
        .map(|used| {
            let position = &used.position;
            rusi_schema::LibraryUsage {
                id: stable_id(
                    "usage",
                    &[
                        file,
                        used.kind,
                        &used.target.path,
                        &format!("{}:{}", position.line, position.column),
                    ],
                ),
                kind: used.kind.to_string(),
                name: used.target.path.clone(),
                package_path: package_path.to_string(),
                position: position.clone(),
                properties: [("item".to_string(), used.item.clone())]
                    .into_iter()
                    .filter(|(_, item)| !item.is_empty())
                    .collect(),
                ..rusi_schema::LibraryUsage::default()
            }
        })
        .collect()
}

/// Lets the packages name the crates that their code reaches through others.
/// `romi_core::Bytes` is a type of `bytes`, which only `romi_core` depends on.
pub(crate) fn add_reached_crates(files: &[AnalyzedFile], world: &World, purls: &mut CratePurls) {
    for analyzed in files {
        let uses = &analyzed.crate_uses;
        let targets = uses
            .calls
            .iter()
            .filter_map(|call| match &call.target {
                Use::Inherited(target)
                | Use::Dispatched(target, _)
                | Use::Foreign(target)
                | Use::Known(target)
                | Use::Guess(target, _) => Some(target),
                Use::Ours(..) | Use::Provided(..) | Use::Elsewhere | Use::Unknown => None,
            })
            .chain(uses.macros.iter().map(|used| &used.target));
        for target in targets {
            if let Some(package) = world.package(target.krate)
                && let Some((name, _)) = target.path.split_once("::")
            {
                purls.add_reached(&analyzed.file.path, name, package);
            }
        }
    }
}

/// What is known of a call.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Known<'c> {
    /// The path of the type or the trait in another crate.
    Path(&'c str),
    /// The function of the workspace, by its file and its place there.
    Ours(&'c str, (u32, u32)),
    /// The body that a trait of the workspace provides, or the function of an
    /// `impl` block of the trait.
    Provided(&'c ProvidedBody),
    /// That no function of the workspace is meant.
    Elsewhere,
}

/// What tells calls apart: the line, the column, the function and the receiver.
type CallKey<'c> = (usize, usize, &'c str, &'c str);

/// Names the type or the trait on every call record of a workspace file that
/// the walk found one for.
pub(crate) fn attribute_typed_receivers(
    analyzed_files: &mut [AnalyzedFile],
    purls: &CratePurls,
    world: &World,
) {
    let attribution = Attribution::new(analyzed_files, purls, world);
    for analyzed in analyzed_files {
        let implementing: HashMap<_, _> = std::mem::take(&mut analyzed.crate_uses.implementing)
            .into_iter()
            .collect();
        for function in &mut analyzed.functions {
            let declaration = &function.declaration;
            let position = &declaration.position;
            let at = (position.line, position.column, declaration.name.clone());
            function.implemented_trait = implementing.get(&at).copied();
        }
        let file = &analyzed.file.path;
        let mut confirmed: HashMap<CallKey<'_>, Known<'_>> = HashMap::default();
        let mut local: HashMap<CallKey<'_>, LocalTargets> = HashMap::default();
        // All calls of an expansion have the position of the invocation, so a
        // name counts when each of those that look the same has it.
        let mut expanded: HashMap<CallKey<'_>, (usize, Option<Known<'_>>)> = HashMap::default();
        for call in &analyzed.crate_uses.calls {
            let known = match &call.target {
                Use::Inherited(target)
                | Use::Dispatched(target, _)
                | Use::Foreign(target)
                | Use::Known(target) => Some(Known::Path(&target.path)),
                Use::Guess(target, may_be_ours) => {
                    if attribution.is_certain(file, &call.method, target) {
                        Some(Known::Path(&target.path))
                    } else {
                        (!may_be_ours).then_some(Known::Elsewhere)
                    }
                }
                Use::Ours(file, at) => Some(Known::Ours(file, *at)),
                Use::Provided(body) => Some(Known::Provided(body)),
                Use::Elsewhere => Some(Known::Elsewhere),
                Use::Unknown => None,
            };
            let key = (call.line, call.column, &*call.method, &*call.receiver);
            match &call.target {
                Use::Foreign(_) if !call.is_expanded => {
                    local.insert(key, LocalTargets::None);
                }
                Use::Inherited(_) if !call.is_expanded => {
                    local.insert(key, LocalTargets::None);
                }
                Use::Dispatched(_, of) => {
                    local.insert(key, LocalTargets::OfTrait(*of));
                }
                _ => {}
            }
            if call.is_expanded {
                let (count, same) = expanded.entry(key).or_insert((0, known));
                *count += 1;
                *same = same.filter(|same| known == Some(*same));
            } else if let Some(known) = known {
                confirmed.insert(key, known);
            }
        }
        let mut records: HashMap<(usize, usize, String, String), usize> = HashMap::default();
        if !expanded.is_empty() {
            for call in analyzed
                .functions
                .iter()
                .flat_map(|function| &function.direct_calls)
                .filter(|call| call.expanded_from.is_some() && !call.is_macro_call)
            {
                let (method, receiver) = called(call);
                let at = &call.position;
                let key = (at.line, at.column, method.to_string(), receiver.to_string());
                *records.entry(key).or_default() += 1;
            }
        }
        for ((line, column, method, receiver), (count, known)) in expanded {
            let key = (line, column, method.to_string(), receiver.to_string());
            if let Some(known) = known
                && records.get(&key) == Some(&count)
            {
                confirmed.insert((line, column, method, receiver), known);
            }
        }
        if confirmed.is_empty() {
            continue;
        }
        for call in analyzed
            .functions
            .iter_mut()
            .flat_map(|function| &mut function.direct_calls)
        {
            if call.is_macro_call {
                continue;
            }
            // The path of a call that starts with a dependency already says
            // which one it is.
            let first = call.callee_text.split("::").next().unwrap_or_default();
            if call.method_name.is_none()
                && purls
                    .dependency(file, first)
                    .is_some_and(|package| !attribution.is_ours(package))
            {
                continue;
            }
            let (method, receiver) = called(call);
            let key = (call.position.line, call.position.column, method, receiver);
            let known = confirmed.get(&key).copied();
            call.local_targets = match known {
                Some(Known::Ours(file, at)) => LocalTargets::One(file.to_string(), at),
                Some(Known::Provided(body)) => LocalTargets::Provided(body.clone()),
                Some(Known::Elsewhere) => LocalTargets::None,
                _ => local.get(&key).cloned().unwrap_or_default(),
            };
            call.receiver_crate_type = match known {
                Some(Known::Path(path)) => Some(path.to_string()),
                _ => None,
            };
        }
    }
}

/// The function that a call record names, and the receiver as written.
fn called(call: &SimplifiedCall) -> (&str, &str) {
    match &call.method_name {
        Some(method) => (method, call.receiver_text.as_deref().unwrap_or_default()),
        None => {
            let receiver = if call.is_value { VALUE } else { "" };
            (
                call.callee_text.rsplit("::").next().unwrap_or_default(),
                receiver,
            )
        }
    }
}

/// Decides whether a method on a value of an unknown type can be that of an
/// imported trait only.
struct Attribution<'w> {
    purls: &'w CratePurls,
    world: &'w World,
    /// The methods the workspace declares.
    methods: HashSet<String>,
    crates: HashMap<&'w PackageId, usize>,
    /// The methods that dependencies have, of those that are asked for.
    of_others: BTreeSet<(usize, String)>,
}

impl<'w> Attribution<'w> {
    fn new(files: &[AnalyzedFile], purls: &'w CratePurls, world: &'w World) -> Self {
        let mut attribution = Self {
            purls,
            world,
            methods: HashSet::default(),
            crates: world.packages().collect(),
            of_others: BTreeSet::new(),
        };
        let guesses: Vec<(&str, &CallUse, &Target)> = files
            .iter()
            .flat_map(|analyzed| {
                let calls = analyzed.crate_uses.calls.iter();
                calls.map(move |call| (analyzed.file.path.as_str(), call))
            })
            .filter_map(|(file, call)| match &call.target {
                Use::Guess(target, _) => Some((file, call, target)),
                Use::Inherited(_)
                | Use::Dispatched(..)
                | Use::Known(_)
                | Use::Ours(..)
                | Use::Provided(..)
                | Use::Foreign(_)
                | Use::Elsewhere
                | Use::Unknown => None,
            })
            .collect();
        if guesses.is_empty() {
            return attribution;
        }
        attribution.methods = workspace_methods(files, world);
        let mut questions: BTreeMap<usize, BTreeSet<&str>> = BTreeMap::new();
        for (file, call, target) in guesses {
            if !attribution.methods.contains(&call.method) {
                for krate in attribution.others(file, target) {
                    questions.entry(krate).or_default().insert(&call.method);
                }
            }
        }
        let questions: Vec<(usize, BTreeSet<&str>)> = questions.into_iter().collect();
        attribution.of_others = crate::parallel_map_collect(&questions, |(krate, methods)| {
            let functions = world.functions(*krate);
            methods
                .iter()
                .filter(|method| {
                    functions
                        .as_ref()
                        .is_none_or(|functions| functions.contains(**method))
                })
                .map(|method| (*krate, method.to_string()))
                .collect::<Vec<_>>()
        })
        .into_iter()
        .flatten()
        .collect();
        attribution
    }

    fn is_ours(&self, package: &PackageId) -> bool {
        self.crates
            .get(package)
            .is_some_and(|&krate| self.world.is_in_workspace(krate))
    }

    /// The other dependencies of the package that owns a file.
    fn others(&self, file: &str, target: &Target) -> Vec<usize> {
        self.purls
            .dependencies(file)
            .filter_map(|package| self.crates.get(package).copied())
            .filter(|&krate| {
                krate != target.krate
                    && krate != target.declared_in
                    && !self.world.is_in_workspace(krate)
            })
            .collect()
    }

    /// Whether nothing besides the trait has a method of the name: not the
    /// standard library (which the walk has excluded), the workspace, or
    /// another dependency of the calling package.
    fn is_certain(&self, file: &str, method: &str, target: &Target) -> bool {
        !self.methods.contains(method)
            && self
                .others(file, target)
                .into_iter()
                .all(|krate| !self.of_others.contains(&(krate, method.to_string())))
    }
}

/// The names of the methods that the workspace declares, those that a macro
/// writes included.
fn workspace_methods(files: &[AnalyzedFile], world: &World) -> HashSet<String> {
    let mut methods = HashSet::default();
    for krate in world.workspace_crates() {
        let items = world.items(krate);
        let of_traits = items
            .types
            .iter()
            .filter_map(|entry| match &entry.item.kind {
                TypeKind::Trait(item) => Some(&item.functions),
                _ => None,
            });
        let of_types = items.impls.iter().map(|entry| &entry.item.functions);
        for (name, function) in of_traits.chain(of_types).flatten() {
            if function.has_self() {
                methods.insert(name.clone());
            }
        }
    }
    for function in files.iter().flat_map(|analyzed| &analyzed.functions) {
        if function.declaration.receiver.is_some()
            && function.params.first().is_some_and(|first| first == "self")
        {
            methods.insert(function.declaration.name.clone());
        }
    }
    methods
}
