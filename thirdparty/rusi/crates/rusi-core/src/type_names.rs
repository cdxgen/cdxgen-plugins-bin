//! What a name means in a module of the workspace or of a dependency.
//!
//! The crates of the resolve graph are the crates here, each with the item
//! model of its sources. A name is looked up as Rust does it: in the block, the
//! module with its `use` items and globs, the dependencies of the package, and
//! the prelude. `pub use` items are followed from crate to crate. The sources
//! of a dependency are read when a name first leads into it.
//!
//! An item that an import names but the sources do not show is
//! [`Item::Unknown`]. It hides what else has the name, so it never turns into
//! another item.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Mutex, OnceLock};

use cargo_metadata::{DependencyKind, Metadata, Package, PackageId};

use crate::cfg::{CfgEvaluator, CfgOptions};
use crate::item_model::{
    ANY_TRAIT, Conditions, Declared, Expansions, FileModel, FunctionItem, Hidden, ImplItem,
    MacroRules, Module, ModuleBody, PathExpr, STD_DERIVES, TRAIT_DERIVES, TypeExpr, TypeItem,
    TypeKind, UseItem, ValueItem, apply_macros, read_file,
};
use crate::source_scan::{COMPUTED_NAME, GIVEN_PATTERN, names_in_macro, scan_source};
use crate::typed_receivers::std_model;
use crate::{HashMap, HashSet, walk_rust_files};

/// The largest source file of a dependency that is read.
const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;

/// How many modules deep the public names of a crate are listed.
const MAX_EXPORT_DEPTH: usize = 6;

/// The platform that the sources of the dependencies are read for. It is fixed,
/// so that a report does not depend on the host.
const REFERENCE_PLATFORM: &str = "unix\ntarget_arch=\"x86_64\"\ntarget_endian=\"little\"\n\
    target_env=\"gnu\"\ntarget_family=\"unix\"\ntarget_os=\"linux\"\n\
    target_pointer_width=\"64\"\ntarget_vendor=\"unknown\"\ntarget_has_atomic=\"64\"\n\
    target_has_atomic=\"32\"\ntarget_has_atomic=\"16\"\ntarget_has_atomic=\"8\"\n\
    target_has_atomic=\"ptr\"\npanic=\"unwind\"\n";

pub(crate) type CrateId = usize;

/// The crate of the standard library's model.
pub(crate) const STD: CrateId = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Place {
    pub(crate) krate: CrateId,
    pub(crate) module: usize,
}

/// A type, a trait or an alias that a crate declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Def {
    pub(crate) krate: CrateId,
    pub(crate) index: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Namespace {
    Type,
    Value,
    Macro,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Item {
    Module(Place),
    Type(Def),
    /// A variant of an enum, by its place in it.
    Variant(Def, usize),
    /// A function or a constant of a module.
    Value(Place, String),
    /// A macro of a crate.
    Macro(CrateId),
    Unknown,
}

/// The path by which code of the workspace names an item of another crate. It
/// starts with the name that crate has in the package.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Via {
    pub(crate) krate: CrateId,
    pub(crate) path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Found {
    pub(crate) item: Item,
    pub(crate) via: Option<Via>,
}

impl Found {
    fn new(item: Item) -> Self {
        Self { item, via: None }
    }
}

#[derive(Debug)]
pub(crate) struct TypeEntry {
    pub(crate) name: String,
    pub(crate) module: usize,
    pub(crate) item: TypeItem,
}

#[derive(Debug)]
pub(crate) struct ImplEntry {
    pub(crate) module: usize,
    pub(crate) item: ImplItem,
    pub(crate) other_platform: bool,
}

/// An entry of a module: what it is, whether it is public, and whether it is
/// one of another platform.
#[derive(Debug, Clone, Copy)]
struct Entry<T> {
    item: T,
    is_public: bool,
    other_platform: bool,
}

#[derive(Debug, Default)]
struct ModuleNames {
    path: Vec<String>,
    /// The module around it.
    parent: Option<usize>,
    is_block: bool,
    uses: Vec<Declared<UseItem>>,
    types: HashMap<String, Vec<Entry<usize>>>,
    values: HashMap<String, Vec<Declared<ValueItem>>>,
    children: HashMap<String, Vec<Entry<usize>>>,
    /// The file that the module starts, if it does.
    file: Option<String>,
    /// The names that stand for a type in the file.
    types_used: HashSet<String>,
}

/// The macros of the standard library, which write no items.
const STD_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "cfg",
    "column",
    "compile_error",
    "concat",
    "dbg",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "env",
    "eprint",
    "eprintln",
    "file",
    "format",
    "format_args",
    "include_bytes",
    "include_str",
    "line",
    "macro_rules",
    "matches",
    "module_path",
    "option_env",
    "panic",
    "print",
    "println",
    "stringify",
    "thread_local",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];

/// The items of one crate.
#[derive(Debug, Default)]
pub(crate) struct CrateItems {
    modules: Vec<ModuleNames>,
    by_path: HashMap<Vec<String>, usize>,
    pub(crate) types: Vec<TypeEntry>,
    pub(crate) impls: Vec<ImplEntry>,
    /// The `impl` blocks by the last name of their type. A block for a type
    /// parameter is under the empty name.
    impls_of: HashMap<String, Vec<usize>>,
    /// The `impl` blocks by the functions that they write.
    impls_with: HashMap<String, BTreeSet<usize>>,
    /// The other names of a type, by its last name: those of its aliases and
    /// of the imports that rename it.
    aliases_of: HashMap<String, Vec<String>>,
    macros: BTreeSet<String>,
    /// The traits that the procedural macros of the crate implement.
    traits_quoted: HashSet<String>,
    macro_uses: Vec<(String, Vec<String>)>,
    /// Names that a macro may give to a function.
    pub(crate) hidden: Hidden,
    /// What each `macro_rules!` item writes, by its name.
    pub(crate) macro_names: HashMap<String, HashSet<String>>,
    /// Whether a part of the crate could not be read, so that any type of it may
    /// have more functions.
    is_partial: bool,
    /// Whether a file of the crate is not read, or may not be found.
    has_unread: bool,
    /// The names of all functions.
    functions: HashSet<String>,
}

/// The name under which the `impl` blocks of a type are kept.
pub(crate) fn impl_key(ty: &TypeExpr, params: &[(String, Option<TypeExpr>)]) -> String {
    match ty {
        TypeExpr::Path(path) if path.qself.is_some() => "_".to_string(),
        TypeExpr::Path(path) => match path.segments.last() {
            Some(last)
                if path.segments.len() > 1 || params.iter().all(|(name, _)| name != last) =>
            {
                last.clone()
            }
            _ => String::new(),
        },
        TypeExpr::Ref(inner) => impl_key(inner, params),
        TypeExpr::Slice(_) => "[]".to_string(),
        TypeExpr::Tuple(_) => "()".to_string(),
        TypeExpr::Traits(_) => "dyn".to_string(),
        TypeExpr::Fn(..) => "fn".to_string(),
        TypeExpr::Never | TypeExpr::Unknown => "_".to_string(),
    }
}

impl CrateItems {
    /// Puts the files of a crate together. Each comes with the path of its
    /// module.
    pub(crate) fn assemble(files: Vec<(Vec<String>, FileModel)>) -> Self {
        let mut items = Self::default();
        items.module_at(&[]);
        let rules = MacroRules::of_files(files.iter().map(|(_, file)| file));
        // The modules that files of the workspace start.
        let mut started = Vec::new();
        for (path, mut file) in files {
            apply_macros(&mut file, &rules);
            items.is_partial |= file.hidden.includes_file();
            items.hidden.append(file.hidden);
            note_macros(&mut items.macro_names, file.macros);
            items.traits_quoted.extend(file.traits_quoted);
            let at = items.module_at(&path);
            if file.path.is_some() && !path.is_empty() {
                started.push(at);
            }
            items.modules[at].file = file.path;
            items.modules[at].types_used = file.types_used;
            items.add_module(at, file.module, false);
        }
        for at in started {
            items.add_turned_off(at);
        }
        for (index, entry) in items.impls.iter().enumerate() {
            let key = entry
                .item
                .self_type
                .as_ref()
                .map(|ty| impl_key(ty, &entry.item.generics.params))
                .unwrap_or_default();
            items.impls_of.entry(key).or_default().push(index);
            for function in entry.item.functions.keys() {
                let blocks = items.impls_with.entry(function.clone()).or_default();
                blocks.insert(index);
            }
        }
        for entry in &items.types {
            if let TypeKind::Alias(target) = &entry.item.kind {
                let key = impl_key(target, &entry.item.generics.params);
                if key != entry.name {
                    let aliases = items.aliases_of.entry(key).or_default();
                    aliases.push(entry.name.clone());
                }
            }
        }
        for import in items.modules.iter().flat_map(|module| &module.uses) {
            if let Some(last) = import.item.path.last()
                && !import.item.is_glob()
                && *last != import.item.name
            {
                let aliases = items.aliases_of.entry(last.clone()).or_default();
                aliases.push(import.item.name.clone());
            }
        }
        items
    }

    /// Puts a module into the one around it, where a `cfg` that is off, such as
    /// `test`, leaves its `mod` item out. The file is analyzed all the same.
    fn add_turned_off(&mut self, at: usize) {
        let Some((name, around)) = self.modules[at].path.split_last() else {
            return;
        };
        let name = name.clone();
        let Some(&around) = self.by_path.get(around) else {
            return;
        };
        let children = &mut self.modules[around].children;
        children.entry(name).or_insert_with(|| {
            vec![Entry {
                item: at,
                is_public: false,
                other_platform: false,
            }]
        });
    }

    /// A module that can name a macro: one that imports it, or the root.
    fn importer_of(&self, krate: CrateId, name: &str) -> Place {
        let has_import = |module: &ModuleNames| {
            let mut uses = module.uses.iter();
            uses.any(|declared| declared.item.name == name)
        };
        let module = self.modules.iter().position(has_import).unwrap_or(0);
        Place { krate, module }
    }

    /// Whether a macro of the crate, or an invocation in it, has the name.
    pub(crate) fn has_macro_with(&self, name: &str) -> bool {
        self.is_partial
            || self.hidden.contains(name)
            || self.macro_names.values().any(|names| names.contains(name))
    }

    fn module_at(&mut self, path: &[String]) -> usize {
        if let Some(&at) = self.by_path.get(path) {
            return at;
        }
        let parent = path.split_last().map(|(_, around)| self.module_at(around));
        let at = self.modules.len();
        self.modules.push(ModuleNames {
            path: path.to_vec(),
            parent,
            ..ModuleNames::default()
        });
        self.by_path.insert(path.to_vec(), at);
        at
    }

    fn add_module(&mut self, at: usize, module: Module, other_platform: bool) {
        for declared in module.types {
            let index = self.types.len();
            self.types.push(TypeEntry {
                name: declared.name.clone(),
                module: at,
                item: declared.item,
            });
            let entry = Entry {
                item: index,
                is_public: declared.is_public,
                other_platform: declared.other_platform || other_platform,
            };
            let types = &mut self.modules[at].types;
            types.entry(declared.name).or_default().push(entry);
        }
        for mut declared in module.values {
            declared.other_platform |= other_platform;
            let values = &mut self.modules[at].values;
            values
                .entry(declared.name.clone())
                .or_default()
                .push(declared);
        }
        self.modules[at]
            .uses
            .extend(module.uses.into_iter().map(|mut declared| {
                declared.other_platform |= other_platform;
                declared
            }));
        self.macros
            .extend(module.macros.into_iter().map(|declared| declared.name));
        self.macro_uses.extend(module.macro_uses);
        for declared in module.impls {
            self.impls.push(ImplEntry {
                module: at,
                item: declared.item,
                other_platform: declared.other_platform || other_platform,
            });
        }
        for declared in module.modules {
            let mut path = self.modules[at].path.clone();
            path.push(declared.name.clone());
            let child = self.module_at(&path);
            let entry = Entry {
                item: child,
                is_public: declared.is_public,
                other_platform: declared.other_platform || other_platform,
            };
            let children = &mut self.modules[at].children;
            children.entry(declared.name).or_default().push(entry);
            if let ModuleBody::Inline(inner) = declared.item {
                let inner = *inner;
                self.add_module(child, inner, entry.other_platform);
            }
        }
        for (name, block) in module.blocks {
            let mut path = self.modules[at].path.clone();
            path.push(name);
            let child = self.module_at(&path);
            self.modules[child].is_block = true;
            self.add_module(child, block, other_platform);
        }
    }

    pub(crate) fn find_module(&self, path: &[String]) -> Option<usize> {
        self.by_path.get(path).copied()
    }

    /// The module of a block in the module `around`.
    pub(crate) fn block(&self, around: usize, name: &str) -> Option<usize> {
        let mut path = self.modules[around].path.clone();
        path.push(name.to_string());
        self.find_module(&path)
    }

    /// The `impl` blocks that may be for a type, by its names.
    pub(crate) fn impls_of<'c, 'n>(
        &'c self,
        names: impl IntoIterator<Item = &'n str>,
    ) -> impl Iterator<Item = &'c ImplEntry> {
        names
            .into_iter()
            .filter_map(|name| self.impls_of.get(name))
            .flatten()
            .map(|&index| &self.impls[index])
    }

    /// Those of [`Self::impls_of`] that write a function of the name.
    pub(crate) fn impls_with<'c>(&'c self, names: &[&str], function: &str) -> Vec<&'c ImplEntry> {
        let Some(with) = self.impls_with.get(function) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for blocks in names.iter().filter_map(|name| self.impls_of.get(*name)) {
            if blocks.len() <= with.len() {
                found.extend(blocks.iter().filter(|index| with.contains(index)));
            } else {
                // Each list of blocks is in the order of the source.
                found.extend(
                    with.iter()
                        .filter(|index| blocks.binary_search(index).is_ok()),
                );
            }
        }
        found.into_iter().map(|&index| &self.impls[index]).collect()
    }
}

/// A crate of the resolve graph.
#[derive(Debug)]
struct Crate {
    /// The name of the library.
    name: String,
    package: Option<PackageId>,
    in_workspace: bool,
    /// The root file of a dependency's library, which is not read yet.
    root: Option<PathBuf>,
    /// The directory of the package.
    dir: Option<PathBuf>,
    /// Whether the library is not in the place that the metadata names.
    is_missing: bool,
    evaluator: Option<CfgEvaluator>,
    dependencies: BTreeMap<String, CrateId>,
    items: OnceLock<CrateItems>,
    exports: OnceLock<HashMap<Def, String>>,
}

/// The files of one crate of the workspace.
pub(crate) struct WorkspaceCrate {
    pub(crate) package: PackageId,
    /// Whether it is the library of its package.
    pub(crate) is_library: bool,
    pub(crate) files: Vec<(Vec<String>, FileModel)>,
}

/// The crates of the workspace and their dependencies.
#[derive(Debug)]
pub(crate) struct World {
    crates: Vec<Crate>,
    /// The files of dependencies that are not read, with the reason.
    skipped: Mutex<BTreeSet<(CrateId, String, &'static str)>>,
}

impl World {
    /// The crates of the workspace come after the standard library, in the
    /// order they are given.
    pub(crate) fn new(metadata: &Metadata, workspace: Vec<WorkspaceCrate>) -> Self {
        let filled = |items| {
            let cell = OnceLock::new();
            let _ = cell.set(items);
            cell
        };
        let mut crates = vec![Crate {
            name: "std".to_string(),
            package: None,
            in_workspace: false,
            root: None,
            dir: None,
            is_missing: false,
            evaluator: None,
            dependencies: BTreeMap::new(),
            items: OnceLock::new(),
            exports: OnceLock::new(),
        }];
        let packages: HashMap<&PackageId, &Package> = metadata
            .packages
            .iter()
            .map(|package| (&package.id, package))
            .collect();
        let mut libraries: HashMap<&PackageId, CrateId> = HashMap::default();
        for member in workspace {
            let Some((id, package)) = packages.get_key_value(&member.package) else {
                continue;
            };
            if member.is_library {
                libraries.insert(id, crates.len());
            }
            crates.push(Crate {
                name: library_name(package).unwrap_or_else(|| package.name.replace('-', "_")),
                package: Some(member.package),
                in_workspace: true,
                root: None,
                dir: None,
                is_missing: false,
                evaluator: None,
                dependencies: BTreeMap::new(),
                items: filled(CrateItems::assemble(member.files)),
                exports: OnceLock::new(),
            });
        }
        let nodes: HashMap<&PackageId, &cargo_metadata::Node> = metadata
            .resolve
            .iter()
            .flat_map(|resolve| &resolve.nodes)
            .map(|node| (&node.id, node))
            .collect();
        for package in &metadata.packages {
            let Some(name) = library_name(package) else {
                continue;
            };
            if libraries.contains_key(&package.id) {
                continue;
            }
            libraries.insert(&package.id, crates.len());
            let library = package.targets.iter().find(|target| is_library(target));
            crates.push(Crate {
                name,
                is_missing: library.is_some_and(|target| !target.src_path.is_file()),
                package: Some(package.id.clone()),
                in_workspace: metadata.workspace_members.contains(&package.id),
                root: library.map(|target| target.src_path.as_std_path().to_path_buf()),
                dir: package
                    .manifest_path
                    .parent()
                    .map(|dir| dir.as_std_path().to_path_buf()),
                evaluator: None,
                dependencies: BTreeMap::new(),
                items: OnceLock::new(),
                exports: OnceLock::new(),
            });
        }
        for krate in &mut crates {
            let Some(id) = &krate.package else {
                continue;
            };
            let node = nodes.get(id).copied();
            krate.dependencies = dependencies_of(node)
                .into_iter()
                .filter_map(|(name, package)| Some((name, *libraries.get(package)?)))
                .collect();
            if krate.in_workspace
                && let Some(&library) = libraries.get(id)
            {
                krate.dependencies.insert(krate.name.clone(), library);
            }
            if krate.root.is_some()
                && let Some(package) = packages.get(id)
            {
                let mut options = CfgOptions::from_rustc_cfg_output(REFERENCE_PLATFORM);
                options.insert_package_features_from_node(package, node);
                krate.evaluator = Some(CfgEvaluator::new(options, false));
            }
        }
        Self {
            crates,
            skipped: Mutex::default(),
        }
    }

    /// Reads the sources of the dependencies that the workspace names, and of
    /// the crates that these pass items on from, on all threads. Other crates
    /// are read when a name leads there.
    pub(crate) fn preload(&self, names: &HashSet<String>) {
        let mut wanted: BTreeSet<CrateId> = self
            .crates
            .iter()
            .filter(|krate| krate.in_workspace)
            .flat_map(|krate| &krate.dependencies)
            .filter(|(name, _)| names.contains(*name))
            .map(|(_, &id)| id)
            .filter(|&id| self.crates[id].items.get().is_none())
            .collect();
        std::thread::scope(|scope| {
            scope.spawn(|| self.items(STD));
            for _ in 0..3 {
                self.read_crates(&wanted);
                wanted = wanted
                    .iter()
                    .flat_map(|&id| self.passed_on(id, names))
                    .filter(|&id| self.crates[id].items.get().is_none())
                    .collect();
            }
        });
    }

    fn read_crates(&self, wanted: &BTreeSet<CrateId>) {
        let ids: Vec<CrateId> = wanted.iter().copied().collect();
        let paths = crate::parallel_map_collect(&ids, |&id| self.files_of(id));
        let files: Vec<(CrateId, PathBuf)> = ids
            .iter()
            .zip(paths)
            .flat_map(|(&id, paths)| paths.into_iter().map(move |path| (id, path)))
            .collect();
        let read = crate::parallel_map_collect(&files, |(id, path)| self.read(*id, path));
        let mut by_crate: BTreeMap<CrateId, Vec<(PathBuf, SourceFile)>> =
            ids.iter().map(|&id| (id, Vec::new())).collect();
        for ((id, path), file) in files.into_iter().zip(read) {
            if let (Some(files), Some(file)) = (by_crate.get_mut(&id), file) {
                files.push((path, file));
            }
        }
        for (id, files) in by_crate {
            let _ = self.crates[id].items.set(self.link(id, files));
        }
    }

    /// The crates whose items a dependency passes on under one of the names.
    fn passed_on<'w>(
        &'w self,
        id: CrateId,
        names: &'w HashSet<String>,
    ) -> impl Iterator<Item = CrateId> + 'w {
        let uses = self
            .items(id)
            .modules
            .iter()
            .flat_map(|module| &module.uses);
        uses.filter(|declared| declared.is_public && !declared.other_platform)
            .filter(|declared| declared.item.is_glob() || names.contains(&declared.item.name))
            .filter_map(move |declared| {
                let first = declared.item.path.first()?;
                self.crates[id].dependencies.get(first).copied()
            })
    }

    /// The library sources of a dependency.
    fn files_of(&self, id: CrateId) -> Vec<PathBuf> {
        let Some(dir) = self.crates[id].root.as_deref().and_then(Path::parent) else {
            return Vec::new();
        };
        if self.is_outside(id) {
            return self.declared_files(id);
        }
        let mut paths = Vec::new();
        let allowed = crate::canonical_path(dir);
        // An unreadable directory leaves the files found before it.
        let _ = walk_rust_files(dir, &allowed, &mut HashSet::default(), &mut paths);
        paths.sort();
        paths
    }

    /// Whether the library of a dependency is not in the directory of its
    /// package, as with `path = "../shared/lib.rs"`.
    fn is_outside(&self, id: CrateId) -> bool {
        if self.crates[id].is_missing {
            return false;
        }
        match (&self.crates[id].root, &self.crates[id].dir) {
            (Some(root), Some(dir)) => {
                !crate::canonical_path(root).starts_with(crate::canonical_path(dir))
            }
            _ => false,
        }
    }

    /// The files that the `mod` items of a dependency name, from its root. The
    /// directory around the root may be any directory of the host, so it is not
    /// searched.
    fn declared_files(&self, id: CrateId) -> Vec<PathBuf> {
        let mut files = BTreeSet::new();
        let mut queue = module_queue(self.crates[id].root.as_deref());
        while let Some((path, dir, module_path)) = queue.pop_front() {
            if !path.is_file() || !files.insert(path.clone()) {
                continue;
            }
            if let Some(file) = self.read(id, &path) {
                let file_dir = path.parent().unwrap_or(&dir);
                let module = &file.model.module;
                queue_modules(
                    module,
                    file_dir,
                    &dir,
                    &module_path,
                    &Path::is_file,
                    &mut queue,
                );
            }
        }
        files.into_iter().collect()
    }

    /// Notes that a file of a dependency is not read. Its package counts as one
    /// that is known in part only.
    fn skip(&self, id: CrateId, path: &Path, reason: &'static str) -> SourceFile {
        let dir = self.crates[id].dir.as_deref().map(crate::canonical_path);
        let shown = dir.and_then(|dir| Some(path.strip_prefix(dir).ok()?.to_path_buf()));
        let shown = shown.or_else(|| path.file_name().map(PathBuf::from));
        let shown = shown
            .unwrap_or_default()
            .to_string_lossy()
            .replace('\\', "/");
        if let Ok(mut skipped) = self.skipped.lock() {
            skipped.insert((id, shown, reason));
        }
        SourceFile {
            is_unread: true,
            ..SourceFile::default()
        }
    }

    /// What the report says about the files of dependencies that are not read.
    pub(crate) fn skipped_files(&self) -> Vec<rusi_schema::Diagnostic> {
        let skipped = self.skipped.lock().map(|skipped| skipped.clone());
        let skipped = skipped.unwrap_or_default().into_iter();
        skipped
            .map(|(id, path, reason)| rusi_schema::Diagnostic {
                kind: "parse".to_string(),
                message: format!(
                    "{path} of the dependency {} is not read for its types: {reason}",
                    self.crates[id].name
                ),
                package_path: Some(self.crates[id].name.clone()),
                file_path: Some(path),
                position: None,
            })
            .collect()
    }

    fn read(&self, id: CrateId, path: &Path) -> Option<SourceFile> {
        let evaluator = self.crates[id].evaluator.as_ref()?;
        if std::fs::metadata(path).ok()?.len() > MAX_SOURCE_BYTES {
            return Some(self.skip(id, path, "the file is too large"));
        }
        let scanned = scan_source(&std::fs::read_to_string(path).ok()?);
        if crate::nesting::is_too_deep(&scanned.text) {
            return Some(self.skip(id, path, "the code is nested too deeply"));
        }
        let pieces = crate::parallel_map_collect_local(&scanned.pieces(), |text| {
            let file = syn::parse_file(text).ok()?;
            let conditions = Conditions::Dependency(evaluator);
            Some(read_file(&file, conditions, &Expansions::default()))
        });
        let model = pieces.into_iter().reduce(|whole, next| {
            let mut whole = whole?;
            whole.append(next?);
            Some(whole)
        });
        let model = model.flatten();
        let mut hidden = Hidden::default();
        hidden.add(None, scanned.generated);
        // A file that cannot be parsed hides everything it declares.
        if model.is_none() {
            hidden.add(None, names_in_macro(&scanned.text));
        }
        Some(SourceFile {
            model: model.unwrap_or_default(),
            functions: scanned.functions,
            hidden,
            macros: scanned.macros,
            is_unread: false,
        })
    }

    /// Follows the `mod` items of a crate from its root, which gives each file
    /// the path of its module.
    fn link(&self, id: CrateId, files: Vec<(PathBuf, SourceFile)>) -> CrateItems {
        let mut functions = HashSet::default();
        let mut hidden = Hidden::default();
        let mut macros = HashMap::default();
        let mut models: HashMap<PathBuf, FileModel> = HashMap::default();
        // Macros may declare files that are not found from outside.
        let mut has_unread = self.is_outside(id) || self.crates[id].is_missing;
        for (path, file) in files {
            has_unread |= file.is_unread;
            functions.extend(file.functions);
            hidden.append(file.hidden);
            note_macros(&mut macros, file.macros);
            models.insert(path, file.model);
        }
        let rules = MacroRules::of_files(models.values());
        let mut placed = Vec::new();
        let mut queue = module_queue(self.crates[id].root.as_deref());
        while let Some((path, dir, module_path)) = queue.pop_front() {
            let Some(mut model) = models.remove(&path) else {
                continue;
            };
            apply_macros(&mut model, &rules);
            let file_dir = path.parent().unwrap_or(&dir).to_path_buf();
            queue_modules(
                &model.module,
                &file_dir,
                &dir,
                &module_path,
                &|path| models.contains_key(path),
                &mut queue,
            );
            placed.push((module_path, model));
        }
        let mut items = CrateItems::assemble(placed);
        items.functions = functions;
        items.has_unread = has_unread;
        items.is_partial |= has_unread;
        items.hidden.append(hidden);
        note_macros(&mut items.macro_names, macros);
        items
    }

    pub(crate) fn items(&self, id: CrateId) -> &CrateItems {
        self.crates[id].items.get_or_init(|| {
            if id == STD {
                return std_model();
            }
            let paths = self.files_of(id);
            // The threads of the walk hold the syntax trees of the workspace.
            // On others, the texts read here are gone when they end.
            let read = crate::parallel_map_collect_local(&paths, |path| self.read(id, path));
            let files = paths.into_iter().zip(read);
            let files = files.filter_map(|(path, file)| Some((path, file?)));
            self.link(id, files.collect())
        })
    }

    /// The file of the workspace that a place is in.
    pub(crate) fn file_of(&self, place: Place) -> Option<&str> {
        let modules = &self.items(place.krate).modules;
        let around = std::iter::successors(Some(place.module), |&at| modules[at].parent);
        around
            .into_iter()
            .find_map(|at| modules[at].file.as_deref())
    }

    /// The names of all functions of a dependency, or `None` when some of its
    /// files are not read.
    pub(crate) fn functions(&self, id: CrateId) -> Option<HashSet<String>> {
        if let Some(items) = self.crates[id].items.get() {
            return (!items.has_unread).then(|| items.functions.clone());
        }
        if self.is_outside(id) || self.crates[id].is_missing {
            return None;
        }
        let mut functions = HashSet::default();
        for path in self.files_of(id) {
            let length = std::fs::metadata(&path).map_or(0, |metadata| metadata.len());
            if length > MAX_SOURCE_BYTES {
                return None;
            }
            // A file that is gone, or not text, has no functions.
            if let Ok(text) = std::fs::read_to_string(&path) {
                functions.extend(scan_source(&text).functions);
            }
        }
        Some(functions)
    }

    /// Whether a crate of the workspace has a macro of the name.
    pub(crate) fn has_own_macro(&self, name: &str) -> bool {
        self.workspace_crates()
            .any(|id| self.items(id).macros.contains(name))
    }

    /// Whether a macro on a type may write an `impl` block of a trait of the
    /// workspace: one of the workspace that has the trait's name or writes such a
    /// block, or one that is given the name of the trait.
    pub(crate) fn may_derive(&self, of_type: &TypeItem, name: &str) -> bool {
        if of_type
            .named_in_attributes
            .iter()
            .any(|named| named == name)
        {
            return true;
        }
        let used = of_type.derives.iter().chain(&of_type.attributes);
        let used = used.filter_map(|path| path.rsplit("::").next());
        used.clone().next().is_some()
            && self.workspace_crates().any(|id| {
                let items = self.items(id);
                let mut of_crate = used.clone().filter(|by| items.macros.contains(*by));
                of_crate.any(|by| {
                    by == name
                        || items.traits_quoted.contains(name)
                        || items.traits_quoted.contains(ANY_TRAIT)
                })
            })
    }

    /// The packages with the number of their library.
    pub(crate) fn packages(&self) -> impl Iterator<Item = (&PackageId, CrateId)> {
        let crates = self.crates.iter().enumerate();
        crates.filter_map(|(id, krate)| Some((krate.package.as_ref()?, id)))
    }

    pub(crate) fn workspace_crates(&self) -> impl Iterator<Item = CrateId> {
        (0..self.crates.len()).filter(|&id| self.crates[id].in_workspace)
    }

    /// Whether a crate depends on another one, also through others.
    pub(crate) fn reaches(&self, from: CrateId, to: CrateId) -> bool {
        let mut seen = BTreeSet::from([from]);
        let mut queue = vec![from];
        while let Some(id) = queue.pop() {
            for &next in self.crates[id].dependencies.values() {
                if next == to {
                    return true;
                }
                if seen.insert(next) {
                    queue.push(next);
                }
            }
        }
        false
    }

    pub(crate) fn is_in_workspace(&self, id: CrateId) -> bool {
        self.crates[id].in_workspace
    }

    pub(crate) fn package(&self, id: CrateId) -> Option<&PackageId> {
        self.crates[id].package.as_ref()
    }

    pub(crate) fn crate_name(&self, id: CrateId) -> &str {
        &self.crates[id].name
    }

    /// The crates that the code of a crate can name, by the name.
    pub(crate) fn dependencies(&self, id: CrateId) -> &BTreeMap<String, CrateId> {
        &self.crates[id].dependencies
    }

    pub(crate) fn entry(&self, def: Def) -> &TypeEntry {
        &self.items(def.krate).types[def.index]
    }

    pub(crate) fn place_of(&self, def: Def) -> Place {
        Place {
            krate: def.krate,
            module: self.entry(def).module,
        }
    }

    /// The shortest public path of each type of a crate, and of those it passes
    /// on from others.
    pub(crate) fn exports(&self, id: CrateId) -> &HashMap<Def, String> {
        self.crates[id].exports.get_or_init(|| {
            let names = Names::new(self);
            let mut exports = HashMap::default();
            let mut seen = HashSet::default();
            let root = Place {
                krate: id,
                module: 0,
            };
            let mut queue = VecDeque::from([(root, String::new(), 0)]);
            while let Some((place, path, depth)) = queue.pop_front() {
                if depth > MAX_EXPORT_DEPTH || !seen.insert(place) {
                    continue;
                }
                for (name, item) in names.public_items(place) {
                    let path = if path.is_empty() {
                        name
                    } else {
                        format!("{path}::{name}")
                    };
                    match item {
                        Item::Type(def) => {
                            exports.entry(def).or_insert(path);
                        }
                        Item::Module(inner) => queue.push_back((inner, path, depth + 1)),
                        _ => {}
                    }
                }
            }
            exports
        })
    }
}

/// What is read of one source file of a dependency.
#[derive(Default)]
struct SourceFile {
    model: FileModel,
    functions: HashSet<String>,
    hidden: Hidden,
    macros: HashMap<String, HashSet<String>>,
    is_unread: bool,
}

/// Adds the macros of a file to those of its crate.
fn note_macros(
    of_crate: &mut HashMap<String, HashSet<String>>,
    of_file: HashMap<String, HashSet<String>>,
) {
    for (name, names) in of_file {
        of_crate.entry(name).or_default().extend(names);
    }
}

/// The files of modules that are still to be visited: each with the directory of
/// the modules in it and its path.
type ModuleQueue = VecDeque<(PathBuf, PathBuf, Vec<String>)>;

/// The queue that starts at the root file of a crate.
fn module_queue(root: Option<&Path>) -> ModuleQueue {
    root.map(crate::canonical_path)
        .and_then(|root| Some((root.clone(), root.parent()?.to_path_buf(), Vec::new())))
        .into_iter()
        .collect()
}

/// Adds the files that the `mod` items of a module name.
fn queue_modules(
    module: &Module,
    file_dir: &Path,
    dir: &Path,
    module_path: &[String],
    is_file: &dyn Fn(&Path) -> bool,
    queue: &mut ModuleQueue,
) {
    for declared in &module.modules {
        let mut path = module_path.to_vec();
        path.push(declared.name.clone());
        let inside = dir.join(&declared.name);
        match &declared.item {
            ModuleBody::Inline(inner) => {
                queue_modules(inner, &inside, &inside, &path, is_file, queue);
            }
            ModuleBody::File(Some(written)) => {
                let file = crate::canonical_path(&file_dir.join(written));
                let below = file.parent().unwrap_or(dir).to_path_buf();
                queue.push_back((file, below, path));
            }
            ModuleBody::File(None) => {
                let flat = dir.join(format!("{}.rs", declared.name));
                let file = if is_file(&flat) {
                    flat
                } else {
                    inside.join("mod.rs")
                };
                queue.push_back((file, inside, path));
            }
        }
    }
}

fn is_library(target: &cargo_metadata::Target) -> bool {
    target.is_lib()
        || target.is_proc_macro()
        || target.kind.iter().any(|kind| {
            matches!(
                kind.to_string().as_str(),
                "rlib" | "dylib" | "cdylib" | "staticlib"
            )
        })
}

fn library_name(package: &Package) -> Option<String> {
    let target = package.targets.iter().find(|target| is_library(target))?;
    Some(target.name.replace('-', "_"))
}

/// The dependencies of a package by the name its code uses, without the names
/// that stand for several packages.
fn dependencies_of(node: Option<&cargo_metadata::Node>) -> BTreeMap<String, &PackageId> {
    let mut by_name: BTreeMap<String, BTreeSet<&PackageId>> = BTreeMap::new();
    for dependency in node.into_iter().flat_map(|node| &node.deps) {
        let is_build_only = !dependency.dep_kinds.is_empty()
            && dependency
                .dep_kinds
                .iter()
                .all(|kind| kind.kind == DependencyKind::Build);
        if !is_build_only {
            by_name
                .entry(dependency.name.clone())
                .or_default()
                .insert(&dependency.pkg);
        }
    }
    by_name
        .into_iter()
        .filter(|(_, packages)| packages.len() == 1)
        .filter_map(|(name, packages)| Some((name, packages.into_iter().next()?)))
        .collect()
}

/// The traits in scope at a place.
#[derive(Debug, Default)]
pub(crate) struct TraitScope {
    pub(crate) traits: Vec<(Def, Option<Via>)>,
    /// Whether an import that may be a trait is not found.
    pub(crate) has_unknown: bool,
    /// Whether such an import may be one of the workspace.
    pub(crate) has_unknown_own: bool,
    /// The names that come from the standard library.
    pub(crate) of_std: BTreeSet<String>,
    /// Whether all names of a module of the standard library are imported.
    pub(crate) has_std_glob: bool,
}

type LookupKey = (Place, String, Namespace);

/// A name in a module, with whether the code that asks is in the same crate.
type ImportKey = (Place, String, Namespace, bool);

/// Looks names up, and remembers the answers for one thread.
pub(crate) struct Names<'w> {
    pub(crate) world: &'w World,
    found: RefCell<HashMap<LookupKey, Rc<Vec<Found>>>>,
    scopes: RefCell<HashMap<Place, Rc<TraitScope>>>,
    imports: RefCell<HashMap<ImportKey, Vec<Found>>>,
    /// The lookup that is going on.
    lookup: RefCell<Lookup>,
    /// What the glob imports of a module stand for, in the order of its imports.
    globs: RefCell<HashMap<Place, Rc<Vec<Vec<Found>>>>>,
    open_globs: OpenGlobs,
    lineages: RefCell<HashMap<Def, Rc<Lineage>>>,
    /// The answers of [`Self::may_use_provided`].
    provided: RefCell<HashMap<(Def, String), bool>>,
    /// The traits of `impl` blocks, by the address of the block.
    traits_of: RefCell<HashMap<*const ImplEntry, Option<Def>>>,
    type_names: RefCell<HashMap<Def, Rc<BTreeSet<String>>>>,
}

/// The lookup of a name through the imports of modules.
#[derive(Default)]
struct Lookup {
    /// The names being looked up. Each one is asked for by one before it.
    trail: HashSet<ImportKey>,
    /// What was found on the way, with the outermost open module it rests on.
    partial: HashMap<ImportKey, (Vec<Found>, usize)>,
    /// The answers that hold for one pass over glob imports.
    of_pass: HashMap<ImportKey, (Vec<Found>, usize)>,
}

/// The modules whose glob imports are being resolved. The first name of a glob
/// import can come from another one, of the same module or in a circle of
/// modules. The passes over the circle start with no targets, and end when
/// one of them finds nothing new.
struct OpenGlobs {
    /// The modules from the outermost to the innermost.
    places: RefCell<Vec<Place>>,
    /// The targets as far as they are known, for the modules of the circle.
    targets: RefCell<HashMap<Place, Rc<Vec<Vec<Found>>>>>,
    /// The modules that this pass is done with, and the outermost open module
    /// each one rests on.
    done: RefCell<HashMap<Place, usize>>,
    /// The outermost open module that the current answer rests on.
    lowest: Cell<usize>,
    has_changed: Cell<bool>,
}

/// The place in [`OpenGlobs`] of an answer that rests on no open module.
const SETTLED: usize = usize::MAX;

/// How many passes are made over a circle of glob imports.
const MAX_PASSES: usize = 100;

/// A trait and its supertraits.
#[derive(Debug, Default)]
pub(crate) struct Lineage {
    /// The trait itself comes first, and each trait before its supertraits.
    pub(crate) traits: Vec<Def>,
    /// Whether one of them is not known, or gets functions from a macro.
    pub(crate) has_unknown: bool,
}

impl OpenGlobs {
    /// Notes that the current answer rests on an open module.
    fn rest_on(&self, lowest: usize) {
        self.lowest.set(self.lowest.get().min(lowest));
    }

    /// An answer, and the outermost open module that it rests on.
    fn watch<T>(&self, find: impl FnOnce() -> T) -> (T, usize) {
        let before = self.lowest.replace(SETTLED);
        let found = find();
        let lowest = self.lowest.get();
        self.rest_on(before);
        (found, lowest)
    }
}

impl<'w> Names<'w> {
    pub(crate) fn new(world: &'w World) -> Self {
        Self {
            world,
            found: RefCell::default(),
            scopes: RefCell::default(),
            imports: RefCell::default(),
            lookup: RefCell::default(),
            globs: RefCell::default(),
            open_globs: OpenGlobs {
                places: RefCell::default(),
                targets: RefCell::default(),
                done: RefCell::default(),
                lowest: Cell::new(SETTLED),
                has_changed: Cell::new(false),
            },
            lineages: RefCell::default(),
            provided: RefCell::default(),
            traits_of: RefCell::default(),
            type_names: RefCell::default(),
        }
    }

    fn module(&self, place: Place) -> &'w ModuleNames {
        &self.world.items(place.krate).modules[place.module]
    }

    /// What a path means in a module.
    pub(crate) fn resolve(
        &self,
        place: Place,
        path: &[String],
        absolute: bool,
        namespace: Namespace,
    ) -> Vec<Found> {
        let Some((first, rest)) = path.split_first() else {
            return Vec::new();
        };
        let root = Found::new(Item::Module(Place { module: 0, ..place }));
        let mut found = match first.as_str() {
            "crate" | "$crate" => vec![root.clone()],
            "self" if !rest.is_empty() => vec![Found::new(Item::Module(self.around(place)))],
            "super" => {
                let around = self.around(place);
                let parent = self
                    .module(around)
                    .parent
                    .map(|module| self.around(Place { module, ..place }));
                parent
                    .map(|place| Found::new(Item::Module(place)))
                    .into_iter()
                    .collect()
            }
            _ if absolute => self.dependency(place.krate, first).into_iter().collect(),
            _ if rest.is_empty() => return self.named(place, first, namespace).to_vec(),
            _ => self.named(place, first, Namespace::Type).to_vec(),
        };
        let mut rest = rest;
        while let Some((name, after)) = rest.split_first()
            && name == "super"
            && let [
                Found {
                    item: Item::Module(at),
                    ..
                },
            ] = found.as_slice()
        {
            let parent = self.module(*at).parent;
            let parent = parent.map(|module| self.around(Place { module, ..*at }));
            found = parent
                .map(|place| Found::new(Item::Module(place)))
                .into_iter()
                .collect();
            rest = after;
        }
        if found.is_empty() {
            // The 2015 edition writes the paths of imports from the root.
            found = self.member(&root, first, Namespace::Type, place.krate);
        }
        for (at, name) in rest.iter().enumerate() {
            let namespace = if at + 1 == rest.len() {
                namespace
            } else {
                Namespace::Type
            };
            found = found
                .iter()
                .flat_map(|item| self.path_member(item, name, namespace, place.krate))
                .collect();
        }
        dedup(found)
    }

    /// The innermost module that is no block.
    fn around(&self, mut place: Place) -> Place {
        while self.module(place).is_block {
            place.module = self.module(place).parent.unwrap_or(0);
        }
        place
    }

    /// The module that the names of a crate are in, seen from another.
    fn dependency(&self, from: CrateId, name: &str) -> Option<Found> {
        if matches!(name, "std" | "core" | "alloc") {
            return Some(Found::new(Item::Module(Place {
                krate: STD,
                module: 0,
            })));
        }
        let &krate = self.world.dependencies(from).get(name)?;
        let leaves = self.world.is_in_workspace(from) && from != krate;
        Some(Found {
            item: Item::Module(Place { krate, module: 0 }),
            via: leaves.then(|| Via {
                krate: from,
                path: name.to_string(),
            }),
        })
    }

    /// Like [`Self::member`], for a path that is written. An item that a crate
    /// of its own does not show is unknown, not missing.
    fn path_member(
        &self,
        of: &Found,
        name: &str,
        namespace: Namespace,
        from: CrateId,
    ) -> Vec<Found> {
        let found = self.member(of, name, namespace, from);
        if !found.is_empty() {
            return found;
        }
        let is_elsewhere = [Namespace::Type, Namespace::Value, Namespace::Macro]
            .into_iter()
            .filter(|&other| other != namespace)
            .any(|other| !self.member(of, name, other, from).is_empty());
        if is_elsewhere {
            return Vec::new();
        }
        let is_std_macro = namespace == Namespace::Macro && self.is_std(&of.item);
        if is_std_macro {
            return Vec::new();
        }
        vec![Found {
            item: Item::Unknown,
            via: extended(&of.via, name),
        }]
    }

    fn is_std(&self, item: &Item) -> bool {
        match item {
            Item::Module(place) => place.krate == STD,
            Item::Type(def) => def.krate == STD,
            _ => false,
        }
    }

    /// The items of a name in a module or an enum, for code of the crate
    /// `from`.
    fn member(&self, of: &Found, name: &str, namespace: Namespace, from: CrateId) -> Vec<Found> {
        let found = match &of.item {
            Item::Module(place) => {
                let own = self.declared(*place, name, namespace, from);
                if own.is_empty() {
                    self.imported(*place, name, namespace, from)
                } else {
                    own
                }
            }
            Item::Type(def) => self.variant(*def, name).into_iter().collect(),
            Item::Unknown => vec![Found::new(Item::Unknown)],
            _ => Vec::new(),
        };
        let Some(via) = extended(&of.via, name) else {
            return found;
        };
        // The path that the workspace writes stays, however the crate passes
        // the item on. A crate of the workspace has a path of its own for it.
        let is_ours = matches!(&of.item, Item::Module(place)
            if self.world.is_in_workspace(place.krate));
        dedup(
            found
                .into_iter()
                .map(|found| Found {
                    via: found.via.filter(|_| is_ours).or_else(|| Some(via.clone())),
                    ..found
                })
                .collect(),
        )
    }

    /// The variant of an enum, which `def` may be another name of.
    fn variant(&self, def: Def, name: &str) -> Option<Found> {
        let mut seen = HashSet::default();
        let mut queue = VecDeque::from([def]);
        while let Some(def) = queue.pop_front() {
            // The aliases of a crate that does not compile can form a circle.
            if !seen.insert(def) {
                continue;
            }
            match &self.world.entry(def).item.kind {
                TypeKind::Enum(variants) => {
                    let at = variants.iter().position(|(variant, _)| variant == name);
                    if let Some(at) = at {
                        return Some(Found::new(Item::Variant(def, at)));
                    }
                }
                TypeKind::Alias(TypeExpr::Path(path)) => {
                    let place = self.world.place_of(def);
                    let found = self.resolve(place, &path.segments, path.absolute, Namespace::Type);
                    queue.extend(found.iter().filter_map(|found| match found.item {
                        Item::Type(target) => Some(target),
                        _ => None,
                    }));
                }
                _ => {}
            }
        }
        None
    }

    /// The items a module declares itself.
    fn declared(
        &self,
        place: Place,
        name: &str,
        namespace: Namespace,
        from: CrateId,
    ) -> Vec<Found> {
        let module = self.module(place);
        let visible = |is_public: bool| is_public || from == place.krate;
        let mut items: Vec<(Item, bool)> = Vec::new();
        match namespace {
            Namespace::Type => {
                for entry in module.types.get(name).into_iter().flatten() {
                    if visible(entry.is_public) {
                        let def = Def {
                            krate: place.krate,
                            index: entry.item,
                        };
                        items.push((Item::Type(def), entry.other_platform));
                    }
                }
                for entry in module.children.get(name).into_iter().flatten() {
                    if visible(entry.is_public) {
                        let inner = Place {
                            module: entry.item,
                            ..place
                        };
                        items.push((Item::Module(inner), entry.other_platform));
                    }
                }
            }
            Namespace::Value => {
                for entry in module.values.get(name).into_iter().flatten() {
                    if visible(entry.is_public) {
                        let item = Item::Value(place, name.to_string());
                        items.push((item, entry.other_platform));
                    }
                }
                // The constructor of a tuple struct, or a unit struct.
                if items.is_empty() {
                    for entry in module.types.get(name).into_iter().flatten() {
                        let def = Def {
                            krate: place.krate,
                            index: entry.item,
                        };
                        if visible(entry.is_public)
                            && matches!(self.world.entry(def).item.kind, TypeKind::Struct(_))
                        {
                            items.push((Item::Type(def), entry.other_platform));
                        }
                    }
                }
            }
            Namespace::Macro => {
                if place.module == 0 && self.world.items(place.krate).macros.contains(name) {
                    items.push((Item::Macro(place.krate), false));
                }
            }
        }
        preferred(items)
    }

    /// The items the `use` items of a module bring in. Modules can import from
    /// each other in circles: what is being looked up already gives nothing
    /// new, and each module is asked once.
    fn imported(
        &self,
        place: Place,
        name: &str,
        namespace: Namespace,
        from: CrateId,
    ) -> Vec<Found> {
        let key = (place, name.to_string(), namespace, from == place.krate);
        if let Some(found) = self.imports.borrow().get(&key) {
            return found.clone();
        }
        {
            let lookup = self.lookup.borrow();
            let known = lookup.partial.get(&key);
            if let Some((found, lowest)) = known.or_else(|| lookup.of_pass.get(&key)) {
                self.open_globs.rest_on(*lowest);
                return found.clone();
            }
        }
        if !self.lookup.borrow_mut().trail.insert(key.clone()) {
            return Vec::new();
        }
        let (found, lowest) = self
            .open_globs
            .watch(|| self.imported_items(place, name, namespace, from));
        let mut lookup = self.lookup.borrow_mut();
        lookup.trail.remove(&key);
        // An answer found within a circle may lack what the start of the
        // circle finds, so it counts for this lookup only.
        if !lookup.trail.is_empty() {
            lookup.partial.insert(key, (found.clone(), lowest));
            return found;
        }
        lookup.partial.clear();
        if lowest == SETTLED {
            self.imports.borrow_mut().insert(key, found.clone());
        } else {
            lookup.of_pass.insert(key, (found.clone(), lowest));
        }
        found
    }

    /// What each glob import of a module stands for, without what is unknown.
    fn glob_targets(&self, place: Place) -> Rc<Vec<Vec<Found>>> {
        if let Some(targets) = self.globs.borrow().get(&place) {
            return Rc::clone(targets);
        }
        let open = &self.open_globs;
        let known = || {
            open.targets
                .borrow()
                .get(&place)
                .cloned()
                .unwrap_or_default()
        };
        let at = open
            .places
            .borrow()
            .iter()
            .position(|&other| other == place);
        if let Some(lowest) = at.or_else(|| open.done.borrow().get(&place).copied()) {
            open.rest_on(lowest);
            return known();
        }
        let own = open.places.borrow().len();
        open.places.borrow_mut().push(place);
        // The names on the way to this module have no part in its imports.
        let outer = self.lookup.take();
        let had_changed = open.has_changed.get();
        for pass in 1.. {
            open.has_changed.set(false);
            self.lookup.take();
            let (targets, lowest) = open.watch(|| self.find_glob_targets(place));
            if *known() != targets {
                open.has_changed.set(true);
                open.targets.borrow_mut().insert(place, Rc::new(targets));
            }
            if lowest < own {
                // A module further out makes the passes, also for those that rest
                // on this one.
                let mut done = open.done.borrow_mut();
                done.values_mut()
                    .filter(|other| **other >= own)
                    .for_each(|other| *other = lowest);
                done.insert(place, lowest);
                open.has_changed.set(open.has_changed.get() || had_changed);
                break;
            }
            let is_settled = lowest == SETTLED || !open.has_changed.get();
            // The others of the circle rest on this module.
            let circle: Vec<Place> = {
                let mut done = open.done.borrow_mut();
                let of_circle = done.iter().filter(|&(_, &lowest)| lowest >= own);
                let of_circle = of_circle.map(|(&place, _)| place).collect();
                done.retain(|_, lowest| *lowest < own);
                of_circle
            };
            if is_settled || pass == MAX_PASSES {
                let mut targets = open.targets.borrow_mut();
                let mut globs = self.globs.borrow_mut();
                globs.insert(place, targets.remove(&place).unwrap_or_default());
                for other in circle {
                    globs.insert(other, targets.remove(&other).unwrap_or_default());
                }
                open.has_changed.set(had_changed);
                break;
            }
        }
        self.lookup.replace(outer);
        open.places.borrow_mut().pop();
        self.globs
            .borrow()
            .get(&place)
            .cloned()
            .unwrap_or_else(known)
    }

    fn find_glob_targets(&self, place: Place) -> Vec<Vec<Found>> {
        let uses = self.module(place).uses.iter();
        uses.filter(|declared| declared.item.is_glob())
            .map(|declared| {
                let mut targets = self.import(place, &declared.item, Namespace::Type);
                targets.retain(|target| !matches!(target.item, Item::Unknown));
                targets
            })
            .collect()
    }

    fn imported_items(
        &self,
        place: Place,
        name: &str,
        namespace: Namespace,
        from: CrateId,
    ) -> Vec<Found> {
        let uses = &self.module(place).uses;
        let visible: Vec<&Declared<UseItem>> = uses
            .iter()
            .filter(|declared| declared.is_public || from == place.krate)
            .collect();
        for other_platform in [false, true] {
            let mut found = Vec::new();
            for declared in &visible {
                let import = &declared.item;
                if import.name == name && declared.other_platform == other_platform {
                    found.extend(self.import(place, import, namespace));
                }
            }
            if !found.is_empty() {
                return dedup(found);
            }
        }
        let globs: Vec<_> = uses
            .iter()
            .filter(|declared| declared.item.is_glob())
            .collect();
        if globs.is_empty() {
            return Vec::new();
        }
        let targets = self.glob_targets(place);
        for other_platform in [false, true] {
            let mut found = Vec::new();
            for (declared, targets) in globs.iter().zip(targets.iter()) {
                if declared.other_platform != other_platform
                    || !(declared.is_public || from == place.krate)
                {
                    continue;
                }
                for target in targets {
                    found.extend(self.member(target, name, namespace, place.krate));
                }
            }
            if !found.is_empty() {
                return dedup(found);
            }
        }
        Vec::new()
    }

    /// What an import stands for.
    fn import(&self, place: Place, import: &UseItem, namespace: Namespace) -> Vec<Found> {
        // `use time::time;` starts with the crate, not with itself.
        let found = self.resolve(place, &import.path, import.absolute, namespace);
        if !found.is_empty() || import.path.is_empty() {
            return found;
        }
        let first = &import.path[0];
        let Some(root) = self.dependency(place.krate, first) else {
            return found;
        };
        import.path[1..]
            .iter()
            .enumerate()
            .fold(vec![root], |found, (at, name)| {
                let is_last = at + 2 == import.path.len();
                let namespace = if is_last { namespace } else { Namespace::Type };
                found
                    .iter()
                    .flat_map(|item| self.path_member(item, name, namespace, place.krate))
                    .collect()
            })
    }

    /// What a single name means in a module.
    pub(crate) fn named(&self, place: Place, name: &str, namespace: Namespace) -> Rc<Vec<Found>> {
        let key = (place, name.to_string(), namespace);
        if let Some(found) = self.found.borrow().get(&key) {
            return Rc::clone(found);
        }
        let (found, lowest) = self
            .open_globs
            .watch(|| self.search(place, name, namespace));
        let found = Rc::new(found);
        // Inside of a cycle an answer can be incomplete.
        if self.lookup.borrow().trail.is_empty() && lowest == SETTLED {
            self.found.borrow_mut().insert(key, Rc::clone(&found));
        }
        found
    }

    fn search(&self, place: Place, name: &str, namespace: Namespace) -> Vec<Found> {
        let mut at = place;
        loop {
            let own = self.declared(at, name, namespace, at.krate);
            if !own.is_empty() {
                return own;
            }
            let imported = self.imported(at, name, namespace, at.krate);
            if !imported.is_empty() {
                return imported;
            }
            let module = self.module(at);
            match module.parent {
                Some(parent) if module.is_block => at.module = parent,
                _ => break,
            }
        }
        if namespace == Namespace::Type
            && let Some(found) = self.dependency(place.krate, name)
        {
            return vec![found];
        }
        if namespace == Namespace::Macro {
            for (krate, names) in &self.world.items(place.krate).macro_uses {
                let named = names.is_empty() || names.iter().any(|given| given == name);
                if named && let Some(root) = self.dependency(place.krate, krate) {
                    let found = self.member(&root, name, namespace, place.krate);
                    if !found.is_empty() {
                        return found;
                    }
                }
            }
        }
        let prelude = Place {
            krate: STD,
            module: self
                .world
                .items(STD)
                .find_module(&["prelude".to_string()])
                .unwrap_or(0),
        };
        self.member(
            &Found::new(Item::Module(prelude)),
            name,
            namespace,
            place.krate,
        )
    }

    /// Whether an import that is no glob brings the name into a place.
    pub(crate) fn is_imported_by_name(&self, mut place: Place, name: &str) -> bool {
        loop {
            let module = self.module(place);
            if module
                .uses
                .iter()
                .any(|declared| declared.item.name == name)
            {
                return true;
            }
            match module.parent {
                Some(parent) if module.is_block => place.module = parent,
                _ => return false,
            }
        }
    }

    /// The function or the constants of a name that is a value.
    pub(crate) fn values(&self, place: Place, name: &str) -> &'w [Declared<ValueItem>] {
        self.module(place)
            .values
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// The one function of the name, when it is one.
    pub(crate) fn function(&self, place: Place, name: &str) -> Option<&'w FunctionItem> {
        let values = self.values(place, name);
        values
            .iter()
            .find(|declared| !declared.other_platform)
            .or(values.first())
            .and_then(|declared| match &declared.item {
                ValueItem::Function(function) => Some(function),
                ValueItem::Constant(_) => None,
            })
    }

    /// The public items of a module, in the order of their names.
    fn public_items(&self, place: Place) -> Vec<(String, Item)> {
        let mut names: BTreeSet<String> = BTreeSet::new();
        let mut seen = HashSet::default();
        self.collect_names(place, &mut names, &mut seen);
        let of = Found::new(Item::Module(place));
        names
            .into_iter()
            .flat_map(|name| {
                // No crate has this number, so only public items are seen.
                let found = self.member(&of, &name, Namespace::Type, CrateId::MAX);
                found
                    .into_iter()
                    .map(move |found| (name.clone(), found.item))
            })
            .collect()
    }

    /// The names of the public types and modules of a module.
    fn collect_names(&self, place: Place, names: &mut BTreeSet<String>, seen: &mut HashSet<Place>) {
        if !seen.insert(place) {
            return;
        }
        let module = self.module(place);
        for (name, entries) in module.types.iter().chain(&module.children) {
            if entries.iter().any(|entry| entry.is_public) {
                names.insert(name.clone());
            }
        }
        for declared in module.uses.iter().filter(|declared| declared.is_public) {
            if !declared.item.is_glob() {
                names.insert(declared.item.name.clone());
                continue;
            }
            for target in self.import(place, &declared.item, Namespace::Type) {
                if let Item::Module(target) = target.item {
                    self.collect_names(target, names, seen);
                }
            }
        }
    }

    /// The traits in scope at a place, without those of the prelude.
    pub(crate) fn traits(&self, place: Place) -> Rc<TraitScope> {
        if let Some(scope) = self.scopes.borrow().get(&place) {
            return Rc::clone(scope);
        }
        let mut scope = TraitScope::default();
        let mut at = place;
        loop {
            let mut seen = HashSet::default();
            self.collect_traits(at, None, at.krate, &mut scope, &mut seen);
            let module = self.module(at);
            match module.parent {
                Some(parent) if module.is_block => at.module = parent,
                _ => break,
            }
        }
        let mut known = HashSet::default();
        scope.traits.retain(|(def, _)| known.insert(*def));
        let scope = Rc::new(scope);
        self.scopes.borrow_mut().insert(place, Rc::clone(&scope));
        scope
    }

    fn collect_traits(
        &self,
        place: Place,
        via: Option<&Via>,
        from: CrateId,
        scope: &mut TraitScope,
        seen: &mut HashSet<Place>,
    ) {
        if !seen.insert(place) {
            return;
        }
        let module = self.module(place);
        let mut own: Vec<(&String, usize)> = module
            .types
            .iter()
            .flat_map(|(name, entries)| entries.iter().map(move |entry| (name, entry)))
            .filter(|(_, entry)| entry.is_public || from == place.krate)
            .map(|(name, entry)| (name, entry.item))
            .collect();
        own.sort_unstable();
        for (name, index) in own {
            let def = Def {
                krate: place.krate,
                index,
            };
            if self.is_trait(def) {
                let via = via.cloned();
                scope.traits.push((def, extended(&via, name)));
            }
        }
        for declared in &module.uses {
            if !declared.is_public && from != place.krate {
                continue;
            }
            let import = &declared.item;
            let is_std = import
                .path
                .first()
                .is_some_and(|first| matches!(first.as_str(), "std" | "core" | "alloc"));
            if is_std {
                scope.has_std_glob |= import.is_glob();
                scope.of_std.extend(import.path.last().cloned());
            }
            for found in self.import(place, import, Namespace::Type) {
                let is_foreign = found.via.as_ref().is_some_and(|via| self.is_foreign(via));
                let found_via = match via {
                    Some(_) if import.is_glob() => via.cloned(),
                    Some(_) => extended(&via.cloned(), &import.name),
                    None => found.via,
                };
                match found.item {
                    Item::Type(def) if !import.is_glob() => {
                        if def.krate == STD {
                            scope.of_std.insert(self.world.entry(def).name.clone());
                        }
                        if self.is_trait(def) {
                            scope.traits.push((def, found_via));
                        }
                    }
                    Item::Module(target) if import.is_glob() => {
                        self.collect_traits(target, found_via.as_ref(), place.krate, scope, seen);
                    }
                    // What the standard library's model leaves out is not
                    // needed: the names of its methods are known.
                    Item::Unknown => {
                        let last = import.path.last();
                        let is_unknown = !is_std
                            && !module.types_used.contains(&import.name)
                            && (import.is_glob() || last.is_some_and(|name| may_be_trait(name)));
                        scope.has_unknown |= is_unknown;
                        scope.has_unknown_own |= is_unknown && !is_foreign;
                    }
                    _ => {}
                }
            }
        }
    }

    /// Whether a path leads into a crate that is not one of the workspace.
    fn is_foreign(&self, via: &Via) -> bool {
        let name = via.path.split("::").next().unwrap_or_default();
        let krate = self.world.dependencies(via.krate).get(name);
        krate.is_some_and(|&krate| !self.world.is_in_workspace(krate))
    }

    /// Whether a macro that a crate invokes may write a trait with a function of
    /// the name.
    pub(crate) fn may_write_trait(&self, krate: CrateId, name: &str) -> bool {
        let items = self.world.items(krate);
        let mut macros = items.hidden.macros_with("trait");
        items.hidden.has_both("trait", name)
            || macros.any(|by| self.may_write(items.importer_of(krate, by), by, name))
    }

    /// Whether a type that has a trait of the workspace may use the body that
    /// the trait provides for a function. It may not when each `impl` block of
    /// the trait writes the function.
    pub(crate) fn may_use_provided(&self, of: Def, name: &str) -> bool {
        let key = (of, name.to_string());
        if let Some(&known) = self.provided.borrow().get(&key) {
            return known;
        }
        let named = self.names_of(of);
        let mut has_any = false;
        let mut has_all = true;
        for krate in self.world.workspace_crates() {
            for entry in &self.world.items(krate).impls {
                let last = entry.item.of_trait.as_ref();
                let last = last.and_then(|path| path.segments.last());
                if last.is_some_and(|last| named.contains(last))
                    && self.trait_of(krate, entry) == Some(of)
                {
                    has_any = true;
                    has_all &= entry.item.functions.contains_key(name);
                }
            }
        }
        // What a macro writes is not seen, so it may leave the function out.
        let trait_name = &self.world.entry(of).name;
        let may_use = !has_any
            || !has_all
            || self.world.has_own_macro(trait_name)
            || self.world.workspace_crates().any(|krate| {
                let mut types = self.world.items(krate).types.iter();
                types.any(|entry| self.world.may_derive(&entry.item, trait_name))
            });
        self.provided.borrow_mut().insert(key, may_use);
        may_use
    }

    /// The trait of an `impl` block, whatever name the block has for it.
    pub(crate) fn trait_of(&self, krate: CrateId, entry: &'w ImplEntry) -> Option<Def> {
        let key = std::ptr::from_ref(entry);
        if let Some(found) = self.traits_of.borrow().get(&key) {
            return *found;
        }
        let path = entry.item.of_trait.as_ref()?;
        let place = Place {
            krate,
            module: entry.module,
        };
        let found = self.trait_at(place, path);
        self.traits_of.borrow_mut().insert(key, found);
        found
    }

    /// The trait that a path names.
    pub(crate) fn trait_at(&self, place: Place, path: &PathExpr) -> Option<Def> {
        let found = self.resolve(place, &path.segments, path.absolute, Namespace::Type);
        match found.as_slice() {
            [
                Found {
                    item: Item::Type(def),
                    ..
                },
            ] if self.is_trait(*def) => Some(*def),
            _ => None,
        }
    }

    /// The last names that an `impl` block can have for a type: its own and
    /// those of its aliases, in its crate and in the workspace. The name `_`
    /// stands for a block whose type has no name.
    pub(crate) fn names_of(&self, def: Def) -> Rc<BTreeSet<String>> {
        if let Some(names) = self.type_names.borrow().get(&def) {
            return Rc::clone(names);
        }
        let mut names = BTreeSet::from(["_".to_string()]);
        let mut queue = vec![self.world.entry(def).name.clone()];
        while let Some(name) = queue.pop() {
            if !names.contains(&name) {
                let crates = std::iter::once(def.krate).chain(self.world.workspace_crates());
                for krate in crates {
                    let aliases = self.world.items(krate).aliases_of.get(&name);
                    queue.extend(aliases.into_iter().flatten().cloned());
                }
                names.insert(name);
            }
        }
        let names = Rc::new(names);
        self.type_names.borrow_mut().insert(def, Rc::clone(&names));
        names
    }

    /// Whether a derive or an attribute that is not one of the standard library
    /// is on a type. `of_functions` leaves out those that only implement traits.
    pub(crate) fn has_macros(&self, def: Def, of_functions: bool) -> bool {
        let item = &self.world.entry(def).item;
        let place = self.world.place_of(def);
        item.derives.iter().any(|name| {
            let name = name.as_str();
            !STD_DERIVES.contains(&name) && !(of_functions && TRAIT_DERIVES.contains(&name))
        }) || item.attributes.iter().any(|name| {
            name.contains("::") || !self.named(place, name, Namespace::Macro).is_empty()
        })
    }

    /// Whether a macro of the type's crate may give it a function, or a trait, of
    /// the name.
    pub(crate) fn may_be_written(&self, def: Def, name: &str) -> bool {
        let place = self.world.place_of(def);
        let by_macro = self.world.entry(def).item.by_macro.as_ref();
        by_macro.is_some_and(|by| self.may_write(place, by, name))
            || self.may_be_written_in(def.krate, def, name)
    }

    /// Whether a macro that a crate invokes may give a type a function, or a
    /// trait, of the name.
    pub(crate) fn may_be_written_in(&self, krate: CrateId, def: Def, name: &str) -> bool {
        let items = self.world.items(krate);
        if items.is_partial {
            return true;
        }
        self.names_of(def).iter().any(|of| {
            of != "_"
                && (items.hidden.has_both(of, name)
                    || items
                        .hidden
                        .macros_with(of)
                        .any(|by| self.may_write(items.importer_of(krate, by), by, name)))
        })
    }

    /// Whether a macro may write the name that code at a place invokes.
    pub(crate) fn may_write(&self, place: Place, by: &str, name: &str) -> bool {
        let own = self.world.items(place.krate);
        let path: Vec<String> = by.split("::").map(str::to_string).collect();
        let by = path.last().map_or(by, String::as_str);
        let is_own = matches!(path.as_slice(), [_]) || path[0] == "crate" || path[0] == "$crate";
        let krate = if is_own && own.macro_names.contains_key(by) {
            place.krate
        } else {
            match self
                .resolve(place, &path, false, Namespace::Macro)
                .as_slice()
            {
                [
                    Found {
                        item: Item::Macro(krate),
                        ..
                    },
                ] => *krate,
                _ => return !STD_MACROS.contains(&by),
            }
        };
        let macros = &self.world.items(krate).macro_names;
        let mut seen = BTreeSet::from([by]);
        let mut queue = vec![by];
        while let Some(by) = queue.pop() {
            let Some(names) = macros.get(by) else {
                if STD_MACROS.contains(&by) {
                    continue;
                }
                return true;
            };
            if names.contains(name) || (name != GIVEN_PATTERN && names.contains(COMPUTED_NAME)) {
                return true;
            }
            for invoked in names.iter().filter_map(|name| name.strip_suffix('!')) {
                if seen.insert(invoked) {
                    queue.push(invoked);
                }
            }
        }
        false
    }

    /// Whether a place is in a module or in one of the modules inside of it.
    pub(crate) fn is_inside(&self, mut place: Place, of: Place) -> bool {
        loop {
            if place == of {
                return true;
            }
            match self.module(place).parent {
                Some(parent) => place.module = parent,
                None => return false,
            }
        }
    }

    /// A trait with all of its supertraits. Traits can share a supertrait, so
    /// each is visited once.
    pub(crate) fn lineage(&self, def: Def) -> Rc<Lineage> {
        if let Some(lineage) = self.lineages.borrow().get(&def) {
            return Rc::clone(lineage);
        }
        let mut lineage = Lineage::default();
        let mut seen = HashSet::from_iter([def]);
        let mut queue = vec![def];
        while let Some(def) = queue.pop() {
            let TypeKind::Trait(item) = &self.world.entry(def).item.kind else {
                lineage.has_unknown = true;
                continue;
            };
            lineage.traits.push(def);
            lineage.has_unknown |= item.has_macro;
            let place = self.world.place_of(def);
            for path in item.supertraits.iter().rev() {
                let found = self.resolve(place, &path.segments, path.absolute, Namespace::Type);
                let [
                    Found {
                        item: Item::Type(def),
                        ..
                    },
                ] = found.as_slice()
                else {
                    lineage.has_unknown = true;
                    continue;
                };
                if seen.insert(*def) {
                    queue.push(*def);
                }
            }
        }
        let lineage = Rc::new(lineage);
        self.lineages.borrow_mut().insert(def, Rc::clone(&lineage));
        lineage
    }

    pub(crate) fn is_trait(&self, def: Def) -> bool {
        matches!(self.world.entry(def).item.kind, TypeKind::Trait(_))
    }
}

/// Whether a name looks like that of a type, and not of a constant.
fn may_be_trait(name: &str) -> bool {
    name.starts_with(char::is_uppercase) && (name.len() == 1 || name.contains(char::is_lowercase))
}

fn extended(via: &Option<Via>, name: &str) -> Option<Via> {
    via.as_ref().map(|via| Via {
        krate: via.krate,
        path: format!("{}::{name}", via.path),
    })
}

/// The items of the reference platform, or those of the others when it has
/// none.
fn preferred(items: Vec<(Item, bool)>) -> Vec<Found> {
    let has_own = items.iter().any(|(_, other_platform)| !other_platform);
    items
        .into_iter()
        .filter(|(_, other_platform)| !has_own || !other_platform)
        .map(|(item, _)| Found::new(item))
        .collect()
}

fn dedup(mut found: Vec<Found>) -> Vec<Found> {
    let mut seen: Vec<Item> = Vec::new();
    found.retain(|found| {
        let is_new = !seen.contains(&found.item);
        if is_new {
            seen.push(found.item.clone());
        }
        is_new
    });
    found
}
