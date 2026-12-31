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

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;

use cargo_metadata::{DependencyKind, Metadata, Package, PackageId};

use crate::cfg::{CfgEvaluator, CfgOptions};
use crate::item_model::{
    Conditions, Declared, Expansions, FileModel, FunctionItem, ImplItem, MacroRules, Module,
    ModuleBody, TypeExpr, TypeItem, TypeKind, UseItem, ValueItem, apply_macros, read_file,
};
use crate::source_scan::scan_source;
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
}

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
    /// The names of the aliases of a type.
    aliases_of: HashMap<String, Vec<String>>,
    macros: BTreeSet<String>,
    macro_uses: Vec<(String, Vec<String>)>,
    /// Names that a macro may give to a function.
    pub(crate) hidden: HashSet<String>,
    /// The names of all functions.
    functions: HashSet<String>,
}

/// The name under which the `impl` blocks of a type are kept.
pub(crate) fn impl_key(ty: &TypeExpr, params: &[(String, Option<TypeExpr>)]) -> String {
    match ty {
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
        TypeExpr::Unknown => "_".to_string(),
    }
}

impl CrateItems {
    /// Puts the files of a crate together. Each comes with the path of its
    /// module.
    pub(crate) fn assemble(files: Vec<(Vec<String>, FileModel)>) -> Self {
        let mut items = Self::default();
        items.module_at(&[]);
        let rules = MacroRules::of_files(files.iter().map(|(_, file)| file));
        for (path, mut file) in files {
            apply_macros(&mut file, &rules);
            items.hidden.extend(file.hidden);
            let at = items.module_at(&path);
            items.add_module(at, file.module, false);
        }
        for (index, entry) in items.impls.iter().enumerate() {
            let key = entry
                .item
                .self_type
                .as_ref()
                .map(|ty| impl_key(ty, &entry.item.generics.params))
                .unwrap_or_default();
            items.impls_of.entry(key).or_default().push(index);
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
        items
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

    /// The `impl` blocks that may be for a type, by its name.
    pub(crate) fn impls_of<'c>(&'c self, name: &str) -> impl Iterator<Item = &'c ImplEntry> {
        let aliases = self.aliases_of.get(name).into_iter().flatten();
        let mut keys: Vec<&str> = aliases.map(String::as_str).collect();
        keys.push(name);
        keys.sort_unstable();
        keys.dedup();
        keys.into_iter()
            .filter_map(|key| self.impls_of.get(key))
            .flatten()
            .map(|&index| &self.impls[index])
            .collect::<Vec<_>>()
            .into_iter()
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
            crates.push(Crate {
                name,
                package: Some(package.id.clone()),
                in_workspace: metadata.workspace_members.contains(&package.id),
                root: package
                    .targets
                    .iter()
                    .find(|target| is_library(target))
                    .map(|target| target.src_path.as_std_path().to_path_buf()),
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
        Self { crates }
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
        let mut paths = Vec::new();
        let allowed = crate::canonical_path(dir);
        // An unreadable directory leaves the files found before it.
        let _ = walk_rust_files(dir, &allowed, &mut HashSet::default(), &mut paths);
        paths.retain(|path| {
            std::fs::metadata(path).is_ok_and(|metadata| metadata.len() <= MAX_SOURCE_BYTES)
        });
        paths.sort();
        paths
    }

    fn read(&self, id: CrateId, path: &Path) -> Option<SourceFile> {
        let evaluator = self.crates[id].evaluator.as_ref()?;
        let scanned = scan_source(&std::fs::read_to_string(path).ok()?);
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
        let mut hidden = scanned.generated;
        // A file that cannot be parsed hides everything it declares.
        if model.is_none() {
            hidden.extend(scanned.functions.iter().cloned());
        }
        Some(SourceFile {
            model: model.unwrap_or_default(),
            functions: scanned.functions,
            hidden,
        })
    }

    /// Follows the `mod` items of a crate from its root, which gives each file
    /// the path of its module.
    fn link(&self, id: CrateId, files: Vec<(PathBuf, SourceFile)>) -> CrateItems {
        let mut functions = HashSet::default();
        let mut hidden = HashSet::default();
        let mut models: HashMap<PathBuf, FileModel> = HashMap::default();
        for (path, file) in files {
            functions.extend(file.functions);
            hidden.extend(file.hidden);
            models.insert(path, file.model);
        }
        let rules = MacroRules::of_files(models.values());
        let mut placed = Vec::new();
        let root = self.crates[id].root.as_deref().map(crate::canonical_path);
        let mut queue: VecDeque<(PathBuf, PathBuf, Vec<String>)> = root
            .and_then(|root| Some((root.clone(), root.parent()?.to_path_buf(), Vec::new())))
            .into_iter()
            .collect();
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
                &models,
                &mut queue,
            );
            placed.push((module_path, model));
        }
        let mut items = CrateItems::assemble(placed);
        items.functions = functions;
        items.hidden.extend(hidden);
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

    /// The names of all functions of a dependency.
    pub(crate) fn functions(&self, id: CrateId) -> HashSet<String> {
        if let Some(items) = self.crates[id].items.get() {
            return items.functions.clone();
        }
        let texts = self.files_of(id).into_iter();
        texts
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .flat_map(|text| scan_source(&text).functions)
            .collect()
    }

    /// Whether a crate of the workspace has a macro of the name.
    pub(crate) fn has_own_macro(&self, name: &str) -> bool {
        self.workspace_crates()
            .any(|id| self.items(id).macros.contains(name))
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
struct SourceFile {
    model: FileModel,
    functions: HashSet<String>,
    hidden: HashSet<String>,
}

/// Adds the files that the `mod` items of a module name.
fn queue_modules(
    module: &Module,
    file_dir: &Path,
    dir: &Path,
    module_path: &[String],
    models: &HashMap<PathBuf, FileModel>,
    queue: &mut VecDeque<(PathBuf, PathBuf, Vec<String>)>,
) {
    for declared in &module.modules {
        let mut path = module_path.to_vec();
        path.push(declared.name.clone());
        let inside = dir.join(&declared.name);
        match &declared.item {
            ModuleBody::Inline(inner) => {
                queue_modules(inner, &inside, &inside, &path, models, queue);
            }
            ModuleBody::File(Some(written)) => {
                let file = crate::canonical_path(&file_dir.join(written));
                let below = file.parent().unwrap_or(dir).to_path_buf();
                queue.push_back((file, below, path));
            }
            ModuleBody::File(None) => {
                let flat = dir.join(format!("{}.rs", declared.name));
                let file = if models.contains_key(&flat) {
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
    /// Whether an import that may be a trait is not understood.
    pub(crate) has_unknown: bool,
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
    /// What the lookup that is going on has found on its way.
    partial: RefCell<HashMap<ImportKey, Vec<Found>>>,
    /// The names being looked up, the outermost first.
    trail: RefCell<Vec<ImportKey>>,
}

impl<'w> Names<'w> {
    pub(crate) fn new(world: &'w World) -> Self {
        Self {
            world,
            found: RefCell::default(),
            scopes: RefCell::default(),
            imports: RefCell::default(),
            partial: RefCell::default(),
            trail: RefCell::default(),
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

    fn variant(&self, def: Def, name: &str) -> Option<Found> {
        let entry = self.world.entry(def);
        match &entry.item.kind {
            TypeKind::Enum(variants) => variants
                .iter()
                .position(|(variant, _)| variant == name)
                .map(|at| Found::new(Item::Variant(def, at))),
            TypeKind::Alias(TypeExpr::Path(path)) => {
                let place = self.world.place_of(def);
                let target = self.resolve(place, &path.segments, path.absolute, Namespace::Type);
                target.iter().find_map(|found| match found.item {
                    Item::Type(target) if target != def => self.variant(target, name),
                    _ => None,
                })
            }
            _ => None,
        }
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
        for known in [&self.imports, &self.partial] {
            if let Some(found) = known.borrow().get(&key) {
                return found.clone();
            }
        }
        if self.trail.borrow().contains(&key) {
            return Vec::new();
        }
        self.trail.borrow_mut().push(key);
        let found = self.imported_items(place, name, namespace, from);
        let key = self.trail.borrow_mut().pop();
        // An answer found within a circle may lack what the start of the
        // circle finds, so it counts for this lookup only.
        let is_outermost = self.trail.borrow().is_empty();
        if is_outermost {
            self.partial.borrow_mut().clear();
        }
        if let Some(key) = key {
            let known = if is_outermost {
                &self.imports
            } else {
                &self.partial
            };
            known.borrow_mut().insert(key, found.clone());
        }
        found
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
        for other_platform in [false, true] {
            let mut found = Vec::new();
            for declared in &visible {
                let import = &declared.item;
                if !import.is_glob() || declared.other_platform != other_platform {
                    continue;
                }
                for target in self.import(place, import, Namespace::Type) {
                    if !matches!(target.item, Item::Unknown) {
                        found.extend(self.member(&target, name, namespace, place.krate));
                    }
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
        let found = Rc::new(self.search(place, name, namespace));
        // Inside of a cycle an answer can be incomplete.
        if self.trail.borrow().is_empty() {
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
                        scope.has_unknown |= !is_std
                            && (import.is_glob() || last.is_some_and(|name| may_be_trait(name)));
                    }
                    _ => {}
                }
            }
        }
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
