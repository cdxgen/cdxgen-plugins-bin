//! The traits and types a dependency declares or passes on, read from its
//! sources.
//!
//! `use sha2::Digest;` imports a trait that `sha2` takes from `digest`. To know
//! which methods the import brings into scope, the declaration has to be found
//! through the `pub use` items on the way. The search goes by name: a crate
//! that declares two traits of one name, or a type of that name too, gives no
//! answer, and neither does an item that a macro writes.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use cargo_metadata::{DependencyKind, Metadata, PackageId};

use crate::import_resolution::{UseRecord, collect_use_records};
use crate::{HashMap, HashSet, walk_rust_files};

/// The largest source file of a dependency that is read.
const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;

/// How many `pub use` items a search follows one after the other.
const MAX_REEXPORTS: usize = 6;

/// A public trait and the functions it declares.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct TraitDeclaration {
    pub(crate) package: String,
    pub(crate) name: String,
    /// The functions with a `self`.
    pub(crate) methods: BTreeSet<String>,
    /// The functions without one.
    pub(crate) functions: BTreeSet<String>,
    /// The functions without a `self` that return `Self`.
    pub(crate) constructors: BTreeSet<String>,
}

/// What is needed of one source file of a dependency.
#[derive(Default)]
struct FileItems {
    /// The public traits with the path of the module they are in.
    traits: Vec<(Vec<String>, Arc<TraitDeclaration>)>,
    /// The names of the public types.
    types: BTreeSet<String>,
    /// The `pub use` items.
    reexports: Vec<UseRecord>,
}

/// A source file with the path of its module.
pub(crate) struct SourceFile {
    module: Vec<String>,
    pub(crate) text: String,
}

/// The library sources of a package.
pub(crate) struct PackageSource {
    pub(crate) files: Vec<SourceFile>,
}

impl PackageSource {
    /// Reads the sources of a package's library. A file that cannot be read
    /// answers nothing.
    pub(crate) fn read(metadata: &Metadata, package: &PackageId) -> Self {
        let root = metadata
            .packages
            .iter()
            .find(|candidate| candidate.id == *package)
            .and_then(|package| package.targets.iter().find(|target| target.is_lib()))
            .map(|target| target.src_path.as_std_path().to_path_buf());
        let Some((root, dir)) = root
            .as_deref()
            .and_then(|root| Some((root, root.parent()?)))
        else {
            return Self { files: Vec::new() };
        };
        let mut paths: Vec<PathBuf> = Vec::new();
        let allowed = crate::canonical_path(dir);
        // An unreadable directory leaves the files found before it.
        let _ = walk_rust_files(dir, &allowed, &mut HashSet::default(), &mut paths);
        paths.sort();
        let root = crate::canonical_path(root);
        let files = paths
            .iter()
            .filter(|path| {
                std::fs::metadata(path).is_ok_and(|metadata| metadata.len() <= MAX_SOURCE_BYTES)
            })
            .filter_map(|path| {
                Some(SourceFile {
                    module: module_of(path, &allowed, &root),
                    text: std::fs::read_to_string(path).ok()?,
                })
            })
            .collect();
        Self { files }
    }

    /// Whether any function of the name is written in the sources.
    pub(crate) fn has_function(&self, name: &str) -> bool {
        self.files
            .iter()
            .any(|file| has_item(&file.text, "fn ", name))
    }
}

/// The `pub use` items written in a text, without the modules they are in.
/// Parsing them alone is much faster than parsing the file.
fn reexports_of(text: &str) -> Vec<UseRecord> {
    let mut records = Vec::new();
    for (at, _) in text.match_indices("pub use ") {
        let line = text[..at].rsplit('\n').next().unwrap_or_default();
        let item = text[at..].split_inclusive(';').next().unwrap_or_default();
        if !line.contains("//")
            && let Ok(item) = syn::parse_str::<syn::ItemUse>(item)
        {
            collect_use_records(&item, &[], &mut records);
        }
    }
    records
}

/// The module path a file has by its place below the crate root.
fn module_of(path: &Path, dir: &Path, root: &Path) -> Vec<String> {
    if path == root {
        return Vec::new();
    }
    let mut module: Vec<String> = path
        .strip_prefix(dir)
        .unwrap_or(path)
        .with_extension("")
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    if module.last().is_some_and(|last| last == "mod") {
        module.pop();
    }
    module
}

/// Whether `keyword name` is in the text as whole words.
fn has_item(text: &str, keyword: &str, name: &str) -> bool {
    let is_word = |ch: char| ch.is_alphanumeric() || ch == '_';
    text.match_indices(name).any(|(at, _)| {
        text[..at].ends_with(keyword) && !text[at + name.len()..].starts_with(is_word)
    })
}

/// One dependency while it is searched.
struct LoadedPackage {
    source: PackageSource,
    items: Vec<OnceCell<Rc<FileItems>>>,
    /// The `pub use` items of each file.
    reexports: Vec<OnceCell<Vec<UseRecord>>>,
    /// The dependencies by the name the package's code uses.
    dependencies: BTreeMap<String, PackageId>,
}

/// What a public name of a package stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Origin {
    Trait(Arc<TraitDeclaration>),
    /// A type, with the package that declares it and its name there.
    Type(PackageId, String),
}

/// Finds the traits and types behind the imports of the analyzed code.
pub(crate) struct DependencyTraits<'m> {
    metadata: &'m Metadata,
    packages: HashMap<PackageId, Rc<LoadedPackage>>,
    origins: HashMap<(PackageId, String), Option<Origin>>,
}

impl<'m> DependencyTraits<'m> {
    pub(crate) fn new(
        metadata: &'m Metadata,
        sources: impl IntoIterator<Item = (PackageId, PackageSource)>,
    ) -> Self {
        let mut traits = Self {
            metadata,
            packages: HashMap::default(),
            origins: HashMap::default(),
        };
        for (package, source) in sources {
            traits.insert(package, source);
        }
        traits
    }

    fn insert(&mut self, package: PackageId, source: PackageSource) -> Rc<LoadedPackage> {
        let loaded = Rc::new(LoadedPackage {
            items: source.files.iter().map(|_| OnceCell::new()).collect(),
            reexports: source.files.iter().map(|_| OnceCell::new()).collect(),
            dependencies: dependencies_of(self.metadata, &package),
            source,
        });
        self.packages.insert(package, Rc::clone(&loaded));
        loaded
    }

    fn load(&mut self, package: &PackageId) -> Rc<LoadedPackage> {
        if let Some(loaded) = self.packages.get(package) {
            return Rc::clone(loaded);
        }
        let source = PackageSource::read(self.metadata, package);
        self.insert(package.clone(), source)
    }

    /// The trait that `name` stands for in a package's public names.
    pub(crate) fn find(
        &mut self,
        package: &PackageId,
        name: &str,
    ) -> Option<Arc<TraitDeclaration>> {
        match self.origin(package, name, MAX_REEXPORTS)? {
            Origin::Trait(declaration) => Some(declaration),
            Origin::Type(..) => None,
        }
    }

    /// The package that declares the type `name` of a package's public names,
    /// and the name it has there.
    pub(crate) fn find_type(
        &mut self,
        package: &PackageId,
        name: &str,
    ) -> Option<(PackageId, String)> {
        match self.origin(package, name, MAX_REEXPORTS)? {
            Origin::Type(package, name) => Some((package, name)),
            Origin::Trait(_) => None,
        }
    }

    /// The loaded sources of a package.
    pub(crate) fn with_source<T>(
        &mut self,
        package: &PackageId,
        read: impl FnOnce(&PackageSource) -> T,
    ) -> T {
        read(&self.load(package).source)
    }

    fn origin(&mut self, package: &PackageId, name: &str, reexports: usize) -> Option<Origin> {
        // Types and traits are written with a capital.
        if reexports == 0 || !name.starts_with(char::is_uppercase) {
            return None;
        }
        let key = (package.clone(), name.to_string());
        if let Some(known) = self.origins.get(&key) {
            return known.clone();
        }
        // A cycle of `pub use` items finds nothing.
        self.origins.insert(key.clone(), None);
        let found = self.search(package, name, reexports);
        self.origins.insert(key, found.clone());
        found
    }

    fn search(&mut self, package: &PackageId, name: &str, reexports: usize) -> Option<Origin> {
        let loaded = self.load(package);
        // Most names are those of types, which the text alone shows.
        let is_written = |keyword| {
            let mut files = loaded.source.files.iter();
            files.any(|file| has_item(&file.text, keyword, name))
        };
        if !is_written("trait ") && (is_written("pub struct ") || is_written("pub enum ")) {
            return Some(Origin::Type(package.clone(), name.to_string()));
        }
        let mut declared = Vec::new();
        for (index, file) in loaded.source.files.iter().enumerate() {
            let is_declared = ["trait ", "struct ", "enum ", "type "]
                .iter()
                .any(|keyword| has_item(&file.text, keyword, name));
            if !is_declared {
                continue;
            }
            let items = loaded.items(index, package);
            if items.types.contains(name) {
                declared.push(Origin::Type(package.clone(), name.to_string()));
            }
            declared.extend(
                items
                    .traits
                    .iter()
                    .filter(|(_, declaration)| declaration.name == name)
                    .map(|(_, declaration)| Origin::Trait(Arc::clone(declaration))),
            );
        }
        if !declared.is_empty() {
            return only(declared);
        }

        // The crates that `pub use` items take the name from: by the name
        // itself, through a glob, or in a module or a crate that is passed on
        // as a whole (`pub use ratatui_core::style`).
        let (mut named, mut globs, mut modules) = (Vec::new(), Vec::new(), Vec::new());
        for (index, file) in loaded.source.files.iter().enumerate() {
            let reexports = loaded.reexports[index].get_or_init(|| reexports_of(&file.text));
            for record in reexports {
                let original = record.path.rsplit("::").next().unwrap_or_default();
                if record.is_glob {
                    if let Some(dependency) = loaded.dependency_of(&record.path) {
                        globs.push((dependency.clone(), name.to_string()));
                    }
                } else if record.alias.as_deref().unwrap_or(original) == name {
                    match loaded.dependency_of(&record.path) {
                        Some(dependency) => named.push((dependency.clone(), original.to_string())),
                        None if original != name => {
                            named.push((package.clone(), original.to_string()));
                        }
                        None => {}
                    }
                } else if original.starts_with(char::is_lowercase)
                    && let Some(dependency) = loaded.dependency_of(&record.path)
                {
                    modules.push((dependency.clone(), name.to_string()));
                }
            }
        }
        for mut origins in [named, globs, modules] {
            origins.sort();
            origins.dedup();
            let found: Vec<Origin> = origins
                .iter()
                .filter_map(|(package, name)| self.origin(package, name, reexports - 1))
                .collect();
            if !found.is_empty() {
                return only(found);
            }
        }
        None
    }

    /// The traits that `use package::module::*` imports.
    pub(crate) fn exported(
        &mut self,
        package: &PackageId,
        module: &[String],
    ) -> Vec<Arc<TraitDeclaration>> {
        let mut found: Vec<Arc<TraitDeclaration>> = Vec::new();
        let mut seen: BTreeSet<(PackageId, Vec<String>)> = BTreeSet::new();
        let mut queue = vec![(package.clone(), module.to_vec())];
        while let Some((package, module)) = queue.pop() {
            if !seen.insert((package.clone(), module.clone())) {
                continue;
            }
            let loaded = self.load(&package);
            for (index, file) in loaded.source.files.iter().enumerate() {
                // An inline module is below the module of its file.
                if !module.starts_with(&file.module) {
                    continue;
                }
                let items = loaded.items(index, &package);
                found.extend(
                    items
                        .traits
                        .iter()
                        .filter(|(place, _)| *place == module)
                        .map(|(_, declaration)| Arc::clone(declaration)),
                );
                for record in items
                    .reexports
                    .iter()
                    .filter(|record| record.module_path == module)
                {
                    let mut segments: Vec<String> = record
                        .path
                        .split("::")
                        .filter(|segment| !segment.is_empty())
                        .map(str::to_string)
                        .collect();
                    if record.is_glob {
                        if let Some(dependency) = loaded.dependency_of(&record.path) {
                            queue.push((dependency.clone(), segments.split_off(1)));
                        } else if let Some(target) = local_module(&module, &segments) {
                            queue.push((package.clone(), target));
                        }
                        continue;
                    }
                    let Some(original) = segments.last() else {
                        continue;
                    };
                    let origin = loaded.dependency_of(&record.path).unwrap_or(&package);
                    found.extend(self.find(origin, original));
                }
            }
        }
        found
            .sort_by(|left, right| (&left.package, &left.name).cmp(&(&right.package, &right.name)));
        found.dedup();
        found
    }
}

impl LoadedPackage {
    fn items(&self, index: usize, package: &PackageId) -> Rc<FileItems> {
        Rc::clone(self.items[index].get_or_init(|| {
            let file = &self.source.files[index];
            let mut items = FileItems::default();
            if let Ok(syntax) = syn::parse_file(&file.text) {
                items.read(&syntax.items, &file.module, package);
            }
            Rc::new(items)
        }))
    }

    /// The dependency a path starts with.
    fn dependency_of(&self, path: &str) -> Option<&PackageId> {
        let first = path.trim_start_matches("::").split("::").next()?;
        self.dependencies.get(first)
    }
}

impl FileItems {
    fn read(&mut self, items: &[syn::Item], module: &[String], package: &PackageId) {
        for item in items {
            match item {
                syn::Item::Mod(inline) => {
                    if let Some((_, items)) = &inline.content {
                        let mut module = module.to_vec();
                        module.push(inline.ident.to_string());
                        self.read(items, &module, package);
                    }
                }
                syn::Item::Struct(item) if is_public(&item.vis) => {
                    self.types.insert(item.ident.to_string());
                }
                syn::Item::Enum(item) if is_public(&item.vis) => {
                    self.types.insert(item.ident.to_string());
                }
                syn::Item::Type(item) if is_public(&item.vis) => {
                    self.types.insert(item.ident.to_string());
                }
                syn::Item::Use(item) if is_public(&item.vis) => {
                    collect_use_records(item, module, &mut self.reexports);
                }
                syn::Item::Trait(item) if is_public(&item.vis) => {
                    self.traits
                        .push((module.to_vec(), Arc::new(read_trait(item, package))));
                }
                _ => {}
            }
        }
    }
}

fn is_public(visibility: &syn::Visibility) -> bool {
    matches!(visibility, syn::Visibility::Public(_))
}

fn read_trait(item: &syn::ItemTrait, package: &PackageId) -> TraitDeclaration {
    let mut declaration = TraitDeclaration {
        package: package.repr.clone(),
        name: item.ident.to_string(),
        ..TraitDeclaration::default()
    };
    for member in &item.items {
        let syn::TraitItem::Fn(function) = member else {
            continue;
        };
        let name = function.sig.ident.to_string();
        if function.sig.receiver().is_some() {
            declaration.methods.insert(name);
            continue;
        }
        if let syn::ReturnType::Type(_, ty) = &function.sig.output
            && let syn::Type::Path(path) = &**ty
            && path.path.is_ident("Self")
        {
            declaration.constructors.insert(name.clone());
        }
        declaration.functions.insert(name);
    }
    declaration
}

/// The one origin all entries are, if they are the same.
fn only(mut found: Vec<Origin>) -> Option<Origin> {
    found.dedup();
    found.pop().filter(|_| found.is_empty())
}

/// The module of the same crate that a path written in `module` names.
fn local_module(module: &[String], path: &[String]) -> Option<Vec<String>> {
    let (first, rest) = path.split_first()?;
    let mut base = match first.as_str() {
        "crate" => Vec::new(),
        "self" => module.to_vec(),
        "super" => module.split_last()?.1.to_vec(),
        _ => {
            let mut base = module.to_vec();
            base.push(first.clone());
            base
        }
    };
    base.extend(rest.iter().cloned());
    Some(base)
}

/// The dependencies of a package by the name its code uses, without the names
/// that stand for several packages.
fn dependencies_of(metadata: &Metadata, package: &PackageId) -> BTreeMap<String, PackageId> {
    let node = metadata
        .resolve
        .iter()
        .flat_map(|resolve| &resolve.nodes)
        .find(|node| node.id == *package);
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
        .filter_map(|(name, packages)| Some((name, packages.into_iter().next()?.clone())))
        .collect()
}
