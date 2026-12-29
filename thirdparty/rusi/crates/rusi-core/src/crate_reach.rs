//! Which crates a value in the reached code can come from.
//!
//! A method call whose receiver type is unknown matches every method of that
//! name in the analyzed code, whatever crate declares it. For the crates of a
//! dependency closure most of those matches are impossible: the method runs
//! only on a value of a type its crate declares, and such a value exists only
//! where some code named that crate, to call it, to construct the type, or to
//! write the type in a signature.
//!
//! This module reads the names. Every file yields the crate names its items
//! use ([`FileNames`]), [`CrateLinks`] turns them into crates through the
//! file's imports and the resolved package graph, and [`CrateEvidence`] holds
//! the crates the reached code can hold a value of. It grows as more code is
//! reached and never shrinks. A candidate matched by name alone in a crate
//! outside it is not a possible target.
//!
//! Where the code that could name a crate is not read, the crate counts as
//! named: the resolution prefers an edge too many to a lost one.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{TokenStream, TokenTree};
use rusi_schema::Position;
use serde::{Deserialize, Serialize};
use syn::visit::Visit;

use crate::cfg::{CfgEvaluator, CfgExpr};
use crate::{
    AnalyzedFile, FunctionRecord, HashMap, HashSet, PackageContext, item_attrs, last_segment,
};

/// Marks a file that includes source the analysis does not read.
const INCLUDED_SOURCE: &str = "include!";

/// The standard traits whose methods run without a call spelling them, or on
/// behalf of the standard library: formatting, drop glue, operators, iteration
/// and conversion.
const IMPLICIT_TRAITS: &[&str] = &[
    "Add",
    "AddAssign",
    "AsMut",
    "AsRef",
    "Borrow",
    "Clone",
    "Debug",
    "Default",
    "Deref",
    "DerefMut",
    "Display",
    "DoubleEndedIterator",
    "Drop",
    "Error",
    "Extend",
    "From",
    "FromIterator",
    "FromStr",
    "Future",
    "Hash",
    "Index",
    "IndexMut",
    "Into",
    "IntoFuture",
    "IntoIterator",
    "Iterator",
    "Neg",
    "Not",
    "Ord",
    "PartialEq",
    "PartialOrd",
    "Read",
    "Sub",
    "ToString",
    "TryFrom",
    "TryInto",
    "Write",
];

/// The names one file uses that may stand for another crate or for something
/// imported from one. A name written at the head of a path (`depb` of
/// `depb::B`) is kept with a trailing `::`, which is what tells a crate from a
/// local of the same name; every name is also kept bare, to be looked up among
/// the imports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileNames {
    /// Names used outside function bodies: signatures, fields, impl headers,
    /// aliases, constants, attributes, re-exports and item macros. For a
    /// workspace file, whose code is all reached, the bodies' names as well.
    pub(crate) items: BTreeSet<String>,
    /// Names used in each function body, by the position of the function's
    /// name. Filled when a dependency file is read for its bodies.
    pub(crate) bodies: BTreeMap<String, BTreeSet<String>>,
    /// The `extern crate` items, as `(name bound, crate)`.
    pub(crate) extern_crates: Vec<(String, String)>,
    /// The trait methods with a body of their own, as `(trait, method)`. No
    /// function record stands for them, so a call to one leads to code the
    /// analysis does not read.
    pub(crate) provided_methods: BTreeSet<(String, String)>,
}

/// How much of a file's function bodies [`FileNames::of`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyNames {
    /// Counted among the items: the file belongs to the workspace.
    WithItems,
    /// Kept apart for each function.
    PerFunction,
    /// Left out.
    Skipped,
}

impl FileNames {
    pub(crate) fn of(file: &syn::File, evaluator: &CfgEvaluator, mode: BodyNames) -> Self {
        let mut collector = NameCollector {
            evaluator,
            mode,
            names: Self::default(),
            current: BTreeSet::new(),
        };
        collector.visit_file(file);
        collector.names.items = collector.current;
        collector.names
    }
}

/// The key [`FileNames::bodies`] files a function under.
fn body_key(line: usize, column: usize) -> String {
    format!("{line}:{column}")
}

struct NameCollector<'e> {
    evaluator: &'e CfgEvaluator,
    mode: BodyNames,
    names: FileNames,
    /// The set being filled: the items', or a function body's.
    current: BTreeSet<String>,
}

impl NameCollector<'_> {
    fn add_head(&mut self, name: &str) {
        self.current.insert(format!("{name}::"));
        self.current.insert(name.to_string());
    }

    /// Reads the names of tokens that are not parsed: macro arguments and
    /// attribute arguments. Every identifier is taken, since its role is not
    /// known, and one followed by `::` is also a possible crate.
    fn add_tokens(&mut self, tokens: TokenStream) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let is_separator = |index: usize| {
            matches!(
                (trees.get(index), trees.get(index + 1)),
                (Some(TokenTree::Punct(first)), Some(TokenTree::Punct(second)))
                    if first.as_char() == ':' && second.as_char() == ':'
            )
        };
        for (index, tree) in trees.iter().enumerate() {
            match tree {
                TokenTree::Ident(ident) => {
                    let name = ident_text(ident);
                    if is_separator(index + 1) {
                        self.add_head(&name);
                    } else {
                        self.current.insert(name);
                    }
                }
                TokenTree::Group(group) => self.add_tokens(group.stream()),
                // `#[serde(with = "depb::text")]` names a path in a string.
                TokenTree::Literal(literal) => self.add_path_text(&literal.to_string()),
                TokenTree::Punct(_) => {}
            }
        }
    }

    fn add_path_text(&mut self, text: &str) {
        let text = text.trim_matches('"');
        if text.contains("::")
            && text
                .chars()
                .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | ':'))
        {
            let path = text.trim_start_matches(':');
            self.add_head(path.split("::").next().unwrap_or(path));
        }
    }

    fn read_function(&mut self, ident: &syn::Ident, block: &syn::Block) {
        match self.mode {
            BodyNames::Skipped => {}
            BodyNames::WithItems => self.visit_block(block),
            BodyNames::PerFunction => {
                let outer = std::mem::take(&mut self.current);
                self.visit_block(block);
                let body = std::mem::replace(&mut self.current, outer);
                let start = ident.span().start();
                self.names
                    .bodies
                    .entry(body_key(start.line, start.column + 1))
                    .or_default()
                    .extend(body);
            }
        }
    }

    fn add_use_heads(&mut self, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(path) => self.add_head(&ident_text(&path.ident)),
            syn::UseTree::Name(name) => self.add_head(&ident_text(&name.ident)),
            syn::UseTree::Rename(rename) => self.add_head(&ident_text(&rename.ident)),
            syn::UseTree::Glob(_) => {}
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.add_use_heads(item);
                }
            }
        }
    }
}

fn ident_text(ident: &proc_macro2::Ident) -> String {
    let text = ident.to_string();
    match text.strip_prefix("r#") {
        Some(plain) => plain.to_string(),
        None => text,
    }
}

impl<'ast> Visit<'ast> for NameCollector<'_> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        if self
            .evaluator
            .is_enabled(&CfgExpr::from_attrs(item_attrs(node)))
        {
            syn::visit::visit_item(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        for attribute in &node.attrs {
            self.visit_attribute(attribute);
        }
        self.visit_signature(&node.sig);
        self.read_function(&node.sig.ident, &node.block);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        syn::visit::visit_item_impl(self, node);
        let is_implicit = self.mode != BodyNames::WithItems
            && node.trait_.as_ref().is_some_and(|(path, _)| {
                path.segments.last().is_some_and(|segment| {
                    IMPLICIT_TRAITS.contains(&ident_text(&segment.ident).as_str())
                })
            });
        // Such a body runs without a call that names it, so what it uses
        // counts among the items.
        if is_implicit {
            for item in &node.items {
                if let syn::ImplItem::Fn(function) = item {
                    self.visit_block(&function.block);
                }
            }
        }
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        for item in &node.items {
            if let syn::TraitItem::Fn(function) = item
                && function.default.is_some()
            {
                self.names
                    .provided_methods
                    .insert((ident_text(&node.ident), ident_text(&function.sig.ident)));
            }
        }
        syn::visit::visit_item_trait(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        for attribute in &node.attrs {
            self.visit_attribute(attribute);
        }
        self.visit_signature(&node.sig);
        self.read_function(&node.sig.ident, &node.block);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        for attribute in &node.attrs {
            self.visit_attribute(attribute);
        }
        self.visit_signature(&node.sig);
        if let Some(block) = &node.default {
            self.read_function(&node.sig.ident, block);
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        // A private import names nothing by itself: the crate is named where
        // the imported name is used. A re-export offers the name to others.
        if self.mode == BodyNames::WithItems || !matches!(node.vis, syn::Visibility::Inherited) {
            self.add_use_heads(&node.tree);
        }
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        let name = ident_text(&node.ident);
        let binding = match &node.rename {
            Some((_, alias)) => ident_text(alias),
            None => name.clone(),
        };
        self.names.extern_crates.push((binding, name.clone()));
        let brings_macros = node
            .attrs
            .iter()
            .any(|attribute| attribute.path().is_ident("macro_use"));
        if brings_macros
            || self.mode == BodyNames::WithItems
            || !matches!(node.vis, syn::Visibility::Inherited)
        {
            self.add_head(&name);
        }
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let mut segments = node
            .segments
            .iter()
            .map(|segment| ident_text(&segment.ident));
        let first = segments.next().unwrap_or_default();
        if matches!(first.as_str(), "crate" | "self" | "super") {
            // `crate::B` may name a re-export, so the segments after a
            // relative prefix are looked up among the imports.
            self.current.extend(segments);
        } else if node.segments.len() > 1 {
            self.add_head(&first);
        } else {
            self.current.insert(first);
        }
        syn::visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node.path.is_ident("include") {
            self.current.insert(INCLUDED_SOURCE.to_string());
        }
        self.visit_path(&node.path);
        self.add_tokens(node.tokens.clone());
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        self.visit_path(node.path());
        match &node.meta {
            syn::Meta::Path(_) => {}
            syn::Meta::List(list) => self.add_tokens(list.tokens.clone()),
            syn::Meta::NameValue(pair) => self.visit_expr(&pair.value),
        }
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        self.add_path_text(&node.value());
    }
}

/// What the names of one package's files lead to.
#[derive(Debug, Default)]
struct PackageLinks {
    /// The packages this one depends on, by the name its code calls them.
    dependencies: HashMap<String, BTreeSet<String>>,
    /// Imported names, by the packages they are imported from.
    imported: HashMap<String, BTreeSet<String>>,
    /// Imported names that rename a name of the package itself.
    renamed: HashMap<String, BTreeSet<String>>,
    /// The packages the package names outside its function bodies.
    items: BTreeSet<String>,
    /// The names of the package's imports as the exporting crate spells them:
    /// a trait's name here means its methods are callable.
    imported_originals: HashSet<String>,
    /// The packages whose names the package imports with a glob.
    globbed: BTreeSet<String>,
}

/// How the packages of a run name each other. Packages are keyed by the crate
/// name their records carry, so two versions of one crate share an entry.
#[derive(Debug, Default)]
pub(crate) struct CrateLinks {
    packages: HashMap<String, PackageLinks>,
    workspace: BTreeSet<String>,
    /// The traits that provide a method of a name with a body, as
    /// `(trait, package)`.
    provided: HashMap<String, BTreeSet<(String, String)>>,
    /// Whether the bodies of reached dependency functions are read. When they
    /// are not, a dependency may hold a value of anything it depends on.
    bodies_are_read: bool,
}

impl CrateLinks {
    pub(crate) fn build(
        metadata: &cargo_metadata::Metadata,
        contexts: &[PackageContext],
        analyzed_files: &[AnalyzedFile],
        bodies_are_read: bool,
    ) -> Self {
        let crate_names: HashMap<&cargo_metadata::PackageId, &str> = contexts
            .iter()
            .map(|context| (&context.package_id, context.crate_name.as_str()))
            .collect();
        let mut links = Self {
            bodies_are_read,
            workspace: contexts
                .iter()
                .filter(|context| context.workspace_member)
                .map(|context| context.crate_name.clone())
                .collect(),
            ..Self::default()
        };
        for node in metadata.resolve.iter().flat_map(|resolve| &resolve.nodes) {
            let Some(package) = crate_names.get(&node.id) else {
                continue;
            };
            let entry = links.packages.entry((*package).to_string()).or_default();
            for dependency in &node.deps {
                if let Some(target) = crate_names.get(&dependency.pkg) {
                    entry
                        .dependencies
                        .entry(dependency.name.clone())
                        .or_default()
                        .insert((*target).to_string());
                }
            }
        }
        links.read_imports(analyzed_files);
        for analyzed in analyzed_files {
            let package = analyzed.file.package_path.as_str();
            let named = links.crates_named(package, &analyzed.crate_names.items);
            if let Some(entry) = links.packages.get_mut(package) {
                entry.items.extend(named);
            }
            for (owner, method) in &analyzed.crate_names.provided_methods {
                links
                    .provided
                    .entry(method.clone())
                    .or_default()
                    .insert((owner.clone(), package.to_string()));
            }
        }
        links
    }

    fn read_imports(&mut self, analyzed_files: &[AnalyzedFile]) {
        // A trait is imported to call its methods, and those calls do not
        // spell its name.
        let traits: HashSet<&str> = analyzed_files
            .iter()
            .flat_map(|analyzed| &analyzed.trait_def_records)
            .map(|record| record.name.as_str())
            .collect();
        for analyzed in analyzed_files {
            let Some(entry) = self.packages.get_mut(&analyzed.file.package_path) else {
                continue;
            };
            for (binding, name) in &analyzed.crate_names.extern_crates {
                if let Some(targets) = entry.dependencies.get(name).cloned() {
                    entry
                        .imported
                        .entry(binding.clone())
                        .or_default()
                        .extend(targets.iter().cloned());
                    entry
                        .dependencies
                        .entry(binding.clone())
                        .or_default()
                        .extend(targets);
                }
            }
            for record in &analyzed.use_records {
                let path = record.path.trim_start_matches("::");
                let original = last_segment(path);
                let name = record.alias.as_deref().unwrap_or(original);
                let head = path.split("::").next().unwrap_or_default();
                if !record.is_glob {
                    entry.imported_originals.insert(original.to_string());
                }
                let Some(targets) = entry.dependencies.get(head).cloned() else {
                    if !record.is_glob && name != original {
                        entry
                            .renamed
                            .entry(name.to_string())
                            .or_default()
                            .insert(original.to_string());
                    }
                    // `use d::B` below `use depb as d`.
                    if !record.is_glob && path.contains("::") {
                        entry
                            .renamed
                            .entry(name.to_string())
                            .or_default()
                            .insert(head.to_string());
                    }
                    continue;
                };
                if record.is_glob {
                    entry.globbed.extend(targets.iter().cloned());
                }
                // A glob may supply any name, and a trait is used unnamed.
                if record.is_glob || name == "_" || traits.contains(original) {
                    entry.items.extend(targets.iter().cloned());
                }
                entry
                    .imported
                    .entry(name.to_string())
                    .or_default()
                    .extend(targets);
            }
        }
    }

    /// The packages `names`, used in the code of `package`, stand for.
    fn crates_named(&self, package: &str, names: &BTreeSet<String>) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let Some(links) = self.packages.get(package) else {
            return out;
        };
        let mut seen: HashSet<&str> = HashSet::with_hasher(Default::default());
        let mut queue: Vec<&str> = Vec::new();
        for name in names {
            if name == INCLUDED_SOURCE {
                out.extend(links.dependencies.values().flatten().cloned());
            } else if let Some(head) = name.strip_suffix("::") {
                out.extend(links.dependencies.get(head).into_iter().flatten().cloned());
            } else {
                queue.push(name);
            }
        }
        while let Some(name) = queue.pop() {
            if !seen.insert(name) {
                continue;
            }
            out.extend(links.imported.get(name).into_iter().flatten().cloned());
            queue.extend(
                links
                    .renamed
                    .get(name)
                    .into_iter()
                    .flatten()
                    .map(String::as_str),
            );
        }
        out
    }

    /// The packages `package` depends on, directly or not, and itself.
    fn closure(&self, package: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::from([package.to_string()]);
        let mut queue = vec![package.to_string()];
        while let Some(package) = queue.pop() {
            let Some(links) = self.packages.get(&package) else {
                continue;
            };
            for dependency in links.dependencies.values().flatten() {
                if out.insert(dependency.clone()) {
                    queue.push(dependency.clone());
                }
            }
        }
        out
    }
}

/// The crates the reached code can hold a value of.
#[derive(Debug, Clone)]
pub(crate) struct CrateEvidence<'l> {
    links: &'l CrateLinks,
    present: HashSet<String>,
    /// Packages reached through code that was not read.
    unread: HashSet<String>,
    /// [`CrateLinks::closure`] of the packages asked for.
    closures: HashMap<String, BTreeSet<String>>,
}

impl<'l> CrateEvidence<'l> {
    /// The evidence of the workspace's own code, all of which is reached.
    pub(crate) fn of_workspace(links: &'l CrateLinks) -> Self {
        let mut evidence = Self {
            links,
            present: HashSet::with_hasher(Default::default()),
            unread: HashSet::with_hasher(Default::default()),
            closures: HashMap::with_hasher(Default::default()),
        };
        for package in &links.workspace {
            evidence.add(package);
        }
        evidence
    }

    pub(crate) fn contains(&self, package: &str) -> bool {
        self.present.contains(package)
    }

    /// Adds a package and, in turn, what its items name.
    pub(crate) fn add(&mut self, package: &str) {
        let mut queue = vec![package.to_string()];
        while let Some(package) = queue.pop() {
            if !self.present.insert(package.clone()) {
                continue;
            }
            if let Some(links) = self.links.packages.get(&package) {
                queue.extend(links.items.iter().cloned());
            }
            if !self.links.bodies_are_read && !self.links.workspace.contains(&package) {
                queue.extend(self.links.closure(&package));
            }
        }
    }

    /// Adds a package whose code runs without having been read: it may hold a
    /// value of anything it depends on.
    pub(crate) fn add_unread(&mut self, package: &str) {
        if self.unread.insert(package.to_string()) {
            for package in self.links.closure(package) {
                self.add(&package);
            }
        }
    }

    /// Adds what the body of a reached function names. `names` is what the
    /// file it was lowered from holds.
    pub(crate) fn add_function(&mut self, function: &FunctionRecord, names: &FileNames) {
        let package = function.package_path.as_str();
        self.add(package);
        // The body of a closure is part of the enclosing function's, and an
        // expansion's names are in the macro's definition and arguments, which
        // the items of their crates hold.
        if function.declaration.kind == "closure" || function.expanded_from.is_some() {
            return;
        }
        let Position { line, column, .. } = &function.declaration.position;
        match names.bodies.get(&body_key(*line, *column)) {
            Some(names) => {
                for package in self.links.crates_named(package, names) {
                    self.add(&package);
                }
            }
            None => self.add_unread(package),
        }
    }

    /// Accounts for a call in reached code that may run a method a dependency's
    /// trait provides (`Cli::parse()` for clap's `Parser`), whose body no
    /// record holds. The trait has to be one the calling package can use: its
    /// own, one it imports, or one the path names.
    pub(crate) fn add_provided_method(&mut self, package: &str, callee: &str) {
        let links = self.links;
        let Some(owners) = links.provided.get(last_segment(callee)) else {
            return;
        };
        let Some(caller) = links.packages.get(package) else {
            return;
        };
        for (owner, provider) in owners {
            if links.workspace.contains(provider) || self.unread.contains(provider) {
                continue;
            }
            let usable = provider == package
                || ((caller.imported_originals.contains(owner)
                    || callee.split("::").any(|segment| segment == owner))
                    && self.closure_of(package).contains(provider))
                || caller
                    .globbed
                    .iter()
                    .any(|globbed| self.closure_of(globbed).contains(provider));
            if usable {
                self.add_unread(provider);
            }
        }
    }

    fn closure_of(&mut self, package: &str) -> &BTreeSet<String> {
        let links = self.links;
        self.closures
            .entry(package.to_string())
            .or_insert_with(|| links.closure(package))
    }

    /// Accounts for a path written in reached code (`depa::make`) that names
    /// a function of a dependency without leading to its body: a re-export no
    /// call edge follows, or a function passed as a value, by its path or its
    /// imported name. `declared_in` answers which packages declare a function
    /// of a name; when none of them can run on behalf of the dependency, the
    /// path names no unread body (a constructor, or a derived method, whose
    /// types the items name).
    pub(crate) fn add_unread_path<'f>(
        &mut self,
        package: &str,
        path: &str,
        declared_in: impl Fn(&str) -> Vec<&'f str>,
    ) {
        let head = path.split("::").next().unwrap_or_default();
        let links = self.links;
        let named = links.packages.get(package).and_then(|links| {
            if path.contains("::") {
                links.dependencies.get(head)
            } else {
                links.imported.get(path)
            }
        });
        for dependency in named.into_iter().flatten() {
            if links.workspace.contains(dependency) || self.unread.contains(dependency) {
                continue;
            }
            let declared = declared_in(last_segment(path));
            let closure = self.closure_of(dependency);
            if declared.iter().any(|package| closure.contains(*package)) {
                self.add_unread(dependency);
            }
        }
    }
}
