//! The crates that method calls, trait functions and derives mean.
//!
//! `grid.insert_row(..)` names no crate, but `fn add(grid: &mut
//! toodee::TooDee<u32>)` says which type `grid` has. This module finds the
//! method calls on a value whose type is written down: in the function's
//! signature, in a `let` with a type, in a field of a struct of the same
//! module, in a `static`, or as the type of the `Type::constructor(..)` the
//! local is initialized with.
//!
//! The written type alone does not name the crate of the method. A trait of
//! any other crate can add methods to it, and a constructor can return
//! something else. So a call counts only when the source of the crate that
//! declares the type confirms it: the crate has to implement a method of that
//! name on the type (for a trait's method, with the trait in scope at the
//! call), and the constructor has to return the type. A call that
//! the source does not confirm (one that a macro generates, one reached
//! through `Deref`) stays without a crate.
//!
//! A method can also come from a trait that the code imports from a
//! dependency, on a value of any type (`use
//! unicode_segmentation::UnicodeSegmentation; text.graphemes(true)`). The call
//! gets the crate of the import when exactly one import in scope brings a
//! trait with the method, and nothing else in reach has a method of that name:
//! see [`Attribution::trait_method`]. `Args::parse()` of a type that derives
//! `clap::Parser` is found the same way.
//!
//! Names are read with Rust's scopes: a local is looked up in the innermost
//! block that binds it, and a type through the `use` items of the blocks and
//! the module around it. A binding or an import that is not understood hides
//! the outer one, it is never skipped.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock};

use cargo_metadata::{Metadata, PackageId};
use quote::ToTokens;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::cfg::{CfgEvaluator, CfgExpr};
use crate::crate_purls::CratePurls;
use crate::dependency_traits::{DependencyTraits, PackageSource, TraitDeclaration};
use crate::import_resolution::collect_use_records;
use crate::{
    AnalyzedFile, HashMap, HashSet, NameStyle, STD_CHAIN_METHODS, item_attrs, position_from_span,
    stable_id,
};

/// The methods of the standard library's types and traits, by name only. The
/// list is part of the program, so that a report does not depend on the
/// toolchain of the host. A method that a later release adds is missing until
/// the list is made again from the `pub fn` and `trait` items of `core`,
/// `alloc` and `std`.
static STD_METHODS: LazyLock<HashSet<&str>> =
    LazyLock::new(|| include_str!("std_methods.txt").lines().collect());

/// The functions that the traits of the standard library declare.
static STD_TRAIT_FUNCTIONS: LazyLock<HashSet<&str>> =
    LazyLock::new(|| include_str!("std_trait_functions.txt").lines().collect());

/// Traits of the standard library that a crate may also declare under the same
/// name, as `no_std` crates do with `Write`. Which one a type implements then
/// depends on features, so the methods such a trait provides are not counted.
const STD_TRAITS: &[&str] = &[
    "Any",
    "BufRead",
    "BuildHasher",
    "DoubleEndedIterator",
    "Error",
    "ExactSizeIterator",
    "Future",
    "Hash",
    "Hasher",
    "Iterator",
    "Ord",
    "PartialEq",
    "PartialOrd",
    "Read",
    "Seek",
    "ToString",
    "Write",
];

/// Traits whose methods need no import.
const PRELUDE_TRAITS: &[&str] = &[
    "AsMut",
    "AsRef",
    "Clone",
    "DoubleEndedIterator",
    "ExactSizeIterator",
    "Extend",
    "Into",
    "IntoIterator",
    "Iterator",
    "Ord",
    "PartialEq",
    "PartialOrd",
    "ToOwned",
    "ToString",
    "TryInto",
];

/// The traits `use std::io::prelude::*` imports.
const IO_PRELUDE_TRAITS: &[&str] = &["BufRead", "Read", "Seek", "Write"];

/// Types a method call looks through: each one dereferences to its last type
/// argument.
const POINTERS: &[&str] = &[
    "Arc",
    "Box",
    "LazyCell",
    "LazyLock",
    "MutexGuard",
    "Rc",
    "Ref",
    "RefMut",
    "RwLockReadGuard",
    "RwLockWriteGuard",
];

/// What the walk over a file of the workspace finds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CrateUses {
    calls: Vec<TypedReceiverCall>,
    macros: Vec<MacroUse>,
    declared: Declared,
}

/// A derive, or an attribute that is a macro, with the path of the macro as far
/// as the imports show it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MacroUse {
    kind: &'static str,
    path: String,
    /// The name of the item it is on.
    item: String,
    position: rusi_schema::Position,
}

/// The functions and types the code of a file declares.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Declared {
    /// Structs, enums and unions.
    types: BTreeSet<String>,
    /// Type aliases, which can stand for a type of a dependency.
    aliases: BTreeSet<String>,
    /// The functions of the traits, with the names of the traits.
    trait_functions: BTreeMap<String, BTreeSet<String>>,
    /// The traits each type implements. Those that a trait gives to types it
    /// does not name are under the empty name.
    implemented: BTreeMap<String, BTreeSet<String>>,
    methods: BTreeSet<String>,
    /// The functions of each type, as `(type, function)`.
    type_functions: BTreeSet<(String, String)>,
}

impl Declared {
    /// Whether a trait of the workspace gives the type a function.
    fn implements_function(&self, ty: &str, function: &str) -> bool {
        self.trait_functions.get(function).is_some_and(|traits| {
            [ty, ""]
                .iter()
                .filter_map(|ty| self.implemented.get(*ty))
                .any(|implemented| !implemented.is_disjoint(traits))
        })
    }
}

/// A call whose crate the source of a dependency can name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TypedReceiverCall {
    /// Position of the call, as its call record has it.
    line: usize,
    column: usize,
    method: String,
    /// The receiver as written, as the call record has it. Empty for a call of
    /// a path.
    receiver_text: String,
    on: CalledOn,
    /// The names the file imports. A trait is among them when the call can use
    /// its methods.
    imported: Arc<BTreeSet<String>>,
    /// The imports from other crates in the scopes around the call.
    imports: Arc<Vec<Import>>,
}

/// What a call is made on.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CalledOn {
    /// A value of a type that another crate declares.
    Type(ReceiverType),
    /// A value that another crate declares, by its path.
    Value(String),
    /// A value of a type that is not known.
    Unknown,
    /// A type of the workspace: `Args::parse()`. `library` is the first name of
    /// its import when that may be another crate of the workspace.
    LocalType {
        name: String,
        library: Option<String>,
    },
}

/// A `use` of another crate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Import {
    path: String,
    is_glob: bool,
}

/// The type of a local, as far as the source writes it down.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReceiverType {
    /// The path of the type, starting with the name of a crate.
    path: String,
    /// The method looks through an `Arc`, `Box` or `Rc`.
    behind_pointer: bool,
    /// The function of the type that made the value.
    constructor: Option<Constructor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Constructor {
    function: String,
    /// Whether `?`, `unwrap` or `expect` took the value out of a wrapper.
    unwrapped: bool,
}

/// The calls and macros of a file that may belong to a dependency.
pub(crate) fn crate_uses(file: &syn::File, file_path: &str, evaluator: &CfgEvaluator) -> CrateUses {
    let mut names = FileNames::default();
    names.visit_file(file);
    let mut walker = ScopeWalker {
        evaluator,
        file_path,
        imported: Arc::new(names.imported),
        scopes: Vec::new(),
        found: CrateUses {
            declared: names.declared,
            ..CrateUses::default()
        },
    };
    walker.in_module(&file.items);
    walker.found
}

/// What a name of the type namespace stands for in one scope.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TypeName {
    Import(String),
    /// Declared here, or imported in more than one way.
    Unknown,
}

/// A type as far as this file tells.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KnownType {
    /// A type of another crate.
    Foreign(ReceiverType),
    /// A struct of this file, with the scope that declares it.
    Here { scope: usize, name: String },
}

type Fields = HashMap<String, Option<KnownType>>;

#[derive(Default)]
struct Scope {
    types: HashMap<String, TypeName>,
    /// Every path that a `use` item gives a name. A name can stand for a type
    /// and for a macro at once.
    named: HashMap<String, BTreeSet<String>>,
    /// The imports from other crates in this scope and those around it.
    imports: Arc<Vec<Import>>,
    /// The fields of the structs declared here.
    structs: HashMap<String, Fields>,
    /// The types of the `static` and `const` items.
    statics: Fields,
    /// The type of `self` in an `impl` block.
    self_type: Option<Option<KnownType>>,
    locals: HashMap<String, Option<KnownType>>,
    /// An item: the locals outside of it are not visible inside.
    is_item: bool,
}

/// The names a file imports, under their original names, and what it declares.
#[derive(Default)]
struct FileNames {
    imported: BTreeSet<String>,
    declared: Declared,
}

impl<'ast> Visit<'ast> for FileNames {
    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        self.declared.types.insert(node.ident.to_string());
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        self.declared.types.insert(node.ident.to_string());
    }

    fn visit_item_union(&mut self, node: &'ast syn::ItemUnion) {
        self.declared.types.insert(node.ident.to_string());
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        self.declared.aliases.insert(node.ident.to_string());
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        for item in &node.items {
            if let syn::TraitItem::Fn(function) = item {
                self.declared
                    .trait_functions
                    .entry(function.sig.ident.to_string())
                    .or_default()
                    .insert(node.ident.to_string());
            }
        }
        syn::visit::visit_item_trait(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let mut self_type = &*node.self_ty;
        while let syn::Type::Reference(reference) = self_type {
            self_type = &reference.elem;
        }
        let self_type = last_type_name(self_type);
        if let Some((path, _)) = &node.trait_
            && let Some(name) = path.segments.last()
        {
            let is_parameter = |ty: &String| {
                node.generics
                    .type_params()
                    .any(|parameter| parameter.ident == ty.as_str())
            };
            let implementer = self_type.clone().filter(|ty| !is_parameter(ty));
            self.declared
                .implemented
                .entry(implementer.unwrap_or_default())
                .or_default()
                .insert(name.ident.to_string());
        }
        for item in &node.items {
            let syn::ImplItem::Fn(function) = item else {
                continue;
            };
            let name = function.sig.ident.to_string();
            if function.sig.receiver().is_some() {
                self.declared.methods.insert(name.clone());
            }
            if let Some(self_type) = &self_type {
                self.declared
                    .type_functions
                    .insert((self_type.clone(), name));
            }
        }
        syn::visit::visit_item_impl(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut records = Vec::new();
        collect_use_records(node, &[], &mut records);
        for record in records {
            if record.is_glob {
                if record.path.contains("io::prelude") {
                    self.imported
                        .extend(IO_PRELUDE_TRAITS.iter().map(|name| name.to_string()));
                }
            } else if let Some(name) = record.path.rsplit("::").next() {
                self.imported.insert(name.to_string());
            }
        }
    }
}

struct ScopeWalker<'e> {
    evaluator: &'e CfgEvaluator,
    file_path: &'e str,
    imported: Arc<BTreeSet<String>>,
    scopes: Vec<Scope>,
    found: CrateUses,
}

impl ScopeWalker<'_> {
    fn within(&mut self, mut scope: Scope, visit: impl FnOnce(&mut Self)) {
        if let Some(outer) = self.scopes.last() {
            if scope.imports.is_empty() {
                scope.imports = Arc::clone(&outer.imports);
            } else if !outer.imports.is_empty() {
                Arc::make_mut(&mut scope.imports).extend(outer.imports.iter().cloned());
            }
        }
        self.scopes.push(scope);
        visit(self);
        self.scopes.pop();
    }

    /// Visits the items of a module, which sees no name of the module around
    /// it.
    fn in_module(&mut self, items: &[syn::Item]) {
        let outer = std::mem::take(&mut self.scopes);
        let scope = self.scope_of_items(items.iter());
        self.within(scope, |walker| {
            walker.read_types(items.iter());
            for item in items {
                walker.visit_item(item);
            }
        });
        self.scopes = outer;
    }

    fn is_enabled(&self, item: &syn::Item) -> bool {
        self.evaluator
            .is_enabled(&CfgExpr::from_attrs(item_attrs(item)))
    }

    fn scope_of_items<'i>(&self, items: impl Iterator<Item = &'i syn::Item>) -> Scope {
        let mut scope = Scope::default();
        for item in items.filter(|item| self.is_enabled(item)) {
            let declared = match item {
                syn::Item::Use(item) => {
                    let mut records = Vec::new();
                    collect_use_records(item, &[], &mut records);
                    for record in records {
                        let path = record.path.trim_start_matches("::");
                        let first = path.split("::").next().unwrap_or_default();
                        if !matches!(first, "crate" | "self" | "super" | "std" | "core" | "alloc") {
                            Arc::make_mut(&mut scope.imports).push(Import {
                                path: path.to_string(),
                                is_glob: record.is_glob,
                            });
                        }
                        if record.is_glob {
                            continue;
                        }
                        let original = record.path.rsplit("::").next().unwrap_or_default();
                        let name = record.alias.unwrap_or_else(|| original.to_string());
                        scope
                            .named
                            .entry(name.clone())
                            .or_default()
                            .insert(record.path.clone());
                        scope.declare(name, TypeName::Import(record.path));
                    }
                    continue;
                }
                syn::Item::ExternCrate(item) => {
                    // `extern crate name;` names what the manifest names.
                    let Some((_, alias)) = &item.rename else {
                        continue;
                    };
                    let path = format!("::{}", item.ident);
                    scope.declare(alias.to_string(), TypeName::Import(path));
                    continue;
                }
                syn::Item::Struct(item) => {
                    scope
                        .structs
                        .insert(item.ident.to_string(), Fields::default());
                    &item.ident
                }
                syn::Item::Enum(item) => &item.ident,
                syn::Item::Union(item) => &item.ident,
                syn::Item::Type(item) => &item.ident,
                syn::Item::Trait(item) => &item.ident,
                syn::Item::TraitAlias(item) => &item.ident,
                syn::Item::Mod(item) => &item.ident,
                _ => continue,
            };
            scope.declare(declared.to_string(), TypeName::Unknown);
        }
        scope
    }

    /// Reads the fields of the structs and the types of the statics among the
    /// items of the innermost scope.
    fn read_types<'i>(&mut self, items: impl Iterator<Item = &'i syn::Item>) {
        let own = self.scopes.len() - 1;
        for item in items {
            let (name, ty) = match item {
                syn::Item::Struct(item) if self.evaluator.attrs_enabled(&item.attrs) => {
                    // A parameter hides a type of the same name.
                    self.scopes.push(Scope::of_generics(&item.generics, true));
                    let fields = item
                        .fields
                        .iter()
                        .enumerate()
                        .map(|(index, field)| {
                            let name = field
                                .ident
                                .as_ref()
                                .map_or_else(|| index.to_string(), ToString::to_string);
                            (name, self.written_type(&field.ty))
                        })
                        .collect();
                    self.scopes.pop();
                    self.scopes[own]
                        .structs
                        .insert(item.ident.to_string(), fields);
                    continue;
                }
                syn::Item::Static(item) if self.evaluator.attrs_enabled(&item.attrs) => {
                    (&item.ident, &item.ty)
                }
                syn::Item::Const(item) if self.evaluator.attrs_enabled(&item.attrs) => {
                    (&item.ident, &item.ty)
                }
                _ => continue,
            };
            let ty = self.written_type(ty);
            self.scopes[own].statics.insert(name.to_string(), ty);
        }
    }

    /// The struct of this file that a name stands for.
    fn struct_here(&self, path: &syn::Path) -> Option<KnownType> {
        let name = path.segments.first().filter(|_| {
            // `Self` has no entry, since what it means depends on the `impl`.
            path.segments.len() == 1 && path.leading_colon.is_none()
        })?;
        let name = name.ident.to_string();
        let (scope, _) = self
            .scopes
            .iter()
            .enumerate()
            .rev()
            .find(|(_, scope)| scope.types.contains_key(&name))
            .filter(|(_, scope)| scope.structs.contains_key(&name))?;
        Some(KnownType::Here { scope, name })
    }

    /// The type of a place: a local, `self`, a static, or a field of one.
    fn place_type(&self, expr: &syn::Expr) -> Option<KnownType> {
        match expr {
            syn::Expr::Paren(paren) => self.place_type(&paren.expr),
            syn::Expr::Group(group) => self.place_type(&group.expr),
            syn::Expr::Reference(reference) => self.place_type(&reference.expr),
            syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
                self.place_type(&unary.expr)
            }
            syn::Expr::Path(path) if path.qself.is_none() => {
                let name = path.path.get_ident()?.to_string();
                if name == "self" {
                    return self
                        .scopes
                        .iter()
                        .rev()
                        .find_map(|scope| scope.self_type.clone())?;
                }
                if let Some(local) = self.local(&name) {
                    return local.clone();
                }
                self.scopes
                    .iter()
                    .rev()
                    .find_map(|scope| scope.statics.get(&name))?
                    .clone()
            }
            syn::Expr::Field(field) => {
                let KnownType::Here { scope, name } = self.place_type(&field.base)? else {
                    return None;
                };
                let member = match &field.member {
                    syn::Member::Named(name) => name.to_string(),
                    syn::Member::Unnamed(index) => index.index.to_string(),
                };
                self.scopes
                    .get(scope)?
                    .structs
                    .get(&name)?
                    .get(&member)?
                    .clone()
            }
            _ => None,
        }
    }

    /// The type of the value a local is initialized with.
    fn value_type(&self, expr: &syn::Expr) -> Option<KnownType> {
        if let Some(constructed) = self.constructed_type(expr) {
            return Some(KnownType::Foreign(constructed));
        }
        match expr {
            // The clone of a pointer points to the same value.
            syn::Expr::MethodCall(call) if call.method == "clone" => {
                self.place_type(&call.receiver)
            }
            expr => self.place_type(expr),
        }
    }

    /// The type of the workspace that a path may name.
    fn local_type(&self, path: &syn::Path) -> Option<CalledOn> {
        let first = path.segments.first()?.ident.to_string();
        let mut name = path.segments.last()?.ident.to_string();
        if path.leading_colon.is_some() || name == "Self" || !name.starts_with(char::is_uppercase) {
            return None;
        }
        let known = self
            .scopes
            .iter()
            .rev()
            .find_map(|scope| scope.types.get(&first));
        let library = match known {
            Some(TypeName::Unknown) => None,
            Some(TypeName::Import(import)) => {
                if path.segments.len() == 1 {
                    name = import.rsplit("::").next()?.to_string();
                }
                let start = import.split("::").find(|segment| !segment.is_empty())?;
                (!self.declares(start)).then(|| start.to_string())
            }
            None if path.segments.len() > 1 => Some(first),
            None => return None,
        };
        let library = library.filter(|name| !matches!(name.as_str(), "crate" | "self" | "super"));
        Some(CalledOn::LocalType { name, library })
    }

    /// Whether an item of a scope around the code has the name.
    fn declares(&self, name: &str) -> bool {
        self.scopes
            .iter()
            .any(|scope| scope.types.get(name) == Some(&TypeName::Unknown))
    }

    /// The path of a macro that an attribute or a derive names. A name without
    /// a path has to be imported, and from one other crate only: the standard
    /// library's traits of the same name are no macros.
    fn macro_path(&self, path: &syn::Path) -> Option<String> {
        let Some(name) = path.get_ident() else {
            return self.crate_path(path);
        };
        let name = name.to_string();
        let paths = self
            .scopes
            .iter()
            .rev()
            .find_map(|scope| scope.named.get(&name))?;
        let mut paths = paths.iter().filter(|path| {
            path.contains("::")
                && !matches!(path.split("::").next(), Some("std" | "core" | "alloc"))
        });
        let only = paths.next().filter(|_| paths.next().is_none())?;
        Some(only.trim_start_matches("::").to_string())
    }

    /// Records the derives and the attribute macros on an item.
    fn read_attributes(&mut self, attrs: &[syn::Attribute], item: &str) {
        let mut derived = false;
        for meta in self.evaluator.applied_attrs(attrs) {
            let mut add = |kind, path: &syn::Path| {
                if let Some(resolved) = self.macro_path(path) {
                    self.found.macros.push(MacroUse {
                        kind,
                        path: resolved,
                        item: item.to_string(),
                        position: position_from_span(self.file_path, path.span()),
                    });
                }
            };
            if !meta.path().is_ident("derive") {
                // After a derive, a plain name may be an attribute that the
                // derive reads (`#[command(..)]` for `clap::Parser`).
                if !derived || meta.path().segments.len() > 1 {
                    add("attribute-macro", meta.path());
                }
                continue;
            }
            derived = true;
            if let syn::Meta::List(list) = &meta
                && let Ok(derives) =
                    list.parse_args_with(Punctuated::<syn::Path, syn::Token![,]>::parse_terminated)
            {
                for path in &derives {
                    add("derive", path);
                }
            }
        }
    }

    /// The path of a type with its first segment replaced by what it stands
    /// for, so that it starts with the name of a crate. `None` for a type of
    /// the analyzed crate and for a name with no import.
    fn crate_path(&self, path: &syn::Path) -> Option<String> {
        let mut segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        if path.leading_colon.is_some() {
            return (segments.len() > 1).then(|| segments.join("::"));
        }
        // An import may start with a name that is itself imported.
        let mut depth = self.scopes.len();
        for _ in 0..8 {
            if matches!(segments[0].as_str(), "crate" | "self" | "super" | "Self") {
                return None;
            }
            let found = self.scopes[..depth]
                .iter()
                .enumerate()
                .rev()
                .find_map(|(at, scope)| scope.types.get(&segments[0]).map(|name| (at, name)));
            let Some((at, name)) = found else {
                return (segments.len() > 1).then(|| segments.join("::"));
            };
            let TypeName::Import(import) = name else {
                return None;
            };
            let absolute = import.starts_with("::");
            let mut full: Vec<String> = import
                .split("::")
                .filter(|segment| !segment.is_empty())
                .map(str::to_string)
                .collect();
            // `use toodee;` binds the crate under its own name.
            let names_itself = full.len() == 1 && full[0] == segments[0];
            full.extend(segments.drain(1..));
            segments = full;
            if absolute || names_itself {
                return (segments.len() > 1).then(|| segments.join("::"));
            }
            // `use time::time;` starts with the crate, not with itself.
            depth = if import.split("::").next() == import.rsplit("::").next() {
                at
            } else {
                at + 1
            };
        }
        None
    }

    fn written_type(&self, ty: &syn::Type) -> Option<KnownType> {
        match ty {
            syn::Type::Reference(reference) => self.written_type(&reference.elem),
            syn::Type::Paren(paren) => self.written_type(&paren.elem),
            syn::Type::Group(group) => self.written_type(&group.elem),
            syn::Type::Path(path) if path.qself.is_none() => {
                if let Some(pointee) = self.pointee(&path.path) {
                    return self.written_type(pointee).map(|known| match known {
                        KnownType::Foreign(receiver) => KnownType::Foreign(ReceiverType {
                            behind_pointer: true,
                            ..receiver
                        }),
                        here => here,
                    });
                }
                if path.path.is_ident("Self") {
                    return self
                        .scopes
                        .iter()
                        .rev()
                        .find_map(|scope| scope.self_type.clone())?;
                }
                if let Some(here) = self.struct_here(&path.path) {
                    return Some(here);
                }
                Some(KnownType::Foreign(ReceiverType {
                    path: self.crate_path(&path.path)?,
                    behind_pointer: false,
                    constructor: None,
                }))
            }
            _ => None,
        }
    }

    /// The `T` of the standard library's `Arc<T>`, `MutexGuard<'_, T>` and the
    /// like.
    fn pointee<'t>(&self, path: &'t syn::Path) -> Option<&'t syn::Type> {
        let last = path.segments.last()?;
        if !POINTERS.contains(&last.ident.to_string().as_str()) {
            return None;
        }
        let is_std = match self.crate_path(path) {
            Some(full) => matches!(full.split("::").next(), Some("std" | "alloc")),
            // `Box` needs no import.
            None => {
                path.segments.len() == 1
                    && last.ident == "Box"
                    && !self
                        .scopes
                        .iter()
                        .any(|scope| scope.types.contains_key("Box"))
            }
        };
        let syn::PathArguments::AngleBracketed(arguments) = &last.arguments else {
            return None;
        };
        match arguments.args.last() {
            Some(syn::GenericArgument::Type(ty)) if is_std => Some(ty),
            _ => None,
        }
    }

    /// The type of `Type::constructor(..)`, looking through `?`, `unwrap`
    /// and `expect`.
    fn constructed_type(&self, expr: &syn::Expr) -> Option<ReceiverType> {
        match expr {
            syn::Expr::Paren(paren) => self.constructed_type(&paren.expr),
            syn::Expr::Group(group) => self.constructed_type(&group.expr),
            syn::Expr::Reference(reference) => self.constructed_type(&reference.expr),
            syn::Expr::Try(attempt) => self.constructed_type(&attempt.expr)?.unwrapped(),
            syn::Expr::MethodCall(call) if call.method == "unwrap" || call.method == "expect" => {
                self.constructed_type(&call.receiver)?.unwrapped()
            }
            syn::Expr::Call(call) => {
                let syn::Expr::Path(function) = &*call.func else {
                    return None;
                };
                if function.qself.is_some() {
                    return None;
                }
                let mut path = function.path.clone();
                let function = path.segments.pop()?.ident.to_string();
                path.segments.pop_punct();
                let last = path.segments.last()?.ident.to_string();
                if !last.starts_with(char::is_uppercase) {
                    return None;
                }
                Some(ReceiverType {
                    path: self.crate_path(&path)?,
                    behind_pointer: false,
                    constructor: Some(Constructor {
                        function,
                        unwrapped: false,
                    }),
                })
            }
            _ => None,
        }
    }

    fn bind(&mut self, name: String, receiver: Option<KnownType>) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.locals.insert(name, receiver);
        }
    }

    /// Binds the names of a pattern. Only a plain name takes the type of the
    /// whole value; the type of any other is not known.
    fn bind_pattern(&mut self, pattern: &syn::Pat, receiver: Option<KnownType>) {
        match pattern {
            syn::Pat::Ident(ident) if ident.subpat.is_none() => {
                self.bind(ident.ident.to_string(), receiver);
            }
            syn::Pat::Type(typed) => {
                let receiver = self.written_type(&typed.ty);
                self.bind_pattern(&typed.pat, receiver);
            }
            syn::Pat::Paren(paren) => self.bind_pattern(&paren.pat, receiver),
            other => {
                struct Names(Vec<String>);
                impl<'ast> Visit<'ast> for Names {
                    fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
                        self.0.push(node.ident.to_string());
                        syn::visit::visit_pat_ident(self, node);
                    }
                }
                let mut names = Names(Vec::new());
                names.visit_pat(other);
                for name in names.0 {
                    self.bind(name, None);
                }
            }
        }
    }

    /// The binding of a name, with its type when that is known.
    fn local(&self, name: &str) -> Option<&Option<KnownType>> {
        for scope in self.scopes.iter().rev() {
            if let Some(receiver) = scope.locals.get(name) {
                return Some(receiver);
            }
            if scope.is_item {
                return None;
            }
        }
        None
    }

    fn visit_function(&mut self, signature: &syn::Signature, block: &syn::Block) {
        self.within(Scope::of_generics(&signature.generics, true), |walker| {
            for input in &signature.inputs {
                if let syn::FnArg::Typed(typed) = input {
                    let receiver = walker.written_type(&typed.ty);
                    walker.bind_pattern(&typed.pat, receiver);
                }
            }
            walker.visit_block(block);
        });
    }
}

impl ReceiverType {
    fn unwrapped(mut self) -> Option<Self> {
        let constructor = self.constructor.as_mut()?;
        if constructor.unwrapped {
            return None;
        }
        constructor.unwrapped = true;
        Some(self)
    }
}

impl Scope {
    fn declare(&mut self, name: String, declared: TypeName) {
        match self.types.get(&name) {
            Some(known) if *known != declared => {
                self.types.insert(name, TypeName::Unknown);
            }
            Some(_) => {}
            None => {
                self.types.insert(name, declared);
            }
        }
    }

    fn of_generics(generics: &syn::Generics, is_item: bool) -> Self {
        let mut scope = Self {
            is_item,
            ..Self::default()
        };
        for parameter in generics.type_params() {
            scope.declare(parameter.ident.to_string(), TypeName::Unknown);
        }
        scope
    }
}

impl<'ast> Visit<'ast> for ScopeWalker<'_> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        if self.is_enabled(node) {
            self.read_attributes(item_attrs(node), &item_name(node));
            syn::visit::visit_item(self, node);
        }
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if let Some((_, items)) = &node.content {
            self.in_module(items);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.visit_function(&node.sig, &node.block);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        self.within(Scope::of_generics(&node.generics, true), |walker| {
            let self_type = walker.written_type(&node.self_ty);
            if let Some(scope) = walker.scopes.last_mut() {
                scope.self_type = Some(self_type);
            }
            syn::visit::visit_item_impl(walker, node);
        });
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        let mut scope = Scope::of_generics(&node.generics, true);
        scope.self_type = Some(None);
        self.within(scope, |walker| syn::visit::visit_item_trait(walker, node));
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.read_attributes(&node.attrs, &node.sig.ident.to_string());
        self.visit_function(&node.sig, &node.block);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.read_attributes(&node.attrs, &node.sig.ident.to_string());
        if let Some(block) = &node.default {
            self.visit_function(&node.sig, block);
        }
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        let items = || {
            node.stmts.iter().filter_map(|statement| match statement {
                syn::Stmt::Item(item) => Some(item),
                _ => None,
            })
        };
        let scope = self.scope_of_items(items());
        self.within(scope, |walker| {
            walker.read_types(items());
            syn::visit::visit_block(walker, node);
        });
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        let mut receiver = None;
        if let Some(init) = &node.init {
            self.visit_expr(&init.expr);
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
            }
            receiver = self.value_type(&init.expr);
        }
        self.bind_pattern(&node.pat, receiver);
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        self.visit_expr(&node.expr);
        self.bind_pattern(&node.pat, None);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.within(Scope::default(), |walker| {
            walker.visit_expr(&node.cond);
            walker.visit_block(&node.then_branch);
        });
        if let Some((_, otherwise)) = &node.else_branch {
            self.visit_expr(otherwise);
        }
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.within(Scope::default(), |walker| {
            syn::visit::visit_expr_while(walker, node);
        });
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.visit_expr(&node.expr);
        self.within(Scope::default(), |walker| {
            walker.bind_pattern(&node.pat, None);
            walker.visit_block(&node.body);
        });
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        self.within(Scope::default(), |walker| {
            walker.bind_pattern(&node.pat, None);
            syn::visit::visit_arm(walker, node);
        });
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        self.within(Scope::default(), |walker| {
            for input in &node.inputs {
                walker.bind_pattern(input, None);
            }
            walker.visit_expr(&node.body);
        });
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // `println!("{}", grid.num_rows())` evaluates its arguments where it
        // stands. Arguments that are not expressions are left out.
        if let Ok(arguments) =
            node.parse_body_with(Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated)
        {
            self.within(Scope::default(), |walker| {
                for argument in &arguments {
                    walker.visit_expr(argument);
                }
            });
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        let on = match self.place_type(&node.receiver) {
            Some(KnownType::Foreign(receiver)) => CalledOn::Type(receiver),
            Some(KnownType::Here { .. }) => CalledOn::Unknown,
            None => self
                .foreign_value(&node.receiver)
                .map_or(CalledOn::Unknown, CalledOn::Value),
        };
        // Without a type, a method of the standard library may be meant.
        if matches!(on, CalledOn::Type(_)) || !STD_METHODS.contains(method.as_str()) {
            self.record(
                node.span(),
                method,
                node.receiver.to_token_stream().to_string(),
                on,
            );
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*node.func
            && function.qself.is_none()
            && function.path.segments.len() > 1
        {
            let mut path = function.path.clone();
            if let Some(name) = path.segments.pop() {
                path.segments.pop_punct();
                if let Some(on) = self.local_type(&path) {
                    let name = name.ident.to_string();
                    self.record(node.span(), name, String::new(), on);
                }
            }
        }
        syn::visit::visit_expr_call(self, node);
    }
}

impl ScopeWalker<'_> {
    /// Records a call. One that is not on a known type matters only when an
    /// import can bring a trait into scope.
    fn record(
        &mut self,
        span: proc_macro2::Span,
        method: String,
        receiver_text: String,
        on: CalledOn,
    ) {
        let imports = self
            .scopes
            .last()
            .map(|scope| Arc::clone(&scope.imports))
            .unwrap_or_default();
        if imports.is_empty() && !matches!(on, CalledOn::Type(_)) {
            return;
        }
        let start = span.start();
        self.found.calls.push(TypedReceiverCall {
            line: start.line,
            column: start.column + 1,
            method,
            receiver_text,
            on,
            imported: Arc::clone(&self.imported),
            imports,
        });
    }

    /// The path of a constant or a static that another crate declares.
    fn foreign_value(&self, expr: &syn::Expr) -> Option<String> {
        match expr {
            syn::Expr::Paren(paren) => self.foreign_value(&paren.expr),
            syn::Expr::Group(group) => self.foreign_value(&group.expr),
            syn::Expr::Reference(reference) => self.foreign_value(&reference.expr),
            syn::Expr::Path(path) if path.qself.is_none() => {
                if let Some(name) = path.path.get_ident()
                    && self.local(&name.to_string()).is_some()
                {
                    return None;
                }
                self.crate_path(&path.path)
            }
            _ => None,
        }
    }
}

fn item_name(item: &syn::Item) -> String {
    let ident = match item {
        syn::Item::Enum(item) => &item.ident,
        syn::Item::Fn(item) => &item.sig.ident,
        syn::Item::Mod(item) => &item.ident,
        syn::Item::Static(item) => &item.ident,
        syn::Item::Struct(item) => &item.ident,
        syn::Item::Trait(item) => &item.ident,
        syn::Item::Union(item) => &item.ident,
        syn::Item::Impl(item) => return last_type_name(&item.self_ty).unwrap_or_default(),
        _ => return String::new(),
    };
    ident.to_string()
}

/// What the source of a crate says about one of its types.
#[derive(Debug, Clone, Default)]
struct TypeFacts {
    /// The methods with a `self` that `impl Type` blocks declare.
    inherent: BTreeSet<String>,
    /// The methods with a `self` the type has from a trait, with the traits.
    from_traits: BTreeMap<String, BTreeSet<String>>,
    /// What each function of the type returns.
    returns: BTreeMap<String, Returned>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Returned {
    /// The type itself.
    Type,
    /// The type in a `Result` or an `Option`.
    Wrapped,
    Other,
}

impl TypeFacts {
    fn is_empty(&self) -> bool {
        self.inherent.is_empty() && self.from_traits.is_empty() && self.returns.is_empty()
    }

    /// Whether the constructor of a receiver, if it has one, gives the type.
    fn makes_the_type(&self, receiver: &ReceiverType) -> bool {
        receiver.constructor.as_ref().is_none_or(|constructor| {
            let returned = match self.returns.get(&constructor.function) {
                Some(returned) => *returned,
                // The traits `Default` and `From` return the type, also from
                // an implementation that a derive or a macro writes.
                None if matches!(constructor.function.as_str(), "default" | "from") => {
                    Returned::Type
                }
                None => Returned::Other,
            };
            returned
                == if constructor.unwrapped {
                    Returned::Wrapped
                } else {
                    Returned::Type
                }
        })
    }

    fn has_method(&self, call: &TypedReceiverCall) -> bool {
        // A trait out of scope does not take part in the call, so the method
        // is then one of another trait that has the same name for it.
        let in_scope =
            |name: &String| call.imported.contains(name) || PRELUDE_TRAITS.contains(&name.as_str());
        self.inherent.contains(&call.method)
            || self
                .from_traits
                .get(&call.method)
                .is_some_and(|traits| traits.iter().any(in_scope))
    }
}

/// The derives and attribute macros of a file as usages, for those that a
/// dependency provides.
pub(crate) fn macro_usages(
    uses: &CrateUses,
    package_path: &str,
    file: &str,
    purls: &CratePurls,
) -> Vec<rusi_schema::LibraryUsage> {
    let owner = purls.owner(package_path, file);
    uses.macros
        .iter()
        .filter(|used| {
            let purl = purls.external(&used.path, file, NameStyle::Source, &|_, _| true);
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
                        &used.path,
                        &format!("{}:{}", position.line, position.column),
                    ],
                ),
                kind: used.kind.to_string(),
                name: used.path.clone(),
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

/// Names the type or the trait on every call record of a workspace file that
/// the sources of a dependency confirm.
pub(crate) fn attribute_typed_receivers(
    analyzed_files: &mut [AnalyzedFile],
    purls: &CratePurls,
    metadata: &Metadata,
) {
    let mut attribution = Attribution::new(analyzed_files, purls, metadata);
    let answers: Vec<Vec<Option<Answer>>> = analyzed_files
        .iter()
        .map(|analyzed| {
            let calls = analyzed.crate_uses.calls.iter();
            calls
                .map(|call| attribution.name(&analyzed.file.path, call))
                .collect()
        })
        .collect();
    let methods = attribution.methods_of_others(answers.iter().flatten().flatten());
    for (analyzed, answers) in analyzed_files.iter_mut().zip(answers) {
        let mut confirmed: HashMap<(usize, usize, &str, &str), String> = HashMap::default();
        for (call, answer) in analyzed.crate_uses.calls.iter().zip(answers) {
            if let Some(answer) = answer
                && !answer
                    .unless
                    .iter()
                    .any(|package| methods.contains(&(package.clone(), call.method.clone())))
            {
                let path = answer.path;
                confirmed.insert(
                    (call.line, call.column, &call.method, &call.receiver_text),
                    path,
                );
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
            // Every call of an expansion has the position of the invocation.
            if call.expanded_from.is_some() || call.is_macro_call {
                continue;
            }
            let (method, receiver) = match (&call.method_name, &call.receiver_text) {
                (Some(method), Some(receiver)) => (method.as_str(), receiver.as_str()),
                (None, _) => (call.callee_text.rsplit("::").next().unwrap_or_default(), ""),
                _ => continue,
            };
            call.receiver_crate_type = confirmed
                .get(&(call.position.line, call.position.column, method, receiver))
                .cloned();
        }
    }
}

/// The path of the type or the trait whose function a call means.
struct Answer {
    path: String,
    method: String,
    /// The answer holds unless one of these has a method of that name too.
    unless: Vec<PackageId>,
}

/// Decides which crate the calls of the workspace mean.
struct Attribution<'m> {
    purls: &'m CratePurls,
    metadata: &'m Metadata,
    declared: Declared,
    facts: HashMap<PackageId, BTreeMap<String, TypeFacts>>,
    traits: DependencyTraits<'m>,
}

impl<'m> Attribution<'m> {
    fn new(files: &[AnalyzedFile], purls: &'m CratePurls, metadata: &'m Metadata) -> Self {
        let mut attribution = Self {
            purls,
            metadata,
            declared: Declared::default(),
            facts: HashMap::default(),
            traits: DependencyTraits::new(metadata, []),
        };
        // The types to read about, for each crate whose sources are needed.
        let mut wanted: BTreeMap<PackageId, BTreeSet<String>> = BTreeMap::new();
        for analyzed in files {
            let declared = &analyzed.crate_uses.declared;
            let all = &mut attribution.declared;
            all.types.extend(declared.types.iter().cloned());
            all.aliases.extend(declared.aliases.iter().cloned());
            for (from, to) in [
                (&declared.trait_functions, &mut all.trait_functions),
                (&declared.implemented, &mut all.implemented),
            ] {
                for (key, names) in from {
                    to.entry(key.clone())
                        .or_default()
                        .extend(names.iter().cloned());
                }
            }
            all.methods.extend(declared.methods.iter().cloned());
            all.type_functions
                .extend(declared.type_functions.iter().cloned());
            // The functions that a macro of the workspace writes.
            for function in &analyzed.functions {
                if let Some(receiver) = &function.declaration.receiver {
                    let name = &function.declaration.name;
                    if function.params.first().is_some_and(|first| first == "self") {
                        all.methods.insert(name.clone());
                    }
                    if let Some(ty) = crate::bare_type_token(receiver) {
                        all.type_functions.insert((ty, name.clone()));
                    }
                }
            }
            let file = &analyzed.file.path;
            let mut seen: Vec<*const Vec<Import>> = Vec::new();
            for call in &analyzed.crate_uses.calls {
                if let CalledOn::Type(receiver) = &call.on
                    && let Some((package, name)) = attribution.crate_and_type(file, receiver)
                {
                    wanted.entry(package).or_default().insert(name);
                }
                if seen.contains(&Arc::as_ptr(&call.imports)) {
                    continue;
                }
                seen.push(Arc::as_ptr(&call.imports));
                for import in call.imports.iter() {
                    let name = import.path.rsplit("::").next().unwrap_or_default();
                    if (import.is_glob || name.starts_with(char::is_uppercase))
                        && let Some(package) = attribution.dependency(file, &import.path)
                    {
                        wanted.entry(package).or_default();
                    }
                }
            }
        }
        let wanted: Vec<(PackageId, BTreeSet<String>)> = wanted.into_iter().collect();
        let read = crate::parallel_map_collect(&wanted, |(package, types)| {
            let source = PackageSource::read(metadata, package);
            let facts = read_type_facts(&source, types);
            (source, facts)
        });
        let mut sources = Vec::with_capacity(wanted.len());
        for ((package, _), (source, facts)) in wanted.into_iter().zip(read) {
            attribution.facts.insert(package.clone(), facts);
            sources.push((package, source));
        }
        attribution.traits = DependencyTraits::new(metadata, sources);
        attribution.read_types_of_other_crates();
        attribution
    }

    /// Reads about the types that a crate only passes on, from the crate that
    /// declares them. The type keeps the name of the crate the code uses.
    fn read_types_of_other_crates(&mut self) {
        let mut missing: Vec<(PackageId, String)> = self
            .facts
            .iter()
            .flat_map(|(package, types)| {
                types
                    .iter()
                    .filter(|(_, facts)| facts.is_empty())
                    .map(|(name, _)| (package.clone(), name.clone()))
            })
            .collect();
        missing.sort();
        let mut elsewhere: BTreeMap<PackageId, BTreeSet<String>> = BTreeMap::new();
        let mut origins = Vec::new();
        for (package, name) in missing {
            if let Some((origin, declared)) = self.traits.find_type(&package, &name)
                && origin != package
            {
                elsewhere
                    .entry(origin.clone())
                    .or_default()
                    .insert(declared.clone());
                origins.push(((package, name), (origin, declared)));
            }
        }
        let read: BTreeMap<PackageId, BTreeMap<String, TypeFacts>> = elsewhere
            .into_iter()
            .map(|(package, types)| {
                let facts = self
                    .traits
                    .with_source(&package, |source| read_type_facts(source, &types));
                (package, facts)
            })
            .collect();
        for ((package, name), (origin, declared)) in origins {
            if let Some(facts) = read.get(&origin).and_then(|types| types.get(&declared)) {
                self.facts
                    .entry(package)
                    .or_default()
                    .insert(name, facts.clone());
            }
        }
    }

    /// The package a path of another crate starts with. The functions of a
    /// workspace crate are resolved like local ones, so it gives none.
    fn dependency(&self, file: &str, path: &str) -> Option<PackageId> {
        let package = self.purls.dependency(file, path.split("::").next()?)?;
        (!self.metadata.workspace_members.contains(package)).then(|| package.clone())
    }

    fn is_in_workspace(&self, file: &str, name: &str) -> bool {
        match self.purls.dependency(file, name) {
            Some(package) => self.metadata.workspace_members.contains(package),
            None => self.purls.is_own_crate(file, name),
        }
    }

    fn crate_and_type(&self, file: &str, receiver: &ReceiverType) -> Option<(PackageId, String)> {
        let package = self.dependency(file, &receiver.path)?;
        Some((package, receiver.path.rsplit("::").next()?.to_string()))
    }

    /// The methods that the packages an answer excludes do have.
    fn methods_of_others<'a>(
        &self,
        answers: impl Iterator<Item = &'a Answer>,
    ) -> BTreeSet<(PackageId, String)> {
        let mut questions: BTreeMap<PackageId, BTreeSet<String>> = BTreeMap::new();
        for answer in answers {
            for package in &answer.unless {
                questions
                    .entry(package.clone())
                    .or_default()
                    .insert(answer.method.clone());
            }
        }
        let questions: Vec<(PackageId, BTreeSet<String>)> = questions.into_iter().collect();
        crate::parallel_map_collect(&questions, |(package, methods)| {
            let source = PackageSource::read(self.metadata, package);
            methods
                .iter()
                .filter(|method| source.has_function(method))
                .map(|method| (package.clone(), method.clone()))
                .collect::<Vec<_>>()
        })
        .into_iter()
        .flatten()
        .collect()
    }

    /// The type or the trait whose function a call means.
    fn name(&mut self, file: &str, call: &TypedReceiverCall) -> Option<Answer> {
        let certain = |path: String| Answer {
            path,
            method: call.method.clone(),
            unless: Vec::new(),
        };
        match &call.on {
            CalledOn::Unknown => self.trait_method(file, call, None),
            CalledOn::LocalType { name, library } => {
                let is_local = library
                    .as_ref()
                    .is_none_or(|library| self.is_in_workspace(file, library));
                is_local
                    .then(|| self.trait_function(file, call, name))
                    .flatten()
                    .map(certain)
            }
            CalledOn::Value(path) => {
                let package = self.dependency(file, path);
                self.trait_method(file, call, package.as_ref())
            }
            CalledOn::Type(receiver) => {
                // `arc.clone()` clones the pointer.
                if receiver.behind_pointer && STD_CHAIN_METHODS.contains(&call.method.as_str()) {
                    return None;
                }
                let Some((package, name)) = self.crate_and_type(file, receiver) else {
                    return self.trait_method(file, call, None);
                };
                let facts = self.facts.get(&package).and_then(|types| types.get(&name));
                let is_the_type = facts.is_some_and(|facts| facts.makes_the_type(receiver));
                if is_the_type && facts.is_some_and(|facts| facts.has_method(call)) {
                    return Some(certain(receiver.path.clone()));
                }
                let is_the_type = is_the_type
                    || receiver.constructor.as_ref().is_none_or(|constructor| {
                        // `Sha256::new()` is a function of the trait `Digest`.
                        !constructor.unwrapped
                            && self
                                .imported_trait(file, &call.imports, |declaration| {
                                    declaration.functions.contains(&constructor.function)
                                })
                                .is_some_and(|(_, declaration)| {
                                    declaration.constructors.contains(&constructor.function)
                                })
                    });
                if !is_the_type {
                    return self.trait_method(file, call, None);
                }
                self.trait_method_of(file, call, &package, &receiver.path)
            }
        }
    }

    /// The one trait among the imports that `declares` accepts, with the path
    /// the import gives it. `None` when there are two.
    fn imported_trait(
        &mut self,
        file: &str,
        imports: &[Import],
        declares: impl Fn(&TraitDeclaration) -> bool,
    ) -> Option<(String, Arc<TraitDeclaration>)> {
        let mut found: Option<(String, Arc<TraitDeclaration>)> = None;
        for import in imports {
            let Some(package) = self.dependency(file, &import.path) else {
                continue;
            };
            let mut segments: Vec<String> = import.path.split("::").map(str::to_string).collect();
            let candidates: Vec<(String, Arc<TraitDeclaration>)> = if import.is_glob {
                self.traits
                    .exported(&package, &segments.split_off(1))
                    .iter()
                    .map(|declaration| {
                        let path = format!("{}::{}", import.path, declaration.name);
                        (path, Arc::clone(declaration))
                    })
                    .collect()
            } else if segments.len() > 1 {
                let name = segments.last().map(String::as_str).unwrap_or_default();
                self.traits
                    .find(&package, name)
                    .map(|declaration| (import.path.clone(), declaration))
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            };
            for (path, declaration) in candidates {
                if !declares(&declaration) {
                    continue;
                }
                match &found {
                    Some((_, known)) if *known != declaration => return None,
                    Some(_) => {}
                    None => found = Some((path, declaration)),
                }
            }
        }
        found
    }

    /// The imported trait whose method a call on a value of an unknown type
    /// means. Besides the one trait, nothing may have a method of
    /// that name: not the standard library, the workspace, or another
    /// dependency of the calling package. `value_of` is the crate that declares
    /// the value, when that is known; a method of a third crate is then out of
    /// the question if the trait comes from the same crate.
    fn trait_method(
        &mut self,
        file: &str,
        call: &TypedReceiverCall,
        value_of: Option<&PackageId>,
    ) -> Option<Answer> {
        let method = call.method.as_str();
        if STD_METHODS.contains(method)
            || self.declared.methods.contains(method)
            || self.declared.trait_functions.contains_key(method)
        {
            return None;
        }
        let (path, declaration) = self.imported_trait(file, &call.imports, |declaration| {
            declaration.methods.contains(method)
        })?;
        let import = self.dependency(file, &path)?;
        let unless = if value_of == Some(&import) {
            Vec::new()
        } else {
            self.purls
                .dependencies(file)
                .filter(|package| {
                    **package != import
                        && package.repr != declaration.package
                        && !self.metadata.workspace_members.contains(package)
                })
                .cloned()
                .collect()
        };
        Some(Answer {
            path,
            method: method.to_string(),
            unless,
        })
    }

    /// The path of the type or the imported trait whose method a call on a value
    /// of a type of `package` means, when only the trait shows it. The type cannot have methods of a third crate, unless
    /// a trait of the standard library or of the workspace has them.
    fn trait_method_of(
        &mut self,
        file: &str,
        call: &TypedReceiverCall,
        package: &PackageId,
        type_path: &str,
    ) -> Option<Answer> {
        let method = call.method.as_str();
        if STD_TRAIT_FUNCTIONS.contains(method)
            || self.declared.trait_functions.contains_key(method)
        {
            return None;
        }
        let (path, declaration) = self.imported_trait(file, &call.imports, |declaration| {
            declaration.methods.contains(method)
        })?;
        let import = self.dependency(file, &path)?;
        let same = import == *package || declaration.package == package.repr;
        Some(Answer {
            // The type is what the code writes, so it is right also when it is
            // an alias of a type with a method of its own.
            path: if import == *package {
                type_path.to_string()
            } else {
                path
            },
            method: method.to_string(),
            unless: if same {
                Vec::new()
            } else {
                vec![package.clone()]
            },
        })
    }

    /// The path of the imported trait whose function a call on a type of the
    /// workspace means, as in `Args::parse()`.
    fn trait_function(&mut self, file: &str, call: &TypedReceiverCall, ty: &str) -> Option<String> {
        let function = call.method.as_str();
        let declared = &self.declared;
        if !declared.types.contains(ty)
            || declared.aliases.contains(ty)
            || declared.implements_function(ty, function)
            || declared
                .type_functions
                .contains(&(ty.to_string(), function.to_string()))
            || STD_TRAIT_FUNCTIONS.contains(function)
        {
            return None;
        }
        self.imported_trait(file, &call.imports, |declaration| {
            declaration.methods.contains(function) || declaration.functions.contains(function)
        })
        .map(|(path, _)| path)
    }
}

/// Reads what the sources of a crate say about `types`. Only the files that
/// can hold an answer are parsed; one that cannot be parsed answers nothing.
fn read_type_facts(
    source: &PackageSource,
    types: &BTreeSet<String>,
) -> BTreeMap<String, TypeFacts> {
    if types.is_empty() {
        return BTreeMap::new();
    }
    let mut reader = FactReader {
        types,
        // A type without an answer keeps an empty one.
        facts: types
            .iter()
            .map(|name| (name.clone(), TypeFacts::default()))
            .collect(),
        implemented: BTreeSet::new(),
        provided: BTreeMap::new(),
    };
    for text in source.files.iter().map(|file| file.text.as_str()) {
        if text.contains("impl") && types.iter().any(|name| text.contains(name.as_str())) {
            reader.read(text, Reading::Impls);
        }
    }
    // The methods a trait of the crate provides belong to the types that
    // implement it.
    let traits: BTreeSet<String> = reader
        .implemented
        .iter()
        .map(|(name, _)| format!("trait {name}"))
        .collect();
    for text in source.files.iter().map(|file| file.text.as_str()) {
        if traits.iter().any(|name| text.contains(name.as_str())) {
            reader.read(text, Reading::Traits);
        }
    }
    for (name, ty) in &reader.implemented {
        if let Some(methods) = reader.provided.get(name) {
            let facts = reader.facts.entry(ty.clone()).or_default();
            for method in methods {
                facts
                    .from_traits
                    .entry(method.clone())
                    .or_default()
                    .insert(name.clone());
            }
        }
    }
    reader.facts
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    Impls,
    Traits,
}

struct FactReader<'t> {
    types: &'t BTreeSet<String>,
    facts: BTreeMap<String, TypeFacts>,
    /// The traits implemented on the types, as `(trait, type)`, without those
    /// of the standard library.
    implemented: BTreeSet<(String, String)>,
    /// The methods each trait of the crate has a body for.
    provided: BTreeMap<String, BTreeSet<String>>,
}

impl FactReader<'_> {
    fn read(&mut self, text: &str, reading: Reading) {
        if let Ok(file) = syn::parse_file(text) {
            self.read_items(&file.items, reading);
        }
    }

    fn read_items(&mut self, items: &[syn::Item], reading: Reading) {
        for item in items {
            match item {
                syn::Item::Mod(module) => {
                    if let Some((_, items)) = &module.content {
                        self.read_items(items, reading);
                    }
                }
                syn::Item::Impl(item) if reading == Reading::Impls => self.read_impl(item),
                syn::Item::Trait(item) if reading == Reading::Traits => {
                    let provided = self.provided.entry(item.ident.to_string()).or_default();
                    for item in &item.items {
                        if let syn::TraitItem::Fn(function) = item
                            && function.default.is_some()
                            && function.sig.receiver().is_some()
                        {
                            provided.insert(function.sig.ident.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn read_impl(&mut self, item: &syn::ItemImpl) {
        let mut self_type = &*item.self_ty;
        while let syn::Type::Reference(reference) = self_type {
            self_type = &reference.elem;
        }
        let Some(name) = last_type_name(self_type).filter(|name| self.types.contains(name)) else {
            return;
        };
        let trait_name = item
            .trait_
            .as_ref()
            .and_then(|(path, _)| path.segments.last())
            .map(|last| last.ident.to_string());
        if let Some(trait_name) = &trait_name
            && !STD_TRAITS.contains(&trait_name.as_str())
        {
            self.implemented.insert((trait_name.clone(), name.clone()));
        }
        let facts = self.facts.entry(name.clone()).or_default();
        for member in &item.items {
            let syn::ImplItem::Fn(function) = member else {
                continue;
            };
            if item.trait_.is_none() && !matches!(function.vis, syn::Visibility::Public(_)) {
                continue;
            }
            let method = function.sig.ident.to_string();
            if function.sig.receiver().is_some() {
                match &trait_name {
                    Some(trait_name) => {
                        facts
                            .from_traits
                            .entry(method)
                            .or_default()
                            .insert(trait_name.clone());
                    }
                    None => {
                        facts.inherent.insert(method);
                    }
                }
                continue;
            }
            let returned = returned(&function.sig.output, &name);
            facts
                .returns
                .entry(method)
                .and_modify(|known| {
                    if *known != returned {
                        *known = Returned::Other;
                    }
                })
                .or_insert(returned);
        }
    }
}

fn last_type_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(path) if path.qself.is_none() => {
            path.path.segments.last().map(|last| last.ident.to_string())
        }
        _ => None,
    }
}

fn returned(output: &syn::ReturnType, name: &str) -> Returned {
    let syn::ReturnType::Type(_, ty) = output else {
        return Returned::Other;
    };
    let is_the_type =
        |ty: &syn::Type| last_type_name(ty).is_some_and(|last| last == "Self" || last == name);
    if is_the_type(ty) {
        return Returned::Type;
    }
    if let syn::Type::Path(path) = &**ty
        && let Some(last) = path.path.segments.last()
        && (last.ident == "Option" || last.ident == "Result")
        && let syn::PathArguments::AngleBracketed(arguments) = &last.arguments
        && let Some(syn::GenericArgument::Type(inner)) = arguments.args.first()
        && is_the_type(inner)
    {
        return Returned::Wrapped;
    }
    Returned::Other
}
