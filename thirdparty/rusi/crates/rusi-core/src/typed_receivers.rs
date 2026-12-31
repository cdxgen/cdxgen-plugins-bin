//! Method calls on a local whose type another crate declares.
//!
//! `grid.insert_row(..)` names no crate, but `fn add(grid: &mut
//! toodee::TooDee<u32>)` says which type `grid` has. This module finds the
//! method calls on a local variable whose type is written down: in the
//! function's signature, in a `let` with a type, or as the type of the
//! `Type::constructor(..)` the local is initialized with.
//!
//! The written type alone does not name the crate of the method. A trait of
//! any other crate can add methods to it, and a constructor can return
//! something else. So a call counts only when the source of the crate that
//! declares the type confirms it: the crate has to implement a method of that
//! name on the type (for a trait's method, with the trait in scope at the
//! call), and the constructor has to return the type. A call that
//! the source does not confirm (a method of a foreign trait, one that a macro
//! generates, one reached through `Deref`) stays without a crate.
//!
//! Names are read with Rust's scopes: a local is looked up in the innermost
//! block that binds it, and a type through the `use` items of the blocks and
//! the module around it. A binding or an import that is not understood hides
//! the outer one, it is never skipped.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cargo_metadata::{Metadata, PackageId};
use quote::ToTokens;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::cfg::{CfgEvaluator, CfgExpr};
use crate::crate_purls::CratePurls;
use crate::import_resolution::collect_use_records;
use crate::{AnalyzedFile, HashMap, HashSet, STD_CHAIN_METHODS, item_attrs, walk_rust_files};

/// The largest source file of a dependency that is read for its methods.
const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;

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

/// Pointers a method call looks through.
const POINTERS: &[&str] = &["Arc", "Box", "Rc"];

/// A method call on a local with a written type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TypedReceiverCall {
    /// Position of the call, as its call record has it.
    line: usize,
    column: usize,
    method: String,
    /// The receiver as written, as the call record has it.
    receiver_text: String,
    receiver: ReceiverType,
    /// The names the file imports. A trait is among them when the call can use
    /// its methods.
    imported: Arc<BTreeSet<String>>,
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

/// The method calls of a file whose receiver is a local with a written type.
pub(crate) fn typed_receiver_calls(
    file: &syn::File,
    evaluator: &CfgEvaluator,
) -> Vec<TypedReceiverCall> {
    let mut imports = ImportedNames::default();
    imports.visit_file(file);
    let mut walker = ScopeWalker {
        evaluator,
        imported: Arc::new(imports.0),
        scopes: Vec::new(),
        calls: Vec::new(),
    };
    walker.in_module(&file.items);
    walker.calls
}

/// What a name of the type namespace stands for in one scope.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TypeName {
    Import(String),
    /// Declared here, or imported in more than one way.
    Unknown,
}

#[derive(Default)]
struct Scope {
    types: HashMap<String, TypeName>,
    locals: HashMap<String, Option<ReceiverType>>,
    /// An item: the locals outside of it are not visible inside.
    is_item: bool,
}

/// Every name the `use` items of a file import, under its original name.
#[derive(Default)]
struct ImportedNames(BTreeSet<String>);

impl<'ast> Visit<'ast> for ImportedNames {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut records = Vec::new();
        collect_use_records(node, &[], &mut records);
        for record in records {
            if record.is_glob {
                if record.path.contains("io::prelude") {
                    self.0
                        .extend(IO_PRELUDE_TRAITS.iter().map(|name| name.to_string()));
                }
            } else if let Some(name) = record.path.rsplit("::").next() {
                self.0.insert(name.to_string());
            }
        }
    }
}

struct ScopeWalker<'e> {
    evaluator: &'e CfgEvaluator,
    imported: Arc<BTreeSet<String>>,
    scopes: Vec<Scope>,
    calls: Vec<TypedReceiverCall>,
}

impl ScopeWalker<'_> {
    fn within(&mut self, scope: Scope, visit: impl FnOnce(&mut Self)) {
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
                    for record in records.into_iter().filter(|record| !record.is_glob) {
                        let original = record.path.rsplit("::").next().unwrap_or_default();
                        let name = record.alias.unwrap_or_else(|| original.to_string());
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
                syn::Item::Struct(item) => &item.ident,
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

    fn written_type(&self, ty: &syn::Type) -> Option<ReceiverType> {
        match ty {
            syn::Type::Reference(reference) => self.written_type(&reference.elem),
            syn::Type::Paren(paren) => self.written_type(&paren.elem),
            syn::Type::Group(group) => self.written_type(&group.elem),
            syn::Type::Path(path) if path.qself.is_none() => {
                if let Some(pointee) = self.pointee(&path.path) {
                    return self.written_type(pointee).map(|receiver| ReceiverType {
                        behind_pointer: true,
                        ..receiver
                    });
                }
                Some(ReceiverType {
                    path: self.crate_path(&path.path)?,
                    behind_pointer: false,
                    constructor: None,
                })
            }
            _ => None,
        }
    }

    /// The `T` of the standard library's `Arc<T>`, `Box<T>` or `Rc<T>`.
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
        match arguments.args.first() {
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

    fn bind(&mut self, name: String, receiver: Option<ReceiverType>) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.locals.insert(name, receiver);
        }
    }

    /// Binds the names of a pattern. Only a plain name takes the type of the
    /// whole value; the type of any other is not known.
    fn bind_pattern(&mut self, pattern: &syn::Pat, receiver: Option<ReceiverType>) {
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

    fn local(&self, name: &str) -> Option<&ReceiverType> {
        for scope in self.scopes.iter().rev() {
            if let Some(receiver) = scope.locals.get(name) {
                return receiver.as_ref();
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
            syn::visit::visit_item_impl(walker, node);
        });
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        self.within(Scope::of_generics(&node.generics, true), |walker| {
            syn::visit::visit_item_trait(walker, node);
        });
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.visit_function(&node.sig, &node.block);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if let Some(block) = &node.default {
            self.visit_function(&node.sig, block);
        }
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        let scope =
            self.scope_of_items(node.stmts.iter().filter_map(|statement| match statement {
                syn::Stmt::Item(item) => Some(item),
                _ => None,
            }));
        self.within(scope, |walker| syn::visit::visit_block(walker, node));
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        let mut receiver = None;
        if let Some(init) = &node.init {
            self.visit_expr(&init.expr);
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
            }
            receiver = self.constructed_type(&init.expr);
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
        let mut receiver = &*node.receiver;
        loop {
            receiver = match receiver {
                syn::Expr::Paren(paren) => &paren.expr,
                syn::Expr::Group(group) => &group.expr,
                syn::Expr::Reference(reference) => &reference.expr,
                _ => break,
            };
        }
        if let syn::Expr::Path(path) = receiver
            && let Some(name) = path.path.get_ident()
            && let Some(receiver) = self.local(&name.to_string())
        {
            let start = node.span().start();
            self.calls.push(TypedReceiverCall {
                line: start.line,
                column: start.column + 1,
                method: node.method.to_string(),
                receiver_text: node.receiver.to_token_stream().to_string(),
                receiver: receiver.clone(),
                imported: Arc::clone(&self.imported),
            });
        }
        syn::visit::visit_expr_method_call(self, node);
    }
}

/// What the source of a crate says about one of its types.
#[derive(Debug, Default)]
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
    fn confirms(&self, call: &TypedReceiverCall) -> bool {
        let receiver = &call.receiver;
        // `arc.clone()` clones the pointer.
        if receiver.behind_pointer && STD_CHAIN_METHODS.contains(&call.method.as_str()) {
            return false;
        }
        let is_the_type = receiver.constructor.as_ref().is_none_or(|constructor| {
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
        });
        // A trait out of scope does not take part in the call, so the method
        // is then one of another trait that has the same name for it.
        let in_scope =
            |name: &String| call.imported.contains(name) || PRELUDE_TRAITS.contains(&name.as_str());
        is_the_type
            && (self.inherent.contains(&call.method)
                || self
                    .from_traits
                    .get(&call.method)
                    .is_some_and(|traits| traits.iter().any(in_scope)))
    }
}

/// Names the type of the receiver on every call record of a workspace file
/// that the source of the type's crate confirms.
pub(crate) fn attribute_typed_receivers(
    analyzed_files: &mut [AnalyzedFile],
    purls: &CratePurls,
    metadata: &Metadata,
) {
    let crate_and_type = |file: &str, call: &TypedReceiverCall| {
        let (name, rest) = call.receiver.path.split_once("::")?;
        let package = purls.dependency(file, name)?;
        // The functions of a workspace crate are resolved like local ones.
        if metadata.workspace_members.contains(package) {
            return None;
        }
        Some((package.clone(), rest.rsplit("::").next()?.to_string()))
    };
    let mut wanted: BTreeMap<PackageId, BTreeSet<String>> = BTreeMap::new();
    for analyzed in analyzed_files.iter() {
        for call in &analyzed.typed_receiver_calls {
            if let Some((package, name)) = crate_and_type(&analyzed.file.path, call) {
                wanted.entry(package).or_default().insert(name);
            }
        }
    }
    let requests: Vec<(PathBuf, BTreeSet<String>)> = wanted
        .iter()
        .map(|(package, types)| (library_dir(metadata, package), types.clone()))
        .collect();
    let facts: HashMap<PackageId, BTreeMap<String, TypeFacts>> = wanted
        .into_keys()
        .zip(crate::parallel_map_collect(&requests, |(dir, types)| {
            read_type_facts(dir, types)
        }))
        .collect();

    for analyzed in analyzed_files {
        let mut confirmed: HashMap<(usize, usize, &str, &str), &str> = HashMap::default();
        for call in &analyzed.typed_receiver_calls {
            let Some((package, name)) = crate_and_type(&analyzed.file.path, call) else {
                continue;
            };
            let known = facts.get(&package).and_then(|types| types.get(&name));
            if known.is_some_and(|facts| facts.confirms(call)) {
                confirmed.insert(
                    (call.line, call.column, &call.method, &call.receiver_text),
                    &call.receiver.path,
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
            if call.expanded_from.is_some() {
                continue;
            }
            let (Some(method), Some(receiver)) = (&call.method_name, &call.receiver_text) else {
                continue;
            };
            call.receiver_crate_type = confirmed
                .get(&(
                    call.position.line,
                    call.position.column,
                    method.as_str(),
                    receiver.as_str(),
                ))
                .map(|path| path.to_string());
        }
    }
}

/// The directory of a package's library sources, empty when it has none.
fn library_dir(metadata: &Metadata, package: &PackageId) -> PathBuf {
    metadata
        .packages
        .iter()
        .find(|candidate| candidate.id == *package)
        .and_then(|package| package.targets.iter().find(|target| target.is_lib()))
        .and_then(|target| target.src_path.as_std_path().parent())
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

/// Reads what the sources below `dir` say about `types`. Only the files that
/// can hold an answer are parsed; one that cannot be read or parsed answers
/// nothing.
fn read_type_facts(dir: &Path, types: &BTreeSet<String>) -> BTreeMap<String, TypeFacts> {
    let mut paths = Vec::new();
    if !dir.as_os_str().is_empty() {
        let mut visited = HashSet::default();
        let allowed = crate::canonical_path(dir);
        // An unreadable directory leaves the files found before it.
        let _ = walk_rust_files(dir, &allowed, &mut visited, &mut paths);
    }
    paths.sort();
    let texts: Vec<String> = paths
        .iter()
        .filter(|path| {
            std::fs::metadata(path).is_ok_and(|metadata| metadata.len() <= MAX_SOURCE_BYTES)
        })
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .collect();
    let mut reader = FactReader {
        types,
        facts: BTreeMap::new(),
        implemented: BTreeSet::new(),
        provided: BTreeMap::new(),
    };
    for text in &texts {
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
    for text in &texts {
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
