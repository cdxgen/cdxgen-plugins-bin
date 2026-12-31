//! The types of the expressions in the workspace's code, as far as the sources
//! declare them.
//!
//! The walk over a function body gives every expression the type that follows
//! from signatures, fields and annotations: `reply.headers().get(name)` has
//! the type that `get` of the header map returns. A generic function is
//! instantiated from its arguments, a closure gets its parameters from the
//! function it is passed to, and `Deref` is followed as the compiler does it.
//! An expression without a certain type is [`Ty::Unknown`], and a call on it
//! stays without an answer.
//!
//! A method is looked up as the compiler does it: at each step of the
//! dereferences first the methods of the type, then those of the traits in
//! scope. A step at which another method may exist (one that a macro writes, or
//! one of the standard library that the model leaves out) ends the search.

use proc_macro2::Span;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;

use crate::cfg::{CfgEvaluator, CfgExpr};
use crate::item_attrs;
use crate::item_model::{
    Declared, Expansions, Fields, FunctionItem, GenericsItem, PathExpr, Site, TypeExpr, TypeKind,
    ValueItem, block_name, expanded_block, items_of, named_type, read_generics, read_path,
    read_type, site_of,
};
use crate::type_names::{Def, Found, ImplEntry, Item, Names, Namespace, Place, STD, Via};
use crate::typed_receivers::{STD_METHODS, STD_TRAIT_FUNCTIONS, may_have_std_function};

/// How often a type is dereferenced to find a method or a field.
const MAX_DEREFS: usize = 8;

/// How deep types and aliases are followed.
const MAX_DEPTH: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ty {
    Unknown,
    Adt(Adt),
    Ref(Box<Ty>),
    /// A slice or an array.
    Slice(Box<Ty>),
    Tuple(Vec<Ty>),
    /// `impl Trait` and `dyn Trait`.
    Traits(Vec<Bound>),
    /// A type parameter of the code around the expression.
    Param(String),
    /// A type parameter of a function or an `impl` block that is looked at.
    Var(String),
    Fn(Vec<Ty>, Box<Ty>),
    /// A type of a dependency that no source declares, because a macro writes
    /// it (`sha2::Sha256`). Only its path is known.
    Undeclared(Via),
}

/// A struct or an enum with its type arguments.
#[derive(Debug, Clone)]
pub(crate) struct Adt {
    pub(crate) def: Def,
    pub(crate) args: Vec<Ty>,
    /// The path by which the workspace names it, if it does.
    pub(crate) via: Option<Via>,
}

impl PartialEq for Adt {
    fn eq(&self, other: &Self) -> bool {
        self.def == other.def && self.args == other.args
    }
}

impl Eq for Adt {}

/// A trait that a type is known to have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bound {
    def: Option<Def>,
    via: Option<Via>,
    args: Vec<Ty>,
    bindings: Vec<(String, Ty)>,
}

type Subst = Vec<(String, Ty)>;

/// Where a type is written, and what its parameters stand for.
struct Env<'e> {
    place: Place,
    subst: &'e Subst,
    self_type: &'e Ty,
}

/// A function that a call means.
#[derive(Clone)]
struct Callee<'w> {
    place: Place,
    function: &'w FunctionItem,
    /// The parameters of the `impl` block or the trait around it.
    outer: &'w GenericsItem,
    subst: Subst,
    self_type: Ty,
    owner: Owner,
    /// Whether the type is known to have the function. Otherwise a derive or
    /// an `impl` block for many types may give it.
    is_certain: bool,
}

/// What a function belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Owner {
    Module,
    /// The type, by its own `impl` block or by one of a trait. `written_by` is
    /// the crate with the block.
    Type {
        written_by: usize,
        /// The trait of a block for a type of the standard library.
        of_trait: Option<(Def, Option<Via>)>,
    },
    /// A trait that provides the function.
    Trait {
        def: Def,
        via: Option<Via>,
    },
}

impl Callee<'_> {
    fn trait_of_function(&self) -> Option<Def> {
        match &self.owner {
            Owner::Trait { def, .. } => Some(*def),
            Owner::Type { of_trait, .. } => of_trait.as_ref().map(|(def, _)| *def),
            Owner::Module => None,
        }
    }
}

enum Lookup<'w> {
    Found(Box<Callee<'w>>),
    /// The type and what it dereferences to are known, and have no such method.
    Missing,
    /// The type has the method, and no source declares it: a macro writes it,
    /// or it exists for a `cfg` of the build script only.
    Undeclared(Target),
    Unknown,
}

/// A call or a macro whose crate the walk found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Use {
    /// The default of a trait of another crate, for a type of the workspace
    /// that does not write the function itself.
    Inherited(Target),
    /// The function of a trait, on a trait object or a generic type.
    Dispatched(Target),
    /// The function of a type or a trait of another crate.
    Known(Target),
    /// A method on a value whose type does not tell. One of the traits in
    /// scope may have it.
    Guess(Target),
    /// Nothing is known. Only recorded for calls that a macro writes.
    Unknown,
}

/// The type, the trait or the macro that code names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    /// The path, starting with the name of a crate.
    pub(crate) path: String,
    /// The crate behind the first name.
    pub(crate) krate: usize,
    /// The crate that declares it.
    pub(crate) declared_in: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallUse {
    pub(crate) line: usize,
    pub(crate) column: usize,
    pub(crate) method: String,
    /// The receiver as written, as the call record has it. Empty for a call of
    /// a path.
    pub(crate) receiver: String,
    /// Whether a macro of the workspace writes the call, which then has the
    /// position of the invocation.
    pub(crate) is_expanded: bool,
    pub(crate) target: Use,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MacroUse {
    pub(crate) kind: &'static str,
    pub(crate) target: Target,
    /// The name of the item it is on.
    pub(crate) item: String,
    pub(crate) position: rusi_schema::Position,
}

/// The calls and macros of a file that belong to a dependency.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FileUses {
    pub(crate) calls: Vec<CallUse>,
    pub(crate) macros: Vec<MacroUse>,
}

/// Walks over a file of the workspace.
pub(crate) fn file_uses(
    names: &Names<'_>,
    file: &syn::File,
    place: Place,
    file_path: &str,
    evaluator: &CfgEvaluator,
    expansions: &Expansions,
) -> FileUses {
    let mut walker = Walker {
        types: Types {
            names,
            here: place,
            generics: Vec::new(),
            self_type: Ty::Unknown,
        },
        evaluator,
        file_path,
        locals: Vec::new(),
        floor: 0,
        in_macro: false,
        expansions,
        expansion: None,
        found: FileUses::default(),
    };
    walker.items(file.items.iter());
    walker.found
}

fn reference(ty: Ty) -> Ty {
    match ty {
        Ty::Unknown => Ty::Unknown,
        ty => Ty::Ref(Box::new(ty)),
    }
}

/// The type behind any references.
fn referent(mut ty: &Ty) -> &Ty {
    while let Ty::Ref(inner) = ty {
        ty = inner;
    }
    ty
}

/// Fills what is unknown in one type from another one of the same expression.
fn merge(first: Ty, second: Ty) -> Ty {
    match (first, second) {
        (Ty::Unknown, second) => second,
        (Ty::Adt(first), Ty::Adt(second))
            if first.def == second.def && first.args.len() == second.args.len() =>
        {
            let args = first.args.into_iter().zip(second.args);
            Ty::Adt(Adt {
                def: first.def,
                args: args.map(|(first, second)| merge(first, second)).collect(),
                via: first.via.or(second.via),
            })
        }
        (Ty::Ref(first), Ty::Ref(second)) => Ty::Ref(Box::new(merge(*first, *second))),
        (Ty::Slice(first), Ty::Slice(second)) => Ty::Slice(Box::new(merge(*first, *second))),
        (Ty::Tuple(first), Ty::Tuple(second)) if first.len() == second.len() => Ty::Tuple(
            first
                .into_iter()
                .zip(second)
                .map(|(first, second)| merge(first, second))
                .collect(),
        ),
        (first, _) => first,
    }
}

fn lookup(subst: &Subst, name: &str) -> Option<Ty> {
    subst
        .iter()
        .rev()
        .find(|(known, _)| known == name)
        .map(|(_, ty)| ty.clone())
}

/// Matches a type with parameters to an actual one, and notes what each
/// parameter stands for. An unknown type matches everything.
fn unify(pattern: &Ty, actual: &Ty, subst: &mut Subst) -> bool {
    match (pattern, actual) {
        (Ty::Unknown, _) | (_, Ty::Unknown) => true,
        (Ty::Var(name), actual) => {
            match subst.iter_mut().find(|(known, _)| known == name) {
                Some((_, known)) => {
                    let merged = merge(known.clone(), actual.clone());
                    *known = merged;
                }
                None => subst.push((name.clone(), actual.clone())),
            }
            true
        }
        (Ty::Adt(pattern), Ty::Adt(actual)) => {
            pattern.def == actual.def
                && pattern
                    .args
                    .iter()
                    .zip(&actual.args)
                    .all(|(pattern, actual)| unify(pattern, actual, subst))
        }
        (Ty::Ref(pattern), Ty::Ref(actual)) | (Ty::Slice(pattern), Ty::Slice(actual)) => {
            unify(pattern, actual, subst)
        }
        (Ty::Tuple(pattern), Ty::Tuple(actual)) => {
            pattern.len() == actual.len()
                && pattern
                    .iter()
                    .zip(actual)
                    .all(|(pattern, actual)| unify(pattern, actual, subst))
        }
        (Ty::Fn(inputs, output), Ty::Fn(actual_inputs, actual_output)) => {
            inputs.len() == actual_inputs.len()
                && inputs
                    .iter()
                    .zip(actual_inputs)
                    .all(|(pattern, actual)| unify(pattern, actual, subst))
                && unify(output, actual_output, subst)
        }
        (Ty::Traits(_), Ty::Traits(_)) => true,
        (Ty::Param(pattern), Ty::Param(actual)) => pattern == actual,
        _ => false,
    }
}

/// Reads types and finds functions.
struct Types<'n, 'w> {
    names: &'n Names<'w>,
    here: Place,
    /// The parameters of the items around the code, the innermost last.
    generics: Vec<GenericsItem>,
    self_type: Ty,
}

impl<'w> Types<'_, 'w> {
    fn unit() -> Ty {
        Ty::Tuple(Vec::new())
    }

    /// A type of the standard library by its path in the model.
    fn std_type(&self, path: &[&str], args: Vec<Ty>) -> Ty {
        let path: Vec<String> = path.iter().map(|name| name.to_string()).collect();
        let root = Place {
            krate: STD,
            module: 0,
        };
        match self
            .names
            .resolve(root, &path, false, Namespace::Type)
            .first()
        {
            Some(Found {
                item: Item::Type(def),
                ..
            }) => self.adt(*def, args, None, 0),
            _ => Ty::Unknown,
        }
    }

    fn primitive(&self, name: &str) -> Ty {
        self.std_type(&["primitive", name], Vec::new())
    }

    fn future(&self, output: Ty) -> Ty {
        let trait_def = match self.std_type(&["future", "Future"], Vec::new()) {
            Ty::Traits(bounds) => bounds.first().and_then(|bound| bound.def),
            _ => None,
        };
        Ty::Traits(vec![Bound {
            def: trait_def,
            via: None,
            args: Vec::new(),
            bindings: vec![("Output".to_string(), output)],
        }])
    }

    /// What `serde_json::json!` makes. Its source does not say so before it is
    /// expanded.
    fn json_value(&self, via: &Via) -> Ty {
        let Some(target) = self.target_of(via, STD) else {
            return Ty::Unknown;
        };
        let world = self.names.world;
        if world.crate_name(target.krate) != "serde_json" {
            return Ty::Unknown;
        }
        let root = Place {
            krate: target.krate,
            module: 0,
        };
        let found = self
            .names
            .resolve(root, &["Value".to_string()], false, Namespace::Type);
        let crate_path = via.path.split("::").next().unwrap_or_default();
        match found.as_slice() {
            [
                Found {
                    item: Item::Type(def),
                    ..
                },
            ] => Ty::Adt(Adt {
                def: *def,
                args: Vec::new(),
                via: Some(Via {
                    krate: via.krate,
                    path: format!("{crate_path}::Value"),
                }),
            }),
            _ => Ty::Unknown,
        }
    }

    fn is_std(&self, ty: &Ty, name: &str) -> bool {
        matches!(ty, Ty::Adt(adt)
            if adt.def.krate == STD && self.names.world.entry(adt.def).name == name)
    }

    /// The parameters of the code around, which stand for themselves.
    fn own_params(&self) -> Subst {
        self.generics
            .iter()
            .flat_map(|generics| &generics.params)
            .map(|(name, _)| (name.clone(), Ty::Param(name.clone())))
            .collect()
    }

    /// A type as the code of the workspace writes it.
    fn written(&self, ty: &syn::Type) -> Ty {
        self.read(&read_type(ty))
    }

    fn read(&self, ty: &TypeExpr) -> Ty {
        let subst = self.own_params();
        let env = Env {
            place: self.here,
            subst: &subst,
            self_type: &self.self_type,
        };
        self.ty(ty, &env, 0)
    }

    fn ty(&self, ty: &TypeExpr, env: &Env<'_>, depth: usize) -> Ty {
        if depth > MAX_DEPTH {
            return Ty::Unknown;
        }
        let depth = depth + 1;
        match ty {
            TypeExpr::Path(path) => self.path_type(path, env, depth),
            TypeExpr::Ref(inner) => reference(self.ty(inner, env, depth)),
            TypeExpr::Slice(inner) => Ty::Slice(Box::new(self.ty(inner, env, depth))),
            TypeExpr::Tuple(types) => {
                Ty::Tuple(types.iter().map(|ty| self.ty(ty, env, depth)).collect())
            }
            TypeExpr::Traits(bounds) => Ty::Traits(
                bounds
                    .iter()
                    .map(|bound| self.bound(bound, env, depth))
                    .collect(),
            ),
            TypeExpr::Fn(inputs, output) => Ty::Fn(
                inputs.iter().map(|ty| self.ty(ty, env, depth)).collect(),
                Box::new(self.ty(output, env, depth)),
            ),
            TypeExpr::Unknown => Ty::Unknown,
        }
    }

    fn path_type(&self, path: &PathExpr, env: &Env<'_>, depth: usize) -> Ty {
        let segments = &path.segments;
        if let Some(base) = &path.qself {
            let base = self.ty(base, env, depth);
            let of_trait = segments
                .len()
                .checked_sub(2)
                .map(|at| segments[at].as_str());
            return segments.last().map_or(Ty::Unknown, |name| {
                self.projection(&base, name, of_trait, depth)
            });
        }
        let first = match segments.first() {
            Some(first) if first == "Self" => Some(env.self_type.clone()),
            Some(first) => lookup(env.subst, first),
            None => None,
        };
        if let Some(mut ty) = first {
            for name in &segments[1..] {
                let next = self.projection(&ty, name, None, depth);
                ty = match ty {
                    Ty::Fn(..) if next == Ty::Unknown => {
                        self.projection_of_function(&ty, name, env.place.krate, depth)
                    }
                    _ => next,
                };
            }
            return ty;
        }
        let found = self
            .names
            .resolve(env.place, segments, path.absolute, Namespace::Type);
        let (def, via) = match found.as_slice() {
            [
                Found {
                    item: Item::Type(def),
                    via,
                },
            ] => (def, via),
            [
                Found {
                    item: Item::Unknown,
                    via: Some(via),
                },
            ] if self
                .target_of(via, STD)
                .is_some_and(|target| !self.is_ours(target.krate)) =>
            {
                return Ty::Undeclared(via.clone());
            }
            _ => return Ty::Unknown,
        };
        if self.names.is_trait(*def) {
            return Ty::Traits(vec![self.bound(path, env, depth)]);
        }
        let args = path.args.iter().map(|ty| self.ty(ty, env, depth)).collect();
        self.adt(*def, args, via.clone(), depth)
    }

    fn bound(&self, path: &PathExpr, env: &Env<'_>, depth: usize) -> Bound {
        let found = self
            .names
            .resolve(env.place, &path.segments, path.absolute, Namespace::Type);
        let (def, via) = match found.as_slice() {
            [
                Found {
                    item: Item::Type(def),
                    via,
                },
            ] => (Some(*def), via.clone()),
            _ => (None, None),
        };
        let read = |ty| self.ty(ty, env, depth);
        Bound {
            def,
            via,
            args: path.args.iter().map(read).collect(),
            bindings: path
                .bindings
                .iter()
                .map(|(name, ty)| (name.clone(), read(ty)))
                .collect(),
        }
    }

    /// A struct or an enum, or what an alias stands for.
    fn adt(&self, def: Def, mut args: Vec<Ty>, via: Option<Via>, depth: usize) -> Ty {
        if depth > MAX_DEPTH {
            return Ty::Unknown;
        }
        let entry = self.names.world.entry(def);
        let params = &entry.item.generics.params;
        args.truncate(params.len());
        for (_, default) in params.iter().skip(args.len()) {
            let subst = named_args(params, &args);
            let env = Env {
                place: self.names.world.place_of(def),
                subst: &subst,
                self_type: &Ty::Unknown,
            };
            let default = default
                .as_ref()
                .map_or(Ty::Unknown, |ty| self.ty(ty, &env, depth + 1));
            args.push(default);
        }
        match &entry.item.kind {
            TypeKind::Alias(target) => {
                let subst = named_args(params, &args);
                let env = Env {
                    place: self.names.world.place_of(def),
                    subst: &subst,
                    self_type: &Ty::Unknown,
                };
                match self.ty(target, &env, depth + 1) {
                    // The code names the alias, not what is behind it.
                    Ty::Adt(target) => Ty::Adt(Adt {
                        via: via.filter(|_| !self.is_ours(def.krate)).or(target.via),
                        ..target
                    }),
                    ty => ty,
                }
            }
            TypeKind::Trait(_) => Ty::Traits(vec![Bound {
                def: Some(def),
                via,
                args,
                bindings: Vec::new(),
            }]),
            _ => Ty::Adt(Adt { def, args, via }),
        }
    }

    fn is_ours(&self, krate: usize) -> bool {
        self.names.world.is_in_workspace(krate)
    }

    /// The `impl` blocks that may be for a type: those of its own crate and of
    /// the workspace, and those of the crate `also`.
    fn impls(&self, ty: &Ty, also: Option<usize>) -> Vec<(usize, &'w ImplEntry)> {
        let world = self.names.world;
        let (key, own) = match referent(ty) {
            Ty::Adt(adt) => (world.entry(adt.def).name.as_str(), adt.def.krate),
            Ty::Slice(_) => ("[]", STD),
            Ty::Tuple(_) => ("()", STD),
            Ty::Traits(_) => ("dyn", STD),
            Ty::Fn(..) => ("fn", STD),
            _ => return Vec::new(),
        };
        let mut crates = vec![own, self.here.krate];
        crates.extend(also);
        // A crate can implement a trait for `Box` of its own type.
        if let Ty::Adt(adt) = referent(ty) {
            crates.extend(adt.args.iter().filter_map(|arg| match referent(arg) {
                Ty::Adt(arg) => Some(arg.def.krate),
                _ => None,
            }));
        }
        crates.extend(
            world
                .dependencies(self.here.krate)
                .values()
                .filter(|&&krate| self.is_ours(krate)),
        );
        crates.sort_unstable();
        crates.dedup();
        crates
            .into_iter()
            .flat_map(|krate| {
                world
                    .items(krate)
                    .impls_of(key)
                    .map(move |entry| (krate, entry))
            })
            .collect()
    }

    /// The parameters of an `impl` block, when it is for the type.
    fn matches(&self, krate: usize, entry: &ImplEntry, ty: &Ty) -> Option<Subst> {
        let vars = variables(&entry.item.generics, &Subst::new());
        let env = Env {
            place: Place {
                krate,
                module: entry.module,
            },
            subst: &vars,
            self_type: &Ty::Unknown,
        };
        let pattern = self.ty(entry.item.self_type.as_ref()?, &env, 0);
        if pattern == Ty::Unknown {
            return None;
        }
        let mut subst = Subst::new();
        unify(&pattern, ty, &mut subst).then_some(subst)
    }

    /// The associated type `name` of a type.
    fn projection(&self, ty: &Ty, name: &str, of_trait: Option<&str>, depth: usize) -> Ty {
        if depth > MAX_DEPTH {
            return Ty::Unknown;
        }
        let bound = |bounds: &[Bound]| {
            let bindings = bounds.iter().flat_map(|bound| &bound.bindings);
            bindings
                .filter(|(known, _)| known == name)
                .map(|(_, ty)| ty.clone())
                .next()
                .unwrap_or(Ty::Unknown)
        };
        match ty {
            Ty::Unknown | Ty::Var(_) | Ty::Undeclared(_) => return Ty::Unknown,
            Ty::Traits(bounds) => return bound(bounds),
            Ty::Param(param) => return bound(&self.param_bounds(param)),
            // A trait of another crate can have an `Output` of its own.
            Ty::Fn(_, output) if of_trait.is_some_and(|of| of.starts_with("Fn")) => {
                return (**output).clone();
            }
            Ty::Ref(inner) if name == "Target" => return (**inner).clone(),
            _ => {}
        }
        let mut found = Ty::Unknown;
        for (krate, entry) in self.impls(ty, None) {
            let Some((_, target)) = entry.item.types.iter().find(|(known, _)| known == name) else {
                continue;
            };
            let last = entry
                .item
                .of_trait
                .as_ref()
                .and_then(|of| of.segments.last());
            if of_trait.is_some_and(|of_trait| last.is_none_or(|last| last != of_trait)) {
                continue;
            }
            let Some(subst) = self.matches(krate, entry, ty) else {
                continue;
            };
            let subst = completed(&entry.item.generics, subst);
            let env = Env {
                place: Place {
                    krate,
                    module: entry.module,
                },
                subst: &subst,
                self_type: ty,
            };
            let target = self.ty(target, &env, depth + 1);
            if found != Ty::Unknown && target != Ty::Unknown && found != target {
                return Ty::Unknown;
            }
            found = merge(found, target);
        }
        match ty {
            // `&mut I` is an iterator as well.
            Ty::Ref(inner) if found == Ty::Unknown => {
                self.projection(inner, name, of_trait, depth + 1)
            }
            _ => found,
        }
    }

    /// The associated type `name` of a function, when the one trait that has it
    /// is implemented for all functions of a shape, such as `Parser` of `syn`.
    fn projection_of_function(&self, ty: &Ty, name: &str, krate: usize, depth: usize) -> Ty {
        let Ty::Fn(inputs, output) = ty else {
            return Ty::Unknown;
        };
        let inputs = Ty::Tuple(inputs.clone());
        let mut found = Vec::new();
        for entry in self.names.world.items(krate).impls_of("") {
            let Some((_, target)) = entry.item.types.iter().find(|(known, _)| known == name) else {
                continue;
            };
            let place = Place {
                krate,
                module: entry.module,
            };
            let vars = variables(&entry.item.generics, &Subst::new());
            let env = Env {
                place,
                subst: &vars,
                self_type: ty,
            };
            let bounds = entry.item.generics.bounds.iter();
            let mut bounds = bounds
                .filter(|(of, _)| Some(of) == entry.item.self_type.as_ref())
                .flat_map(|(_, bounds)| bounds)
                .map(|bound| self.bound(bound, &env, depth + 1));
            let shape = bounds.find_map(|bound| {
                let arguments = bound.args.into_iter().next()?;
                Some((arguments, lookup(&bound.bindings, "Output")?))
            });
            let mut subst = Subst::new();
            let is_match = shape.is_some_and(|(arguments, result)| {
                unify(&arguments, &inputs, &mut subst) && unify(&result, output, &mut subst)
            });
            if !is_match {
                found.push(Ty::Unknown);
                continue;
            }
            let subst = completed(&entry.item.generics, subst);
            let env = Env {
                place,
                subst: &subst,
                self_type: ty,
            };
            found.push(self.ty(target, &env, depth + 1));
        }
        match <[Ty; 1]>::try_from(found) {
            Ok([found]) => found,
            Err(_) => Ty::Unknown,
        }
    }

    /// The bounds that the code around puts on a parameter.
    fn param_bounds(&self, param: &str) -> Vec<Bound> {
        let subst = self.own_params();
        let env = Env {
            place: self.here,
            subst: &subst,
            self_type: &Ty::Unknown,
        };
        let is_param = |ty: &TypeExpr| {
            matches!(ty, TypeExpr::Path(path)
            if path.segments.len() == 1 && path.segments[0] == param)
        };
        self.generics
            .iter()
            .flat_map(|generics| &generics.bounds)
            .filter(|(ty, _)| is_param(ty))
            .flat_map(|(_, bounds)| bounds)
            .map(|bound| self.bound(bound, &env, 1))
            .collect()
    }

    /// What `*value` is.
    fn deref(&self, ty: &Ty) -> Option<Ty> {
        let target = match ty {
            Ty::Ref(inner) => return Some((**inner).clone()),
            Ty::Adt(_) | Ty::Param(_) => self.projection(ty, "Target", Some("Deref"), 0),
            _ => return None,
        };
        (target != Ty::Unknown).then_some(target)
    }

    fn derefs(&self, ty: &Ty) -> Vec<Ty> {
        let mut steps = vec![ty.clone()];
        while steps.len() < MAX_DEREFS
            && let Some(next) = steps.last().and_then(|ty| self.deref(ty))
        {
            steps.push(next);
        }
        steps
    }

    /// The function a trait or one of its supertraits declares.
    fn trait_function(
        &self,
        def: Def,
        name: &str,
        depth: usize,
    ) -> Option<(Def, &'w FunctionItem)> {
        let TypeKind::Trait(item) = &self.names.world.entry(def).item.kind else {
            return None;
        };
        if let Some(function) = item.functions.get(name) {
            return Some((def, function));
        }
        if depth > MAX_DEREFS {
            return None;
        }
        let place = self.names.world.place_of(def);
        item.supertraits.iter().find_map(|path| {
            let found = self
                .names
                .resolve(place, &path.segments, path.absolute, Namespace::Type);
            match found.as_slice() {
                [
                    Found {
                        item: Item::Type(def),
                        ..
                    },
                ] => self.trait_function(*def, name, depth + 1),
                _ => None,
            }
        })
    }

    fn trait_callee(
        &self,
        def: Def,
        via: Option<Via>,
        name: &str,
        args: &[Ty],
        self_type: &Ty,
    ) -> Option<Callee<'w>> {
        let (declared, function) = self.trait_function(def, name, 0)?;
        let world = self.names.world;
        let outer = &world.entry(declared).item.generics;
        let subst = if declared == def {
            named_args(&outer.params, args)
        } else {
            Subst::new()
        };
        Some(Callee {
            place: world.place_of(declared),
            function,
            outer,
            subst,
            self_type: self_type.clone(),
            owner: Owner::Trait {
                // The path names the trait that is in scope.
                via: via.filter(|_| declared == def),
                def: declared,
            },
            is_certain: true,
        })
    }

    /// Whether a trait of the standard library that is in scope has a function
    /// of the name.
    fn may_be_of_std_trait(&self, name: &str) -> bool {
        STD_TRAIT_FUNCTIONS
            .keys()
            .any(|of| self.is_of_std_trait(of, name))
    }

    /// Whether the trait `of` of the standard library is in scope and has a
    /// function of the name.
    fn is_of_std_trait(&self, of: &str, name: &str) -> bool {
        let scope = self.names.traits(self.here);
        STD_TRAIT_FUNCTIONS.get(of).is_some_and(|functions| {
            functions.contains(name)
                && (scope.has_std_glob
                    || scope.of_std.contains(of)
                    || PRELUDE_TRAITS.contains(&of)
                    || OTHER_PRELUDE_TRAITS.contains(&of))
        })
    }

    /// The traits whose functions code can call here, those of the standard
    /// library's prelude included.
    fn traits_in_scope(&self) -> Vec<(Def, Option<Via>)> {
        let mut traits = self.names.traits(self.here).traits.clone();
        let prelude = self.names.world.items(STD);
        for name in PRELUDE_TRAITS {
            let found = prelude.types.iter().position(|entry| entry.name == *name);
            traits.extend(found.map(|index| (Def { krate: STD, index }, None)));
        }
        traits
    }

    /// Whether a type implements a trait, with the arguments of the trait. A
    /// `None` inside says that it may.
    fn implements(&self, ty: &Ty, of: Def) -> Option<Option<(Subst, &'w ImplEntry, usize)>> {
        let world = self.names.world;
        let by_reference = reference(ty.clone());
        let is_same = |krate: usize, entry: &ImplEntry| {
            let place = Place {
                krate,
                module: entry.module,
            };
            entry.item.of_trait.as_ref().is_some_and(|path| {
                // Comparing the last name first saves most lookups. A trait
                // that an import renames is not found this way.
                path.segments.last() == Some(&world.entry(of).name)
                    && self
                        .names
                        .resolve(place, &path.segments, path.absolute, Namespace::Type)
                        .iter()
                        .any(|found| found.item == Item::Type(of))
            })
        };
        for (krate, entry) in self.impls(ty, Some(of.krate)) {
            if is_same(krate, entry)
                && let Some(subst) = self
                    .matches(krate, entry, ty)
                    .or_else(|| self.matches(krate, entry, &by_reference))
            {
                return Some(Some((subst, entry, krate)));
            }
        }
        let is_for_all = [of.krate, self.here.krate].into_iter().any(|krate| {
            let mut blankets = world.items(krate).impls_of("");
            blankets.any(|entry| is_same(krate, entry) && self.may_have_bounds(krate, entry, ty))
        });
        // Only a macro of the workspace implements a trait of the workspace.
        let can_be_derived = !self.is_ours(of.krate) || world.has_own_macro(&world.entry(of).name);
        let may_derive = match ty {
            Ty::Adt(adt) if adt.def.krate == STD => {
                let hidden = &world.items(of.krate).hidden;
                of.krate == STD || hidden.contains(&world.entry(adt.def).name)
            }
            Ty::Adt(adt) if self.is_ours(adt.def.krate) => {
                (world.entry(adt.def).item.has_macros && can_be_derived)
                    || world
                        .items(adt.def.krate)
                        .hidden
                        .contains(&world.entry(of).name)
            }
            Ty::Adt(_) => true,
            _ => of.krate == STD,
        };
        (is_for_all || may_derive).then_some(None)
    }

    /// Whether a type can have what an `impl` block for a type parameter asks
    /// for. Of the standard library's traits only those of functions are
    /// checked, as the model does not have every `impl` block.
    fn may_have_bounds(&self, krate: usize, entry: &ImplEntry, ty: &Ty) -> bool {
        let world = self.names.world;
        let place = Place {
            krate,
            module: entry.module,
        };
        let is_self = |of: &TypeExpr| {
            let mut itself = entry.item.self_type.as_ref();
            while let Some(TypeExpr::Ref(inner)) = itself {
                itself = Some(&**inner);
            }
            itself == Some(of)
        };
        let is_function = matches!(
            ty,
            Ty::Fn(..) | Ty::Param(_) | Ty::Traits(_) | Ty::Unknown | Ty::Undeclared(_)
        );
        let bounds = entry.item.generics.bounds.iter();
        bounds
            .filter(|(of, _)| is_self(of))
            .flat_map(|(_, bounds)| bounds)
            .all(|bound| {
                let found =
                    self.names
                        .resolve(place, &bound.segments, bound.absolute, Namespace::Type);
                let [
                    Found {
                        item: Item::Type(def),
                        ..
                    },
                ] = found.as_slice()
                else {
                    return true;
                };
                is_function
                    || def.krate != STD
                    || !matches!(world.entry(*def).name.as_str(), "Fn" | "FnMut" | "FnOnce")
            })
    }

    /// The function `name` of a type itself, without what it dereferences to.
    /// `methods` asks for functions with a `self` only.
    fn own_function(&self, ty: &Ty, name: &str, methods: bool) -> Lookup<'w> {
        let world = self.names.world;
        let bounds = match ty {
            Ty::Unknown | Ty::Var(_) => return Lookup::Unknown,
            Ty::Undeclared(via) => return self.undeclared_function(ty, via, name, methods),
            Ty::Traits(bounds) => bounds.clone(),
            Ty::Param(param) => self.param_bounds(param),
            _ => Vec::new(),
        };
        let mut has_unknown_bound = false;
        for bound in bounds {
            let Some(def) = bound.def else {
                has_unknown_bound = true;
                continue;
            };
            let callee = self.trait_callee(def, bound.via, name, &bound.args, ty);
            if let Some(callee) = callee {
                return Lookup::Found(Box::new(callee));
            }
        }
        if has_unknown_bound {
            return Lookup::Unknown;
        }
        let with = |krate, entry: &'w ImplEntry, function: &'w FunctionItem, subst, of_trait| {
            Box::new(Callee {
                place: Place {
                    krate,
                    module: entry.module,
                },
                function,
                outer: &entry.item.generics,
                subst,
                self_type: ty.clone(),
                owner: Owner::Type {
                    written_by: krate,
                    of_trait,
                },
                is_certain: true,
            })
        };
        let mut other_platform = None;
        for (krate, entry) in self.impls(ty, None) {
            let Some(function) = entry.item.functions.get(name) else {
                continue;
            };
            let is_visible = function.is_public || krate == self.here.krate;
            if entry.item.of_trait.is_some() || !is_visible || (methods && !function.has_self) {
                continue;
            }
            if let Some(subst) = self.matches(krate, entry, ty) {
                let callee = with(krate, entry, function, subst, None);
                if !entry.other_platform && !function.other_platform {
                    return Lookup::Found(callee);
                }
                other_platform.get_or_insert(callee);
            }
        }
        if let Some(callee) = other_platform {
            return Lookup::Found(callee);
        }
        let mut certain: Vec<Box<Callee<'w>>> = Vec::new();
        let mut possible: Vec<Box<Callee<'w>>> = Vec::new();
        for (def, via) in self.traits_in_scope() {
            let Some((_, function)) = self.trait_function(def, name, 0) else {
                continue;
            };
            if methods && !function.has_self {
                continue;
            }
            match self.implements(ty, def) {
                Some(Some((subst, entry, krate))) => match entry.item.functions.get(name) {
                    Some(function) => {
                        certain.push(with(krate, entry, function, subst, Some((def, via))));
                    }
                    None => {
                        let args = self.trait_args(krate, entry, &subst, ty);
                        let callee = self.trait_callee(def, via, name, &args, ty);
                        certain.extend(callee.map(Box::new));
                    }
                },
                Some(None) => {
                    let callee = self.trait_callee(def, via, name, &[], ty);
                    possible.extend(callee.map(|callee| {
                        Box::new(Callee {
                            is_certain: false,
                            ..callee
                        })
                    }));
                }
                None => {}
            }
        }
        // The model of the standard library does not have every function of its
        // traits, but the `impl` block of a type says what the type has.
        if certain.is_empty() && possible.is_empty() {
            for (krate, entry) in self.impls(ty, None) {
                let last = entry.item.of_trait.as_ref();
                let last = last.and_then(|path| path.segments.last());
                if let Some(function) = entry.item.functions.get(name)
                    && last.is_some_and(|of| self.is_of_std_trait(of, name))
                    && let Some(subst) = self.matches(krate, entry, ty)
                {
                    return Lookup::Found(with(krate, entry, function, subst, None));
                }
            }
        }
        let std_type = match ty {
            Ty::Adt(adt) if adt.def.krate != STD => None,
            Ty::Adt(adt) => Some(world.entry(adt.def).name.as_str()),
            Ty::Slice(_) => Some("[]"),
            _ => Some(""),
        };
        let may_be_std = std_type.is_some_and(|std_type| {
            may_have_std_function(std_type, name, methods) || self.may_be_of_std_trait(name)
        });
        if may_be_std {
            possible.retain(
                |callee| matches!(callee.owner, Owner::Trait { def, .. } if def.krate == STD),
            );
        }
        // A macro may write a method of the name, which comes before the trait.
        let is_hidden =
            matches!(ty, Ty::Adt(adt) if world.items(adt.def.krate).hidden.contains(name));
        if is_hidden {
            let of_type = match ty {
                Ty::Adt(adt) => self.target(adt.def, adt.via.as_ref()),
                _ => None,
            };
            possible.retain(|callee| {
                let of_trait = match &callee.owner {
                    Owner::Trait { def, via } => self.target(*def, via.as_ref()),
                    _ => None,
                };
                of_type
                    .as_ref()
                    .zip(of_trait)
                    .is_some_and(|(of_type, of_trait)| of_type.krate == of_trait.krate)
            });
        }
        for mut found in [certain, possible] {
            if let Some(callee) = found.pop() {
                // The same function through two traits is still one.
                let is_one = found.iter().all(|other| {
                    other.owner == callee.owner && std::ptr::eq(other.function, callee.function)
                });
                return if is_one {
                    Lookup::Found(callee)
                } else {
                    Lookup::Unknown
                };
            }
        }
        if may_be_std {
            return Lookup::Unknown;
        }
        if is_hidden {
            Lookup::Unknown
        } else {
            Lookup::Missing
        }
    }

    /// The function of a type that only a macro declares. When a trait in scope
    /// has it and code reaches both through one dependency, that is the answer.
    fn undeclared_function(&self, ty: &Ty, via: &Via, name: &str, methods: bool) -> Lookup<'w> {
        let of_type = self.target_of(via, STD);
        let scope = self.names.traits(self.here);
        let mut found = scope.traits.iter().filter(|(def, _)| {
            self.trait_function(*def, name, 0)
                .is_some_and(|(_, function)| function.has_self || !methods)
        });
        if let (Some((def, via)), None) = (found.next(), found.next())
            && let Some(of_type) = of_type
            && let Some(of_trait) = self.target(*def, via.as_ref())
            && of_type.krate == of_trait.krate
            && let Some(callee) = self.trait_callee(*def, via.clone(), name, &[], ty)
        {
            return Lookup::Found(Box::new(callee));
        }
        Lookup::Unknown
    }

    /// The type that must have a method which no source declares. The code
    /// compiles, so the method exists; it is that of the type when nothing else
    /// can have it: no trait in scope, and no type before or after it in the
    /// chain of dereferences.
    fn undeclared_method(&self, steps: &[Ty], name: &str) -> Option<Target> {
        let world = self.names.world;
        let traits = self.names.traits(self.here);
        if traits.has_unknown || self.may_be_of_std_trait(name) {
            return None;
        }
        let is_written_by_macro = |adt: &Adt| {
            world.entry(adt.def).item.by_macro.is_some()
                || world.items(adt.def.krate).hidden.contains(name)
        };
        let of_a_trait = self
            .traits_in_scope()
            .into_iter()
            .any(|(def, _)| self.trait_function(def, name, 0).is_some());
        let last = match steps.last()? {
            Ty::Adt(adt) if adt.def.krate != STD && !self.is_ours(adt.def.krate) => adt,
            _ => return None,
        };
        let may_write_deref = |krate: usize| {
            let hidden = &world.items(krate).hidden;
            hidden.contains("Deref") || hidden.contains("deref")
        };
        // A macro adds `Deref` to a type that it is given or that it names.
        let entry = world.entry(last.def);
        let may_have_deref = match &entry.item.by_macro {
            Some(name) => {
                let place = world.place_of(last.def);
                let found = self.names.named(place, name, Namespace::Macro);
                let is_known = match found.as_slice() {
                    [] => {
                        let hidden = &world.items(last.def.krate).hidden;
                        hidden.contains(&format!("{name}!"))
                    }
                    [
                        Found {
                            item: Item::Macro(krate),
                            ..
                        },
                    ] => !may_write_deref(*krate),
                    _ => false,
                };
                may_write_deref(last.def.krate) || !is_known
            }
            None => {
                may_write_deref(last.def.krate)
                    && world.items(last.def.krate).hidden.contains(&entry.name)
            }
        };
        let is_last_step = !may_have_deref && !self.has_deref(steps.last()?);
        let others = &steps[..steps.len() - 1];
        let others_lack_it = others.iter().all(|step| {
            matches!(step, Ty::Ref(_))
                || matches!(self.own_function(step, name, true), Lookup::Missing)
        });
        (!of_a_trait && is_written_by_macro(last) && is_last_step && others_lack_it)
            .then(|| self.target(last.def, last.via.as_ref()))
            .flatten()
    }

    /// Whether a type has an `impl` block of `Deref`.
    fn has_deref(&self, ty: &Ty) -> bool {
        self.impls(ty, None).iter().any(|(_, entry)| {
            let of_trait = entry.item.of_trait.as_ref();
            of_trait.is_some_and(|path| path.segments.last().is_some_and(|last| last == "Deref"))
        })
    }

    /// The arguments an `impl` block gives to its trait.
    fn trait_args(&self, krate: usize, entry: &ImplEntry, subst: &Subst, ty: &Ty) -> Vec<Ty> {
        let subst = completed(&entry.item.generics, subst.clone());
        let env = Env {
            place: Place {
                krate,
                module: entry.module,
            },
            subst: &subst,
            self_type: ty,
        };
        entry
            .item
            .of_trait
            .iter()
            .flat_map(|path| &path.args)
            .map(|ty| self.ty(ty, &env, 0))
            .collect()
    }

    /// The method a call on a value means, with the type that has it.
    fn method(&self, receiver: &Ty, name: &str) -> Lookup<'w> {
        let mut possible: Option<Box<Callee<'w>>> = None;
        let steps = self.derefs(receiver);
        let undeclared = |otherwise| match self.undeclared_method(&steps, name) {
            Some(target) => Lookup::Undeclared(target),
            None => otherwise,
        };
        for step in &steps {
            // A reference has only what a trait implements on it.
            if let Ty::Ref(_) = step {
                continue;
            }
            match self.own_function(step, name, true) {
                Lookup::Found(callee) => {
                    // A derive or a bound may give a trait of the standard
                    // library to a pointer as well as to what it points to.
                    let is_of_std = |callee: &Callee<'_>| matches!(callee.owner, Owner::Trait { def, .. } if def.krate == STD);
                    let is_guess =
                        (is_of_std(&callee) || !callee.is_certain) && self.deref(step).is_some();
                    if !is_guess {
                        return match possible {
                            // An `impl` block for all types gives the same
                            // function at both steps.
                            Some(other)
                                if other.trait_of_function().is_some()
                                    && other.trait_of_function() == callee.trait_of_function() =>
                            {
                                Lookup::Found(other)
                            }
                            Some(other) if !is_of_std(&other) => Lookup::Unknown,
                            _ => Lookup::Found(callee),
                        };
                    }
                    possible.get_or_insert(callee);
                }
                Lookup::Missing => {}
                Lookup::Unknown | Lookup::Undeclared(_) => return undeclared(Lookup::Unknown),
            }
        }
        if let Some(callee) = possible {
            return Lookup::Found(callee);
        }
        if self.may_be_of_std_trait(name) || self.names.traits(self.here).has_unknown {
            return Lookup::Unknown;
        }
        undeclared(Lookup::Missing)
    }

    /// The path by which code here names a type or a trait of another crate.
    fn target(&self, def: Def, via: Option<&Via>) -> Option<Target> {
        let world = self.names.world;
        if def.krate == STD || self.is_ours(def.krate) {
            return None;
        }
        if let Some(target) = via.and_then(|via| self.target_of(via, def.krate)) {
            return Some(target);
        }
        let exported = |krate: usize| world.exports(krate).get(&def);
        let dependencies = world.dependencies(self.here.krate);
        let direct = dependencies.iter().find(|(_, krate)| **krate == def.krate);
        if let Some((name, _)) = direct {
            let path = exported(def.krate).unwrap_or(&world.entry(def).name);
            return Some(Target {
                path: format!("{name}::{path}"),
                krate: def.krate,
                declared_in: def.krate,
            });
        }
        // A dependency that passes the type on is how the code reaches it.
        let name = world.crate_name(def.krate);
        let mut facades = dependencies
            .iter()
            .filter(|(_, krate)| !self.is_ours(**krate) && world.reaches(**krate, def.krate));
        if let (Some((name, &krate)), None) = (facades.next(), facades.next())
            && let Some(path) = exported(krate)
        {
            return Some(Target {
                path: format!("{name}::{path}"),
                krate,
                declared_in: def.krate,
            });
        }
        // The name may be that of another crate in this package.
        let path = exported(def.krate).unwrap_or(&world.entry(def).name);
        (!dependencies.contains_key(name)).then(|| Target {
            path: format!("{name}::{path}"),
            krate: def.krate,
            declared_in: def.krate,
        })
    }

    /// The target of a path that code of the workspace writes. Another package
    /// may have given the crate a name that this one does not have.
    fn target_of(&self, via: &Via, declared_in: usize) -> Option<Target> {
        let world = self.names.world;
        let (name, rest) = via.path.split_once("::")?;
        let &krate = world.dependencies(via.krate).get(name)?;
        let path = match world.dependencies(self.here.krate).get(name) {
            Some(&known) if known == krate => via.path.clone(),
            Some(_) => return None,
            None => format!("{}::{rest}", world.crate_name(krate)),
        };
        Some(Target {
            path,
            krate,
            declared_in,
        })
    }

    /// The type or trait of another crate that a function belongs to.
    fn owner(&self, callee: &Callee<'_>) -> Option<Target> {
        let of_type = match &callee.self_type {
            Ty::Adt(adt) => self.target(adt.def, adt.via.as_ref()),
            Ty::Undeclared(via) => self.target_of(via, STD),
            _ => None,
        };
        match &callee.owner {
            Owner::Module => None,
            // A trait of the workspace can add methods to a foreign type.
            Owner::Type { written_by, .. } if self.is_ours(*written_by) => None,
            Owner::Type { of_trait, .. } => of_type.or_else(|| {
                let (def, via) = of_trait.as_ref()?;
                self.target(*def, via.as_ref())
            }),
            Owner::Trait { def, via } => {
                let of_trait = self.target(*def, via.as_ref())?;
                // For a type and a trait of one crate, the type says more.
                match of_type {
                    Some(of_type) if of_type.krate == of_trait.krate => Some(of_type),
                    _ => Some(of_trait),
                }
            }
        }
    }
}

/// The traits of the standard library whose methods need no import.
const PRELUDE_TRAITS: &[&str] = &[
    "AsMut",
    "AsRef",
    "Clone",
    "DoubleEndedIterator",
    "ExactSizeIterator",
    "Extend",
    "From",
    "FromIterator",
    "Into",
    "IntoIterator",
    "Default",
    "Iterator",
    "Ord",
    "ToOwned",
    "ToString",
    "TryFrom",
    "TryInto",
];

/// The traits of the prelude that the model has no functions of.
const OTHER_PRELUDE_TRAITS: &[&str] = &["Drop", "Eq", "PartialEq", "PartialOrd"];

fn named_args(params: &[(String, Option<TypeExpr>)], args: &[Ty]) -> Subst {
    params
        .iter()
        .enumerate()
        .map(|(at, (name, _))| {
            let ty = args.get(at).cloned().unwrap_or(Ty::Unknown);
            (name.clone(), ty)
        })
        .collect()
}

/// Every parameter as a variable, except for those that are known.
fn variables(generics: &GenericsItem, known: &Subst) -> Subst {
    generics
        .params
        .iter()
        .map(|(name, _)| {
            let ty = lookup(known, name).filter(|ty| *ty != Ty::Unknown);
            (name.clone(), ty.unwrap_or_else(|| Ty::Var(name.clone())))
        })
        .collect()
}

/// Every parameter with its type, unknown where nothing told it.
fn completed(generics: &GenericsItem, subst: Subst) -> Subst {
    generics
        .params
        .iter()
        .map(|(name, _)| (name.clone(), lookup(&subst, name).unwrap_or(Ty::Unknown)))
        .collect()
}

struct Walker<'n, 'w, 'e> {
    types: Types<'n, 'w>,
    evaluator: &'e CfgEvaluator,
    file_path: &'e str,
    /// The locals in sight, the innermost last.
    locals: Vec<(String, Ty)>,
    /// Where the locals of the innermost item begin. Those outside of it are
    /// not visible in it.
    floor: usize,
    in_macro: bool,
    expansions: &'e Expansions,
    /// The invocation whose expansion is walked.
    expansion: Option<Site>,
    found: FileUses,
}

impl<'w> Walker<'_, 'w, '_> {
    fn bind(&mut self, name: String, ty: Ty) {
        self.locals.push((name, ty));
    }

    fn local(&mut self, name: &str) -> Option<&mut Ty> {
        self.locals[self.floor..]
            .iter_mut()
            .rev()
            .find(|(known, _)| known == name)
            .map(|(_, ty)| ty)
    }

    /// Runs a part of the walk whose locals end with it.
    fn scoped<T>(&mut self, visit: impl FnOnce(&mut Self) -> T) -> T {
        let before = self.locals.len();
        let result = visit(self);
        self.locals.truncate(before);
        result
    }

    /// Runs the walk over an item, which sees no local around it.
    fn in_item(&mut self, generics: Option<&syn::Generics>, visit: impl FnOnce(&mut Self)) {
        let floor = std::mem::replace(&mut self.floor, self.locals.len());
        if let Some(generics) = generics {
            self.types.generics.push(read_generics(generics));
        }
        self.scoped(visit);
        if generics.is_some() {
            self.types.generics.pop();
        }
        self.floor = floor;
    }

    fn items<'i>(&mut self, items: impl Iterator<Item = &'i syn::Item>) {
        for item in items {
            if self
                .evaluator
                .is_enabled(&CfgExpr::from_attrs(item_attrs(item)))
            {
                self.attributes(item_attrs(item), &item_name(item));
                self.item(item);
            }
        }
    }

    fn item(&mut self, item: &syn::Item) {
        match item {
            syn::Item::Mod(item) => {
                let Some((_, items)) = &item.content else {
                    return;
                };
                let around = self.types.here;
                let world = self.types.names.world;
                let name = item.ident.to_string();
                if let Some(module) = world.items(around.krate).block(around.module, &name) {
                    self.types.here.module = module;
                    let generics = std::mem::take(&mut self.types.generics);
                    self.items(items.iter());
                    self.types.generics = generics;
                    self.types.here = around;
                }
            }
            syn::Item::Fn(item) => self.function(&item.sig, &item.block),
            syn::Item::Impl(item) => self.in_item(Some(&item.generics), |walker| {
                let self_type = walker.types.written(&item.self_ty);
                let outer = std::mem::replace(&mut walker.types.self_type, self_type);
                for member in &item.items {
                    match member {
                        syn::ImplItem::Fn(function) => {
                            walker.attributes(&function.attrs, &function.sig.ident.to_string());
                            walker.function(&function.sig, &function.block);
                        }
                        syn::ImplItem::Const(constant) => {
                            let ty = walker.types.written(&constant.ty);
                            walker.expr(&constant.expr, &ty);
                        }
                        _ => {}
                    }
                }
                walker.types.self_type = outer;
            }),
            syn::Item::Trait(item) => self.in_item(Some(&item.generics), |walker| {
                // In a trait, `Self` is a type with the trait.
                let bound = PathExpr {
                    segments: vec![item.ident.to_string()],
                    ..PathExpr::default()
                };
                walker.types.generics.push(GenericsItem {
                    params: vec![("Self".to_string(), None)],
                    bounds: vec![(named_type("Self"), vec![bound])],
                });
                let self_type = Ty::Param("Self".to_string());
                let outer = std::mem::replace(&mut walker.types.self_type, self_type);
                for member in &item.items {
                    if let syn::TraitItem::Fn(function) = member {
                        walker.attributes(&function.attrs, &function.sig.ident.to_string());
                        if let Some(block) = &function.default {
                            walker.function(&function.sig, block);
                        }
                    }
                }
                walker.types.self_type = outer;
                walker.types.generics.pop();
            }),
            syn::Item::Const(item) => self.in_item(None, |walker| {
                let ty = walker.types.written(&item.ty);
                walker.expr(&item.expr, &ty);
            }),
            syn::Item::Static(item) => self.in_item(None, |walker| {
                let ty = walker.types.written(&item.ty);
                walker.expr(&item.expr, &ty);
            }),
            syn::Item::Macro(item) if item.ident.is_none() => {
                let site = site_of(&item.mac);
                if self.expansion.is_none()
                    && let Some(text) = self.expansions.get(&site)
                    && let Ok(file) = syn::parse_str::<syn::File>(text)
                {
                    self.expansion = Some(site);
                    self.items(file.items.iter());
                    self.expansion = None;
                    return;
                }
                self.in_item(None, |walker| {
                    walker.macro_call(&item.mac, &Ty::Unknown);
                });
            }
            _ => {}
        }
    }

    fn function(&mut self, signature: &syn::Signature, block: &syn::Block) {
        self.in_item(Some(&signature.generics), |walker| {
            for input in &signature.inputs {
                match input {
                    syn::FnArg::Typed(typed) => {
                        let ty = walker.types.written(&typed.ty);
                        walker.pattern(&typed.pat, ty);
                    }
                    syn::FnArg::Receiver(receiver) => {
                        let itself = walker.types.self_type.clone();
                        let ty = match &receiver.kind {
                            syn::ReceiverKind::Value => itself,
                            syn::ReceiverKind::Typed(_, ty) => walker.types.written(ty),
                            _ => reference(itself),
                        };
                        walker.bind("self".to_string(), ty);
                    }
                }
            }
            let output = match &signature.output {
                syn::ReturnType::Type(_, ty) => walker.types.written(ty),
                syn::ReturnType::Default => Ty::Unknown,
            };
            walker.block(block, &output);
        });
    }

    /// Records the derives and the attribute macros on an item.
    fn attributes(&mut self, attrs: &[syn::Attribute], item: &str) {
        let mut derived = false;
        for meta in self.evaluator.applied_attrs(attrs) {
            if !meta.path().is_ident("derive") {
                // After a derive, a plain name may be an attribute that the
                // derive reads (`#[command(..)]` for `clap::Parser`).
                if !derived || meta.path().segments.len() > 1 {
                    self.macro_use("attribute-macro", meta.path(), item);
                }
                continue;
            }
            derived = true;
            if let syn::Meta::List(list) = &meta
                && let Ok(derives) =
                    list.parse_args_with(Punctuated::<syn::Path, syn::Token![,]>::parse_terminated)
            {
                for path in &derives {
                    self.macro_use("derive", path, item);
                }
            }
        }
    }

    fn macro_use(&mut self, kind: &'static str, path: &syn::Path, item: &str) {
        let written = read_path(None, path);
        let resolve = |namespace| {
            let names = self.types.names;
            names.resolve(
                self.types.here,
                &written.segments,
                written.absolute,
                namespace,
            )
        };
        let mut found = resolve(Namespace::Macro);
        let is_explicit = match written.segments.as_slice() {
            [name] => self.types.names.is_imported_by_name(self.types.here, name),
            _ => true,
        };
        if found.is_empty() && kind == "derive" && is_explicit {
            // The import names the crate, whatever its source shows.
            found = resolve(Namespace::Type);
        }
        let mut paths = found.iter().filter_map(|found| found.via.as_ref());
        // Two crates that provide the name leave open which one is meant.
        let Some(via) = paths.next().filter(|_| paths.next().is_none()) else {
            return;
        };
        if let Some(target) = self.types.target_of(via, via.krate) {
            self.found.macros.push(MacroUse {
                kind,
                target,
                item: item.to_string(),
                position: crate::position_from_span(self.file_path, path.span()),
            });
        }
    }

    fn block(&mut self, block: &syn::Block, expected: &Ty) -> Ty {
        let around = self.types.here;
        if items_of(block).next().is_some() {
            let items = self.types.names.world.items(around.krate);
            if let Some(module) = items.block(around.module, &block_name(block, self.expansion)) {
                self.types.here.module = module;
            }
        }
        let ty = self.scoped(|walker| {
            walker.items(items_of(block));
            let mut last = Types::unit();
            for (at, statement) in block.stmts.iter().enumerate() {
                let is_last = at + 1 == block.stmts.len();
                last = match statement {
                    syn::Stmt::Local(local) => {
                        walker.let_statement(local);
                        Types::unit()
                    }
                    syn::Stmt::Item(_) => Types::unit(),
                    syn::Stmt::Expr(expr, semicolon) => {
                        let wanted = if is_last && semicolon.is_none() {
                            expected
                        } else {
                            &Ty::Unknown
                        };
                        let ty = walker.expr(expr, wanted);
                        match semicolon {
                            None => ty,
                            // The block may not be left here.
                            Some(_) if diverges(expr) => Ty::Unknown,
                            Some(_) => Types::unit(),
                        }
                    }
                    syn::Stmt::Macro(statement) => {
                        let ty = walker.macro_call(&statement.mac, &Ty::Unknown);
                        if statement.semi_token.is_some() && ty != Ty::Unknown {
                            Types::unit()
                        } else {
                            ty
                        }
                    }
                };
            }
            last
        });
        self.types.here = around;
        ty
    }

    fn let_statement(&mut self, local: &syn::Local) {
        let annotated = match &local.pat {
            syn::Pat::Type(typed) => self.types.written(&typed.ty),
            _ => Ty::Unknown,
        };
        let mut ty = annotated.clone();
        if let Some(init) = &local.init {
            ty = merge(annotated.clone(), self.expr(&init.expr, &annotated));
            if let Some((_, diverge)) = &init.diverge {
                self.expr(diverge, &Ty::Unknown);
            }
        }
        let pattern = match &local.pat {
            syn::Pat::Type(typed) => &typed.pat,
            pattern => pattern,
        };
        self.pattern(pattern, ty);
    }

    /// Binds the names of a pattern that a value of a type is matched with.
    fn pattern(&mut self, pattern: &syn::Pat, ty: Ty) {
        match pattern {
            syn::Pat::Ident(ident) => {
                let bound = if ident.by_ref.is_some() {
                    reference(ty.clone())
                } else {
                    ty.clone()
                };
                self.bind(ident.ident.to_string(), bound);
                if let Some((_, inner)) = &ident.subpat {
                    self.pattern(inner, ty);
                }
            }
            syn::Pat::Type(typed) => {
                let written = self.types.written(&typed.ty);
                self.pattern(&typed.pat, merge(written, ty));
            }
            syn::Pat::Paren(paren) => self.pattern(&paren.pat, ty),
            syn::Pat::Guard(guarded) => {
                self.pattern(&guarded.pat, ty);
                self.expr(&guarded.guard, &Ty::Unknown);
            }
            syn::Pat::Reference(inner) => {
                let ty = match ty {
                    Ty::Ref(inner) => *inner,
                    _ => Ty::Unknown,
                };
                self.pattern(&inner.pat, ty);
            }
            syn::Pat::Or(or) => {
                for case in &or.cases {
                    self.pattern(case, ty.clone());
                }
            }
            syn::Pat::Tuple(tuple) => {
                let types = match referent(&ty) {
                    Ty::Tuple(types) => types.clone(),
                    _ => Vec::new(),
                };
                self.pattern_list(&tuple.elems, &types, matches!(ty, Ty::Ref(_)));
            }
            syn::Pat::Slice(slice) => {
                let of = self
                    .types
                    .derefs(&ty)
                    .into_iter()
                    .find_map(|step| match step {
                        Ty::Slice(element) => Some(*element),
                        _ => None,
                    })
                    .unwrap_or(Ty::Unknown);
                for element in &slice.elems {
                    let is_rest = matches!(element, syn::Pat::Ident(ident)
                        if matches!(ident.subpat.as_ref().map(|(_, pat)| &**pat),
                            Some(syn::Pat::Rest(_))));
                    let of = if is_rest {
                        Ty::Slice(Box::new(of.clone()))
                    } else {
                        of.clone()
                    };
                    let of = if matches!(ty, Ty::Ref(_)) {
                        reference(of)
                    } else {
                        of
                    };
                    self.pattern(element, of);
                }
            }
            syn::Pat::TupleStruct(tuple) => {
                let path = read_path(tuple.qself.as_ref(), &tuple.path);
                let types = self.fields_of(&path, &ty);
                let types: Vec<Ty> = types.into_iter().map(|(_, ty)| ty).collect();
                self.pattern_list(&tuple.elems, &types, matches!(ty, Ty::Ref(_)));
            }
            syn::Pat::Struct(fields) => {
                let path = read_path(fields.qself.as_ref(), &fields.path);
                let types = self.fields_of(&path, &ty);
                for field in &fields.fields {
                    let name = match &field.member {
                        syn::Member::Named(name) => name.to_string(),
                        syn::Member::Unnamed(index) => index.index.to_string(),
                    };
                    let mut of = lookup(&types, &name).unwrap_or(Ty::Unknown);
                    if matches!(ty, Ty::Ref(_)) {
                        of = reference(of);
                    }
                    self.pattern(&field.pat, of);
                }
            }
            _ => {}
        }
    }

    fn pattern_list(
        &mut self,
        patterns: &Punctuated<syn::Pat, syn::Token![,]>,
        types: &[Ty],
        by_reference: bool,
    ) {
        let rest = patterns
            .iter()
            .position(|pattern| matches!(pattern, syn::Pat::Rest(_)));
        for (at, pattern) in patterns.iter().enumerate() {
            // Behind `..`, the elements count from the end.
            let at = match rest {
                Some(rest) if at > rest => (types.len() + at).checked_sub(patterns.len()),
                _ => Some(at),
            };
            let ty = at
                .and_then(|at| types.get(at))
                .cloned()
                .unwrap_or(Ty::Unknown);
            let ty = if by_reference { reference(ty) } else { ty };
            self.pattern(pattern, ty);
        }
    }

    /// The fields of the struct or the variant that a pattern or a literal
    /// names, for a value of a type.
    fn fields_of(&self, path: &PathExpr, ty: &Ty) -> Subst {
        let Some((def, variant)) = self.constructed(path) else {
            return Subst::new();
        };
        let entry = self.types.names.world.entry(def);
        let args = match referent(ty) {
            Ty::Adt(adt) if adt.def == def => adt.args.clone(),
            _ => Vec::new(),
        };
        self.field_types(def, variant, named_args(&entry.item.generics.params, &args))
    }

    /// The struct or the variant that a path constructs.
    fn constructed(&self, path: &PathExpr) -> Option<(Def, Option<usize>)> {
        let names = self.types.names;
        let world = names.world;
        if path.qself.is_none()
            && path.segments.first().is_some_and(|first| first == "Self")
            && let Ty::Adt(adt) = &self.types.self_type
        {
            return match (path.segments.get(1), &world.entry(adt.def).item.kind) {
                (None, _) => Some((adt.def, None)),
                (Some(name), TypeKind::Enum(variants)) => {
                    let at = variants.iter().position(|(variant, _)| variant == name)?;
                    Some((adt.def, Some(at)))
                }
                _ => None,
            };
        }
        for namespace in [Namespace::Type, Namespace::Value] {
            let found = names.resolve(self.types.here, &path.segments, path.absolute, namespace);
            match found.as_slice() {
                [
                    Found {
                        item: Item::Variant(def, at),
                        ..
                    },
                ] => return Some((*def, Some(*at))),
                [
                    Found {
                        item: Item::Type(def),
                        ..
                    },
                ] => {
                    return match self.types.adt(*def, Vec::new(), None, 0) {
                        Ty::Adt(adt) => Some((adt.def, None)),
                        _ => None,
                    };
                }
                _ => {}
            }
        }
        None
    }

    fn fields(&self, def: Def, variant: Option<usize>) -> Option<&'w Fields> {
        match (&self.types.names.world.entry(def).item.kind, variant) {
            (TypeKind::Struct(fields), None) => Some(fields),
            (TypeKind::Enum(variants), Some(at)) => variants.get(at).map(|(_, fields)| fields),
            _ => None,
        }
    }

    fn field_types(&self, def: Def, variant: Option<usize>, subst: Subst) -> Subst {
        let env = Env {
            place: self.types.names.world.place_of(def),
            subst: &subst,
            self_type: &Ty::Unknown,
        };
        self.fields(def, variant)
            .into_iter()
            .flatten()
            .map(|(name, ty)| (name.clone(), self.types.ty(ty, &env, 0)))
            .collect()
    }

    /// The type of an expression. The walk goes through it once, and records
    /// the calls in it. `expected` is what the code around needs.
    fn expr(&mut self, expr: &syn::Expr, expected: &Ty) -> Ty {
        let unknown = &Ty::Unknown;
        match expr {
            syn::Expr::Paren(paren) => self.expr(&paren.expr, expected),
            syn::Expr::Group(group) => self.expr(&group.expr, expected),
            syn::Expr::Path(path) => self.path_value(path),
            syn::Expr::Lit(literal) => self.literal(&literal.lit),
            syn::Expr::MethodCall(call) => self.method_call(call, expected),
            syn::Expr::Call(call) => self.call(call, expected),
            syn::Expr::Macro(call) => self.macro_call(&call.mac, expected),
            syn::Expr::Reference(inner) => {
                let expected = match expected {
                    Ty::Ref(expected) => expected,
                    _ => unknown,
                };
                reference(self.expr(&inner.expr, expected))
            }
            syn::Expr::Unary(unary) => {
                let ty = self.expr(&unary.expr, unknown);
                match unary.op {
                    syn::UnOp::Deref(_) => self.types.deref(&ty).unwrap_or(Ty::Unknown),
                    _ if matches!(&ty, Ty::Adt(adt) if adt.def.krate == STD) => ty,
                    _ => Ty::Unknown,
                }
            }
            syn::Expr::Field(field) => {
                let base = self.expr(&field.base, unknown);
                self.field(&base, &field.member)
            }
            syn::Expr::Index(index) => {
                let base = self.expr(&index.expr, unknown);
                self.expr(&index.index, unknown);
                self.index(&base, matches!(&*index.index, syn::Expr::Range(_)))
            }
            syn::Expr::Try(attempt) => {
                let wanted = match expected {
                    Ty::Unknown => Ty::Unknown,
                    expected => self
                        .types
                        .std_type(&["result", "Result"], vec![expected.clone()]),
                };
                let ty = self.expr(&attempt.expr, &wanted);
                match &ty {
                    Ty::Adt(adt)
                        if self.types.is_std(&ty, "Result") || self.types.is_std(&ty, "Option") =>
                    {
                        adt.args.first().cloned().unwrap_or(Ty::Unknown)
                    }
                    _ => Ty::Unknown,
                }
            }
            syn::Expr::Await(wait) => {
                let ty = self.expr(&wait.base, unknown);
                self.types.projection(&ty, "Output", None, 0)
            }
            syn::Expr::Assign(assign) => {
                let left = self.expr(&assign.left, unknown);
                let right = self.expr(&assign.right, &left);
                if !self.in_macro {
                    self.refine(&assign.left, right);
                }
                Types::unit()
            }
            syn::Expr::Binary(binary) => self.binary(binary),
            syn::Expr::Block(block) => self.block(&block.block, expected),
            syn::Expr::Unsafe(block) => self.block(&block.block, expected),
            syn::Expr::Const(block) => self.block(&block.block, expected),
            syn::Expr::Async(block) => {
                let output = self.block(&block.block, unknown);
                self.types.future(output)
            }
            syn::Expr::If(branch) => {
                let then = self.scoped(|walker| {
                    walker.expr(&branch.cond, unknown);
                    walker.block(&branch.then_branch, expected)
                });
                match &branch.else_branch {
                    Some((_, otherwise)) => {
                        let otherwise = self.expr(otherwise, expected);
                        merge(then, otherwise)
                    }
                    None => Types::unit(),
                }
            }
            // The names stay in sight for the rest of the condition and the
            // block behind it.
            syn::Expr::Let(condition) => {
                let ty = self.expr(&condition.expr, unknown);
                self.pattern(&condition.pat, ty);
                self.types.primitive("bool")
            }
            syn::Expr::Match(choice) => {
                let ty = self.expr(&choice.expr, unknown);
                let mut result = Ty::Unknown;
                for arm in &choice.arms {
                    let arm = self.scoped(|walker| {
                        walker.pattern(&arm.pat, ty.clone());
                        walker.expr(&arm.body, expected)
                    });
                    result = merge(result, arm);
                }
                result
            }
            syn::Expr::While(repeat) => self.scoped(|walker| {
                walker.expr(&repeat.cond, unknown);
                walker.block(&repeat.body, unknown);
                Types::unit()
            }),
            syn::Expr::Loop(repeat) => {
                self.block(&repeat.body, unknown);
                Ty::Unknown
            }
            syn::Expr::ForLoop(repeat) => {
                let over = self.expr(&repeat.expr, unknown);
                let item = self.types.projection(&over, "Item", None, 0);
                self.scoped(|walker| {
                    walker.pattern(&repeat.pat, item);
                    walker.block(&repeat.body, unknown);
                });
                Types::unit()
            }
            syn::Expr::Closure(closure) => {
                let (inputs, output) = match expected {
                    Ty::Fn(inputs, output) => (inputs.clone(), (**output).clone()),
                    _ => (Vec::new(), Ty::Unknown),
                };
                self.closure(closure, &inputs, &output)
            }
            syn::Expr::Struct(literal) => {
                let path = read_path(literal.qself.as_ref(), &literal.path);
                let of = self.constructed(&path);
                let mut ty = match of {
                    Some((def, _)) => {
                        let mut segments = path.clone();
                        if self.types.names.world.entry(def).name
                            != *path.segments.last().unwrap_or(&String::new())
                            && path.segments.len() > 1
                        {
                            segments.segments.pop();
                        }
                        let written = self.types.read(&TypeExpr::Path(segments));
                        match written {
                            Ty::Adt(adt) if adt.def == def => Ty::Adt(adt),
                            _ => self.types.adt(def, Vec::new(), None, 0),
                        }
                    }
                    None => Ty::Unknown,
                };
                let types = self.fields_of(&path, &ty);
                let mut given = Subst::new();
                for field in &literal.fields {
                    let name = match &field.member {
                        syn::Member::Named(name) => name.to_string(),
                        syn::Member::Unnamed(index) => index.index.to_string(),
                    };
                    let wanted = lookup(&types, &name).unwrap_or(Ty::Unknown);
                    let value = self.expr(&field.expr, &wanted);
                    given.push((name, value));
                }
                if let Some(rest) = &literal.rest {
                    let rest = self.expr(rest, &ty);
                    ty = merge(ty, rest);
                }
                match of {
                    Some((def, variant)) => merge(ty, self.built(def, variant, &given)),
                    None => ty,
                }
            }
            syn::Expr::Tuple(tuple) => {
                let wanted = match expected {
                    Ty::Tuple(types) => types.clone(),
                    _ => Vec::new(),
                };
                let types = tuple.elems.iter().enumerate().map(|(at, element)| {
                    let wanted = wanted.get(at).unwrap_or(unknown);
                    self.expr(element, wanted)
                });
                Ty::Tuple(types.collect())
            }
            syn::Expr::Array(array) => {
                let wanted = match expected {
                    Ty::Slice(element) => element,
                    _ => unknown,
                };
                let mut of = Ty::Unknown;
                for element in &array.elems {
                    of = merge(of, self.expr(element, wanted));
                }
                Ty::Slice(Box::new(of))
            }
            syn::Expr::Repeat(repeat) => {
                let of = self.expr(&repeat.expr, unknown);
                self.expr(&repeat.len, unknown);
                Ty::Slice(Box::new(of))
            }
            syn::Expr::Range(range) => {
                let mut of = Ty::Unknown;
                for end in [&range.start, &range.end].into_iter().flatten() {
                    of = merge(of, self.expr(end, unknown));
                }
                self.types.std_type(&["ops", "Range"], vec![of])
            }
            syn::Expr::Cast(cast) => {
                self.expr(&cast.expr, unknown);
                self.types.written(&cast.ty)
            }
            syn::Expr::Return(result) => {
                if let Some(value) = &result.expr {
                    self.expr(value, unknown);
                }
                Ty::Unknown
            }
            syn::Expr::Break(result) => {
                if let Some(value) = &result.expr {
                    self.expr(value, unknown);
                }
                Ty::Unknown
            }
            syn::Expr::Yield(result) => {
                if let Some(value) = &result.expr {
                    self.expr(value, unknown);
                }
                Ty::Unknown
            }
            _ => Ty::Unknown,
        }
    }

    fn literal(&self, literal: &syn::Lit) -> Ty {
        match literal {
            syn::Lit::Str(_) => reference(self.types.primitive("str")),
            syn::Lit::ByteStr(_) => reference(Ty::Slice(Box::new(self.types.primitive("u8")))),
            syn::Lit::Char(_) => self.types.primitive("char"),
            syn::Lit::Byte(_) => self.types.primitive("u8"),
            syn::Lit::Bool(_) => self.types.primitive("bool"),
            syn::Lit::Int(number) if !number.suffix().is_empty() => {
                self.types.primitive(number.suffix())
            }
            syn::Lit::Float(number) if !number.suffix().is_empty() => {
                self.types.primitive(number.suffix())
            }
            _ => Ty::Unknown,
        }
    }

    fn binary(&mut self, binary: &syn::ExprBinary) -> Ty {
        let left = self.expr(&binary.left, &Ty::Unknown);
        let right = self.expr(&binary.right, &Ty::Unknown);
        use syn::BinOp;
        match binary.op {
            BinOp::Eq(_)
            | BinOp::Ne(_)
            | BinOp::Lt(_)
            | BinOp::Le(_)
            | BinOp::Gt(_)
            | BinOp::Ge(_)
            | BinOp::And(_)
            | BinOp::Or(_) => self.types.primitive("bool"),
            BinOp::AddAssign(_)
            | BinOp::SubAssign(_)
            | BinOp::MulAssign(_)
            | BinOp::DivAssign(_)
            | BinOp::RemAssign(_)
            | BinOp::BitXorAssign(_)
            | BinOp::BitAndAssign(_)
            | BinOp::BitOrAssign(_)
            | BinOp::ShlAssign(_)
            | BinOp::ShrAssign(_) => Types::unit(),
            // Between numbers, and for a `String`, the result is like the
            // operands.
            _ => {
                let is_plain = |ty: &Ty| {
                    matches!(referent(ty), Ty::Adt(adt)
                    if adt.def.krate == STD && adt.args.is_empty())
                };
                if is_plain(&left) && (is_plain(&right) || right == Ty::Unknown) {
                    referent(&left).clone()
                } else if left == Ty::Unknown
                    && is_plain(&right)
                    && !self.types.is_std(referent(&right), "str")
                    && !matches!(binary.op, BinOp::Shl(_) | BinOp::Shr(_))
                    && matches!(&*binary.left, syn::Expr::Lit(_))
                {
                    referent(&right).clone()
                } else {
                    Ty::Unknown
                }
            }
        }
    }

    fn field(&self, base: &Ty, member: &syn::Member) -> Ty {
        let name = match member {
            syn::Member::Named(name) => name.to_string(),
            syn::Member::Unnamed(index) => index.index.to_string(),
        };
        for step in self.types.derefs(base) {
            match &step {
                Ty::Tuple(types) => {
                    let at = name.parse::<usize>().ok();
                    return at
                        .and_then(|at| types.get(at))
                        .cloned()
                        .unwrap_or(Ty::Unknown);
                }
                Ty::Adt(adt) => {
                    let has_field = self
                        .fields(adt.def, None)
                        .is_some_and(|fields| fields.iter().any(|(known, _)| *known == name));
                    if has_field {
                        let params = &self.types.names.world.entry(adt.def).item.generics.params;
                        let types = self.field_types(adt.def, None, named_args(params, &adt.args));
                        return lookup(&types, &name).unwrap_or(Ty::Unknown);
                    }
                }
                _ => {}
            }
        }
        Ty::Unknown
    }

    fn index(&self, base: &Ty, is_range: bool) -> Ty {
        for step in self.types.derefs(base) {
            match &step {
                Ty::Slice(_) if is_range => return step,
                Ty::Slice(element) => return (**element).clone(),
                Ty::Adt(_) if self.types.is_std(&step, "str") => return step,
                Ty::Adt(_) => {
                    let output = self.types.projection(&step, "Output", Some("Index"), 0);
                    if output != Ty::Unknown {
                        return output;
                    }
                }
                _ => {}
            }
        }
        Ty::Unknown
    }

    /// Fills the type of a local from a value it is given or a call on it.
    fn refine(&mut self, target: &syn::Expr, ty: Ty) {
        let name = match target {
            syn::Expr::Path(path) if path.qself.is_none() => path.path.get_ident(),
            _ => None,
        };
        if let Some(name) = name
            && let Some(local) = self.local(&name.to_string())
        {
            *local = match (local.clone(), ty) {
                (Ty::Ref(known), ty) if !matches!(ty, Ty::Ref(_)) => {
                    Ty::Ref(Box::new(merge(*known, ty)))
                }
                (known, ty) => merge(known, ty),
            };
        }
    }

    /// Walks over a closure with the types of its parameters.
    fn closure(&mut self, closure: &syn::ExprClosure, inputs: &[Ty], expected: &Ty) -> Ty {
        self.scoped(|walker| {
            let mut types = Vec::with_capacity(closure.inputs.len());
            for (at, input) in closure.inputs.iter().enumerate() {
                let mut ty = inputs.get(at).cloned().unwrap_or(Ty::Unknown);
                if let syn::Pat::Type(typed) = input {
                    ty = merge(walker.types.written(&typed.ty), ty);
                }
                walker.pattern(input, ty.clone());
                types.push(ty);
            }
            let written = match &closure.output {
                syn::ReturnType::Type(_, ty) => walker.types.written(ty),
                syn::ReturnType::Default => Ty::Unknown,
            };
            let expected = merge(written.clone(), expected.clone());
            let mut output = merge(written, walker.expr(&closure.body, &expected));
            if closure.asyncness.is_some() {
                output = walker.types.future(output);
            }
            Ty::Fn(types, Box::new(output))
        })
    }

    /// Records a call. In what a macro writes, those without an answer count
    /// too, as they look the same as others.
    fn record(&mut self, at: Span, method: &syn::Ident, receiver: String, target: Option<Use>) {
        let start = at.start();
        let written = (start.line, start.column + 1);
        let is_expanded = self.expansion.is_some();
        let (line, column) = self.expansion.unwrap_or(written);
        let target = match target {
            Some(target) => target,
            None if is_expanded => Use::Unknown,
            None => return,
        };
        self.found.calls.push(CallUse {
            line,
            column,
            method: method.to_string(),
            receiver,
            is_expanded,
            target,
        });
    }

    fn macro_call(&mut self, call: &syn::Macro, expected: &Ty) -> Ty {
        let site = site_of(call);
        if self.expansion.is_none()
            && let Some(text) = self.expansions.get(&site)
            && let Some(block) = expanded_block(text)
        {
            self.expansion = Some(site);
            let ty = self.block(&block, expected);
            self.expansion = None;
            return ty;
        }
        let name = call
            .path
            .segments
            .last()
            .map(|last| last.ident.to_string())
            .unwrap_or_default();
        let mut arguments = Vec::new();
        // `println!("{}", grid.num_rows())` evaluates its arguments where it
        // stands. Arguments that are not expressions are left out.
        let parsed =
            call.parse_body_with(Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated);
        match parsed {
            Ok(parsed) => arguments.extend(parsed),
            Err(_) if name == "json" => {
                let tokens: Vec<_> = call.tokens.clone().into_iter().collect();
                crate::collector::collect_json_values(&tokens, &mut arguments);
            }
            Err(_) if name == "vec" => {
                arguments.extend(call.parse_body::<syn::ExprRepeat>().map(syn::Expr::Repeat));
                let repeated = syn::parse2::<Repeated>(call.tokens.clone());
                arguments.extend(
                    repeated
                        .into_iter()
                        .flat_map(|repeated| [repeated.0, repeated.1]),
                );
                arguments.truncate(2);
            }
            Err(_) if name == "matches" => {
                if let Ok(matched) = syn::parse2::<Matched>(call.tokens.clone()) {
                    self.scoped(|walker| {
                        let ty = walker.expr(&matched.value, &Ty::Unknown);
                        walker.pattern(&matched.pattern, ty);
                        if let Some(guard) = &matched.guard {
                            walker.expr(guard, &Ty::Unknown);
                        }
                    });
                }
            }
            Err(_) => {}
        }
        let was_in_macro = std::mem::replace(&mut self.in_macro, true);
        let types: Vec<Ty> = self.scoped(|walker| {
            let types = arguments.iter();
            types
                .map(|argument| walker.expr(argument, &Ty::Unknown))
                .collect()
        });
        self.in_macro = was_in_macro;
        let path = read_path(None, &call.path);
        let found = self.types.names.resolve(
            self.types.here,
            &path.segments,
            path.absolute,
            Namespace::Macro,
        );
        match found.as_slice() {
            [] => {}
            [Found { via: Some(via), .. }] if name == "json" => return self.types.json_value(via),
            _ => return Ty::Unknown,
        }
        match name.as_str() {
            "format" => self.types.std_type(&["string", "String"], Vec::new()),
            "matches" | "cfg" => self.types.primitive("bool"),
            "vec" => {
                let of = types.into_iter().fold(Ty::Unknown, merge);
                self.types.std_type(&["vec", "Vec"], vec![of])
            }
            "dbg" if types.len() == 1 => types.into_iter().next().unwrap_or(Ty::Unknown),
            "println" | "eprintln" | "print" | "eprint" | "assert" | "assert_eq" | "assert_ne"
            | "debug_assert" | "debug_assert_eq" | "debug_assert_ne" => Types::unit(),
            _ => Ty::Unknown,
        }
    }

    fn method_call(&mut self, call: &syn::ExprMethodCall, expected: &Ty) -> Ty {
        let receiver = self.expr(&call.receiver, &Ty::Unknown);
        let name = call.method.to_string();
        let found = self.types.method(&receiver, &name);
        let target = match &found {
            Lookup::Found(callee) => self.types.owner(callee).map(|target| {
                match (&callee.owner, referent(&callee.self_type)) {
                    (Owner::Trait { .. }, Ty::Adt(adt))
                        if callee.is_certain && self.types.is_ours(adt.def.krate) =>
                    {
                        Use::Inherited(target)
                    }
                    (Owner::Trait { .. }, Ty::Traits(_) | Ty::Param(_)) => Use::Dispatched(target),
                    _ => Use::Known(target),
                }
            }),
            Lookup::Undeclared(target) => Some(Use::Known(target.clone())),
            Lookup::Missing | Lookup::Unknown => self.guess(&name).map(Use::Guess),
        };
        let written = quote::ToTokens::to_token_stream(&call.receiver).to_string();
        self.record(call.span(), &call.method, written, target);
        let args: Vec<&syn::Expr> = call.args.iter().collect();
        let Lookup::Found(callee) = found else {
            self.arguments(&args);
            return Ty::Unknown;
        };
        let turbofish = match &call.turbofish {
            Some(arguments) => self.type_arguments(&arguments.args),
            None => Vec::new(),
        };
        let item =
            (name == "collect").then(|| self.types.projection(&callee.self_type, "Item", None, 0));
        let had_unknown = has_unknown(&callee.self_type);
        let (mut result, self_type) = self.call_function(&callee, &args, &turbofish, expected);
        if had_unknown && let Ty::Adt(_) = &callee.self_type {
            self.refine(&call.receiver, self_type);
        }
        if let Some(item) = item {
            result = self.collected(merge(result, expected.clone()), item);
        }
        result
    }

    /// The one trait in scope that has a method of the name, for a value of an
    /// unknown type.
    fn guess(&self, name: &str) -> Option<Target> {
        if STD_METHODS.contains(name) {
            return None;
        }
        let scope = self.types.names.traits(self.types.here);
        let mut found = scope.traits.iter().filter(|(def, _)| {
            self.types
                .trait_function(*def, name, 0)
                .is_some_and(|(_, function)| function.has_self)
        });
        let (def, via) = found.next().filter(|_| found.next().is_none())?;
        self.types.target(*def, via.as_ref())
    }

    /// The collection that an iterator over `item` is collected into.
    fn collected(&self, into: Ty, item: Ty) -> Ty {
        let Ty::Adt(mut adt) = into else {
            return into;
        };
        if adt.def.krate != STD {
            return Ty::Adt(adt);
        }
        match self.types.names.world.entry(adt.def).name.as_str() {
            "Vec" | "VecDeque" | "HashSet" | "BTreeSet" | "BinaryHeap" | "LinkedList" => {
                if let Some(of) = adt.args.first_mut() {
                    *of = merge(of.clone(), item);
                }
            }
            "HashMap" | "BTreeMap" => {
                if let Ty::Tuple(types) = item {
                    for (of, ty) in adt.args.iter_mut().zip(types) {
                        *of = merge(of.clone(), ty);
                    }
                }
            }
            "Result" | "Option" => {
                if let Ty::Adt(item) = item
                    && item.def == adt.def
                {
                    let mut given = item.args.into_iter();
                    if let (Some(of), Some(item)) = (adt.args.first_mut(), given.next()) {
                        *of = self.collected(of.clone(), item);
                    }
                    for (of, ty) in adt.args.iter_mut().skip(1).zip(given) {
                        *of = merge(of.clone(), ty);
                    }
                }
            }
            _ => {}
        }
        Ty::Adt(adt)
    }

    fn type_arguments(
        &self,
        arguments: &Punctuated<syn::GenericArgument, syn::Token![,]>,
    ) -> Vec<Ty> {
        arguments
            .iter()
            .filter_map(|argument| match argument {
                syn::GenericArgument::Type(ty) => Some(self.types.written(ty)),
                _ => None,
            })
            .collect()
    }

    fn arguments(&mut self, args: &[&syn::Expr]) -> Vec<Ty> {
        args.iter()
            .map(|argument| self.expr(argument, &Ty::Unknown))
            .collect()
    }

    /// Walks over the arguments of a call, and gives the type of its result and
    /// that of the value or the type it is made on.
    fn call_function(
        &mut self,
        callee: &Callee<'w>,
        args: &[&syn::Expr],
        turbofish: &[Ty],
        expected: &Ty,
    ) -> (Ty, Ty) {
        let function = callee.function;
        let mut subst: Subst = callee
            .subst
            .iter()
            .filter(|(_, ty)| *ty != Ty::Unknown)
            .cloned()
            .collect();
        for ((name, _), ty) in function.generics.params.iter().zip(turbofish) {
            if *ty != Ty::Unknown {
                subst.push((name.clone(), ty.clone()));
            }
        }
        // `Type::method(&value, ..)` passes the value like an argument.
        let inputs: Vec<Option<&TypeExpr>> =
            if function.has_self && args.len() == function.inputs.len() + 1 {
                std::iter::once(None)
                    .chain(function.inputs.iter().map(Some))
                    .collect()
            } else {
                function.inputs.iter().map(Some).collect()
            };
        // What a closure gets follows from the other arguments, so these come
        // first.
        for closures in [false, true] {
            for (at, argument) in args.iter().enumerate() {
                if matches!(argument, syn::Expr::Closure(_)) != closures {
                    continue;
                }
                let Some(input) = inputs.get(at).copied().flatten() else {
                    self.expr(argument, &Ty::Unknown);
                    continue;
                };
                let pattern = self.instance(callee, input, &subst);
                let wanted = self.wanted(callee, &pattern, &subst);
                let actual = self.expr(argument, &wanted);
                if !unify(&pattern, &actual, &mut subst)
                    && let Ty::Ref(pattern) = &pattern
                {
                    // `&vec` is passed for a `&[T]`.
                    for step in self.types.derefs(&actual) {
                        if unify(pattern, &step, &mut subst) {
                            break;
                        }
                    }
                }
                self.unify_bounds(callee, &pattern, &actual, &mut subst);
            }
        }
        let output = self.instance(callee, &function.output, &subst);
        // A result that nothing else tells is what the code around needs.
        if let Ty::Var(name) = &output
            && *expected != Ty::Unknown
        {
            subst.push((name.clone(), expected.clone()));
        }
        let subst: Subst = [callee.outer, &function.generics]
            .into_iter()
            .flat_map(|generics| completed(generics, subst.clone()))
            .collect();
        let self_type = match &callee.self_type {
            Ty::Adt(adt) if matches!(callee.owner, Owner::Type { .. }) => {
                let refined = self.refined(callee, adt, &subst);
                merge(callee.self_type.clone(), refined)
            }
            ty => ty.clone(),
        };
        let env = Env {
            place: callee.place,
            subst: &subst,
            self_type: &self_type,
        };
        let output = self.types.ty(&function.output, &env, 0);
        let output = if function.is_async {
            self.types.future(output)
        } else {
            output
        };
        (output, self_type)
    }

    /// The type of the `impl` block with what the arguments told.
    fn refined(&self, callee: &Callee<'_>, adt: &Adt, subst: &Subst) -> Ty {
        let items = self.types.names.world.items(callee.place.krate);
        let entry = items
            .impls
            .iter()
            .find(|entry| std::ptr::eq(&entry.item.generics, callee.outer));
        let Some(self_type) = entry.and_then(|entry| entry.item.self_type.as_ref()) else {
            return Ty::Adt(adt.clone());
        };
        let env = Env {
            place: callee.place,
            subst,
            self_type: &Ty::Unknown,
        };
        self.types.ty(self_type, &env, 0)
    }

    /// A type of a signature with what is known of its parameters.
    fn instance(&self, callee: &Callee<'_>, ty: &TypeExpr, subst: &Subst) -> Ty {
        let known: Subst = [callee.outer, &callee.function.generics]
            .into_iter()
            .flat_map(|generics| variables(generics, subst))
            .collect();
        let env = Env {
            place: callee.place,
            subst: &known,
            self_type: &callee.self_type,
        };
        self.types.ty(ty, &env, 0)
    }

    /// The bounds of a signature on a parameter, or those of an `impl Trait`.
    fn bounds_of(&self, callee: &Callee<'_>, pattern: &Ty, subst: &Subst) -> Vec<Bound> {
        let name = match pattern {
            Ty::Traits(bounds) => return bounds.clone(),
            Ty::Ref(inner) => return self.bounds_of(callee, inner, subst),
            Ty::Adt(adt) if self.types.is_std(pattern, "Box") => {
                return adt
                    .args
                    .first()
                    .map(|inner| self.bounds_of(callee, inner, subst))
                    .unwrap_or_default();
            }
            Ty::Var(name) => name,
            _ => return Vec::new(),
        };
        let known: Subst = [callee.outer, &callee.function.generics]
            .into_iter()
            .flat_map(|generics| variables(generics, subst))
            .collect();
        let env = Env {
            place: callee.place,
            subst: &known,
            self_type: &callee.self_type,
        };
        [callee.outer, &callee.function.generics]
            .into_iter()
            .flat_map(|generics| &generics.bounds)
            .filter(|(ty, _)| {
                matches!(ty, TypeExpr::Path(path)
                if path.segments.len() == 1 && path.segments[0] == *name)
            })
            .flat_map(|(_, bounds)| bounds)
            .map(|bound| self.types.bound(bound, &env, 1))
            .collect()
    }

    /// What an argument has to be: for a closure, the function it stands for.
    fn wanted(&self, callee: &Callee<'_>, pattern: &Ty, subst: &Subst) -> Ty {
        for bound in self.bounds_of(callee, pattern, subst) {
            if let ([Ty::Tuple(inputs)], Some(output)) =
                (bound.args.as_slice(), lookup(&bound.bindings, "Output"))
            {
                return Ty::Fn(
                    inputs.iter().cloned().map(without_variables).collect(),
                    Box::new(without_variables(output)),
                );
            }
        }
        without_variables(pattern.clone())
    }

    /// Learns from what an argument's type has for the bounds of its parameter.
    fn unify_bounds(&self, callee: &Callee<'_>, pattern: &Ty, actual: &Ty, subst: &mut Subst) {
        for bound in self.bounds_of(callee, pattern, subst) {
            let is_callable = bound.def.is_some_and(|def| {
                def.krate == STD && self.types.names.world.entry(def).name.starts_with("Fn")
            });
            let of_trait = is_callable.then_some("Fn");
            for (name, wanted) in &bound.bindings {
                let given = self
                    .types
                    .projection(referent_for(actual), name, of_trait, 0);
                unify(wanted, &given, subst);
            }
        }
    }

    /// The type of a struct or an enum with the given fields.
    fn built(&self, def: Def, variant: Option<usize>, given: &Subst) -> Ty {
        let generics = &self.types.names.world.entry(def).item.generics;
        let types = self.field_types(def, variant, variables(generics, &Subst::new()));
        let mut subst = Subst::new();
        for (name, actual) in given {
            if let Some(pattern) = lookup(&types, name) {
                unify(&pattern, actual, &mut subst);
            }
        }
        let args = completed(generics, subst);
        let args = args.into_iter().map(|(_, ty)| ty).collect();
        self.types.adt(def, args, None, 0)
    }

    fn call(&mut self, call: &syn::ExprCall, expected: &Ty) -> Ty {
        let args: Vec<&syn::Expr> = call.args.iter().collect();
        let syn::Expr::Path(path) = &*call.func else {
            let function = self.expr(&call.func, &Ty::Unknown);
            self.arguments(&args);
            return match referent(&function) {
                Ty::Fn(_, output) => (**output).clone(),
                _ => Ty::Unknown,
            };
        };
        let value = self.value(path);
        let target = match &value {
            Value::Function(callee, _) if !matches!(callee.owner, Owner::Module) => {
                self.types.owner(callee).map(|target| match &callee.owner {
                    // `Trait::function(value)` may run the function of any
                    // type with the trait.
                    Owner::Trait { .. } => Use::Dispatched(target),
                    _ => Use::Known(target),
                })
            }
            Value::Constructor(def, Some(_), Ty::Adt(adt)) => {
                self.types.target(*def, adt.via.as_ref()).map(Use::Known)
            }
            _ => None,
        };
        if let Some(name) = path.path.segments.last() {
            self.record(call.span(), &name.ident, String::new(), target);
        }
        match value {
            Value::Function(callee, turbofish) => {
                self.call_function(&callee, &args, &turbofish, expected).0
            }
            Value::Constructor(def, variant, ty) => {
                let params = &self.types.names.world.entry(def).item.generics.params;
                let known = match expected {
                    Ty::Adt(adt) if adt.def == def => adt.args.clone(),
                    _ => Vec::new(),
                };
                let wanted = self.field_types(def, variant, named_args(params, &known));
                let mut given = Subst::new();
                for (at, argument) in args.iter().enumerate() {
                    let wanted = wanted.get(at).map_or(&Ty::Unknown, |(_, ty)| ty);
                    let actual = self.expr(argument, wanted);
                    given.push((at.to_string(), actual));
                }
                merge(
                    ty,
                    merge(self.built(def, variant, &given), expected_as(expected, def)),
                )
            }
            Value::Other(ty) => {
                self.arguments(&args);
                self.called(&ty)
            }
        }
    }

    /// What calling a value gives.
    fn called(&self, ty: &Ty) -> Ty {
        for step in self.types.derefs(ty) {
            let output = match &step {
                Ty::Fn(_, output) => (**output).clone(),
                Ty::Traits(_) | Ty::Param(_) => self.types.projection(&step, "Output", None, 0),
                _ => continue,
            };
            return output;
        }
        Ty::Unknown
    }

    fn path_value(&mut self, path: &syn::ExprPath) -> Ty {
        match self.value(path) {
            Value::Other(ty) => ty,
            Value::Constructor(def, variant, ty) => {
                let Some(fields) = self
                    .fields(def, variant)
                    .filter(|fields| !fields.is_empty())
                else {
                    return ty;
                };
                // `Some` as a function.
                let inputs = vec![Ty::Unknown; fields.len()];
                Ty::Fn(inputs, Box::new(ty))
            }
            Value::Function(callee, _) => {
                let subst: Subst = [callee.outer, &callee.function.generics]
                    .into_iter()
                    .flat_map(|generics| completed(generics, callee.subst.clone()))
                    .collect();
                let env = Env {
                    place: callee.place,
                    subst: &subst,
                    self_type: &callee.self_type,
                };
                let mut inputs: Vec<Ty> = callee
                    .function
                    .inputs
                    .iter()
                    .map(|ty| self.types.ty(ty, &env, 0))
                    .collect();
                if callee.function.has_self {
                    inputs.insert(0, Ty::Unknown);
                }
                let output = self.types.ty(&callee.function.output, &env, 0);
                Ty::Fn(inputs, Box::new(output))
            }
        }
    }

    /// What a path stands for as a value.
    fn value(&mut self, path: &syn::ExprPath) -> Value<'w> {
        if path.qself.is_none()
            && let Some(name) = path.path.get_ident()
            && let Some(ty) = self.local(&name.to_string())
        {
            return Value::Other(ty.clone());
        }
        let types = &self.types;
        let segments = &path.path.segments;
        let Some(last) = segments.last() else {
            return Value::Other(Ty::Unknown);
        };
        let written = read_path(path.qself.as_ref(), &path.path);
        let turbofish = match &last.arguments {
            syn::PathArguments::AngleBracketed(arguments) => self.type_arguments(&arguments.args),
            _ => Vec::new(),
        };
        if written.qself.is_none()
            && let Some((def, variant)) = self.constructed(&written)
            && (variant.is_some() || self.fields(def, None).is_some())
        {
            let mut of = written.clone();
            of.args.clear();
            if variant.is_some() {
                of.segments.pop();
            }
            let ty = match types.read(&TypeExpr::Path(of)) {
                Ty::Adt(adt) if adt.def == def => Ty::Adt(adt),
                _ => types.adt(def, Vec::new(), None, 0),
            };
            return Value::Constructor(def, variant, ty);
        }
        let name = last.ident.to_string();
        let subst = types.own_params();
        let env = Env {
            place: types.here,
            subst: &subst,
            self_type: &types.self_type,
        };
        if segments.len() > 1 || written.qself.is_some() {
            let mut of = path.path.clone();
            of.segments.pop();
            of.segments.pop_punct();
            let base = match &written.qself {
                Some(base) => types.ty(base, &env, 0),
                None => types.read(&TypeExpr::Path(read_path(None, &of))),
            };
            // `Trait::function(&value)` has the value's type as `Self`, which
            // the trait's own signature stands for.
            if let (Ty::Traits(bounds), None) = (&base, &written.qself) {
                let bound = bounds.first();
                let callee = bound.and_then(|bound| {
                    types.trait_callee(
                        bound.def?,
                        bound.via.clone(),
                        &name,
                        &bound.args,
                        &Ty::Unknown,
                    )
                });
                return match callee {
                    Some(callee) => Value::Function(Box::new(callee), turbofish),
                    None => Value::Other(Ty::Unknown),
                };
            }
            if base != Ty::Unknown {
                if let Lookup::Found(callee) = types.own_function(&base, &name, false) {
                    return Value::Function(callee, turbofish);
                }
                return Value::Other(types.constant(&base, &name));
            }
        }
        let found = types.names.resolve(
            types.here,
            &written.segments,
            written.absolute,
            Namespace::Value,
        );
        let [
            Found {
                item: Item::Value(place, name),
                ..
            },
        ] = found.as_slice()
        else {
            return Value::Other(Ty::Unknown);
        };
        if let Some(function) = types.names.function(*place, name) {
            return Value::Function(
                Box::new(Callee {
                    place: *place,
                    function,
                    outer: &NO_GENERICS,
                    subst: Subst::new(),
                    self_type: Ty::Unknown,
                    owner: Owner::Module,
                    is_certain: true,
                }),
                turbofish,
            );
        }
        match types.names.values(*place, name).first() {
            Some(Declared {
                item: ValueItem::Constant(ty),
                ..
            }) => {
                let env = Env {
                    place: *place,
                    subst: &Subst::new(),
                    self_type: &Ty::Unknown,
                };
                Value::Other(types.ty(ty, &env, 0))
            }
            _ => Value::Other(Ty::Unknown),
        }
    }
}

static NO_GENERICS: GenericsItem = GenericsItem {
    params: Vec::new(),
    bounds: Vec::new(),
};

impl Types<'_, '_> {
    /// The type of an associated constant.
    fn constant(&self, ty: &Ty, name: &str) -> Ty {
        for (krate, entry) in self.impls(ty, None) {
            let constant = entry.item.constants.iter().find(|(known, _)| known == name);
            if let Some((_, constant)) = constant
                && let Some(subst) = self.matches(krate, entry, ty)
            {
                let subst = completed(&entry.item.generics, subst);
                let env = Env {
                    place: Place {
                        krate,
                        module: entry.module,
                    },
                    subst: &subst,
                    self_type: ty,
                };
                return self.ty(constant, &env, 0);
            }
        }
        Ty::Unknown
    }
}

/// What a path stands for in an expression.
enum Value<'w> {
    Function(Box<Callee<'w>>, Vec<Ty>),
    /// A struct or a variant, with the type it makes.
    Constructor(Def, Option<usize>, Ty),
    Other(Ty),
}

fn expected_as(expected: &Ty, def: Def) -> Ty {
    match expected {
        Ty::Adt(adt) if adt.def == def => expected.clone(),
        _ => Ty::Unknown,
    }
}

/// A function type is what a closure is, also behind a reference.
fn referent_for(ty: &Ty) -> &Ty {
    match referent(ty) {
        function @ Ty::Fn(..) => function,
        _ => ty,
    }
}

fn without_variables(ty: Ty) -> Ty {
    let all = |types: Vec<Ty>| types.into_iter().map(without_variables).collect();
    match ty {
        Ty::Var(_) => Ty::Unknown,
        Ty::Adt(adt) => Ty::Adt(Adt {
            args: all(adt.args),
            ..adt
        }),
        Ty::Ref(inner) => reference(without_variables(*inner)),
        Ty::Slice(inner) => Ty::Slice(Box::new(without_variables(*inner))),
        Ty::Tuple(types) => Ty::Tuple(all(types)),
        Ty::Fn(inputs, output) => Ty::Fn(all(inputs), Box::new(without_variables(*output))),
        ty => ty,
    }
}

fn has_unknown(ty: &Ty) -> bool {
    match ty {
        Ty::Unknown => true,
        Ty::Adt(adt) => adt.args.iter().any(has_unknown),
        Ty::Ref(inner) | Ty::Slice(inner) => has_unknown(inner),
        Ty::Tuple(types) => types.iter().any(has_unknown),
        _ => false,
    }
}

/// Whether the code behind an expression is not reached.
fn diverges(expr: &syn::Expr) -> bool {
    matches!(
        expr,
        syn::Expr::Return(_) | syn::Expr::Break(_) | syn::Expr::Continue(_)
    )
}

/// The arguments of `vec![value; count]`.
struct Repeated(syn::Expr, syn::Expr);

impl syn::parse::Parse for Repeated {
    fn parse(input: syn::parse::ParseStream<'_>) -> syn::Result<Self> {
        let value = input.parse()?;
        input.parse::<syn::Token![;]>()?;
        Ok(Self(value, input.parse()?))
    }
}

/// The arguments of `matches!(value, pattern if guard)`.
struct Matched {
    value: syn::Expr,
    pattern: syn::Pat,
    guard: Option<syn::Expr>,
}

impl syn::parse::Parse for Matched {
    fn parse(input: syn::parse::ParseStream<'_>) -> syn::Result<Self> {
        let value = input.parse()?;
        input.parse::<syn::Token![,]>()?;
        let pattern = syn::Pat::parse_multi_with_leading_vert(input)?;
        let guard = if input.peek(syn::Token![if]) {
            input.parse::<syn::Token![if]>()?;
            Some(input.parse()?)
        } else {
            None
        };
        let _ = input.parse::<Option<syn::Token![,]>>()?;
        Ok(Self {
            value,
            pattern,
            guard,
        })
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
        syn::Item::Impl(item) => {
            return match &*item.self_ty {
                syn::Type::Path(path) if path.qself.is_none() => {
                    let last = path.path.segments.last();
                    last.map(|last| last.ident.to_string()).unwrap_or_default()
                }
                _ => String::new(),
            };
        }
        _ => return String::new(),
    };
    ident.to_string()
}
