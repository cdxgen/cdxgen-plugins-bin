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

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;

use proc_macro2::Span;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;

use crate::HashMap;
use crate::cfg::{CfgEvaluator, CfgExpr};
use crate::item_attrs;
use crate::item_model::{
    Declared, Expansions, Field, Fields, FunctionItem, GenericsItem, PathExpr, Receiver,
    STD_DERIVES, Site, TypeExpr, TypeKind, ValueItem, Visibility, block_name, expanded_block,
    items_of, named_type, names_of, read_generics, read_path, read_type, site_of,
};
use crate::source_scan::GIVEN_PATTERN;
use crate::type_names::{Def, Found, ImplEntry, Item, Names, Namespace, Place, STD, Via};
use crate::typed_receivers::{
    STD_METHODS, STD_TRAIT_FUNCTIONS, has_std_list, may_have_std_function,
};
use crate::{MacroCode, ProvidedBody};

/// How often a type is dereferenced to find a method or a field.
const MAX_DEREFS: usize = 8;

/// How deep types and aliases are followed.
const MAX_DEPTH: usize = 24;

/// How many parts a type can have. A larger one is unknown, because a few lines
/// of code can double a type on each line.
const MAX_TYPE_PARTS: usize = 128;

/// How many types can be read to find the type of one expression.
const MAX_STEPS: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ty {
    Unknown,
    /// What never returns has every type.
    Never,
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
    /// it (`sha2::Sha256`), or because the sources of the crate are not there.
    /// Only its path is known, and the arguments that are written.
    Undeclared(Via, Vec<Ty>),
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
    /// Whether another function of the same crate may be meant, so that the
    /// result is unknown.
    is_opaque: bool,
    /// Whether `function` is the function itself, and not what several that may
    /// be meant have in common.
    is_one: bool,
}

/// An `impl` block, or a derive, that gives a trait to a type.
struct Implementation<'w> {
    subst: Subst,
    /// The block, and the crate that it is in. `None` for a derive.
    entry: Option<(usize, &'w ImplEntry)>,
    /// Whether it is certainly for the type, whatever is unknown in it.
    is_certain: bool,
}

/// A type that may have a function which the model does not show, because a
/// macro writes it or because the standard library's model leaves it out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hidden {
    /// A function of the crate with this number. `None` stands for a crate that
    /// calls do not name: one of the workspace, or the standard library.
    Of(Option<usize>),
    /// Any function.
    Any,
}

/// The functions of one name that a type has itself.
#[derive(Clone, Default)]
struct Members<'w> {
    /// Those of its own `impl` blocks, or of its bounds.
    inherent: Vec<Callee<'w>>,
    /// Those of the traits in scope.
    of_traits: Vec<Callee<'w>>,
    hidden: Option<Hidden>,
}

/// What a function belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Owner {
    /// A module. The path names it when it is one of another crate.
    Module(Option<Via>),
    /// The type, by its own `impl` block or by one of a trait. `written_by` is
    /// the crate with the block.
    Type {
        written_by: usize,
        /// The trait of a block for a type of the standard library.
        of_trait: Option<(Def, Option<Via>)>,
    },
    /// A trait that provides the function.
    Trait { def: Def, via: Option<Via> },
}

impl Callee<'_> {
    fn receiver(&self) -> Receiver {
        self.function.receiver
    }

    fn trait_of_function(&self) -> Option<Def> {
        match &self.owner {
            Owner::Trait { def, .. } => Some(*def),
            Owner::Type { of_trait, .. } => of_trait.as_ref().map(|(def, _)| *def),
            Owner::Module(_) => None,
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
    Dispatched(Target, Def),
    /// The function of a type or a trait of another crate.
    Known(Target),
    /// A method on a value whose type does not tell. One of the traits in
    /// scope may have it, and the flag says whether a function of the workspace may
    /// be meant instead.
    Guess(Target, bool),
    /// A function of the workspace: its file, and the place of its name there.
    Ours(String, (u32, u32)),
    /// The function of a trait of the workspace, on a value whose type may use the
    /// body that the trait provides.
    Provided(ProvidedBody),
    /// A function that stands in a module of another crate.
    Foreign(Target),
    /// A function that is not one of the workspace, and whose crate is not
    /// named: mostly one of the standard library.
    Elsewhere,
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

/// What stands for the receiver of a function that is given as a value. It is
/// no expression, so no call has it.
pub(crate) const VALUE: &str = "fn";

/// The calls and macros of a file that belong to a dependency.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FileUses {
    pub(crate) calls: Vec<CallUse>,
    pub(crate) macros: Vec<MacroUse>,
    /// The functions of `impl` blocks with the trait: the line, the column and
    /// the name.
    pub(crate) implementing: Vec<((usize, usize, String), Def)>,
    /// The functions that are given as values: the line and the column of the
    /// path, and the path.
    pub(crate) values: Vec<((usize, usize), String)>,
    /// The paths that an expansion mentions as values: the place of the
    /// invocation, the path, and whether it means a function.
    pub(crate) expanded_values: Vec<((usize, usize), String, bool)>,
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
            steps: Cell::new(0),
            expanding: RefCell::default(),
            std_traits: RefCell::default(),
            known_members: RefCell::default(),
        },
        evaluator,
        file_path,
        locals: Vec::new(),
        floor: 0,
        in_macro: false,
        is_foreign: false,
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

/// The type, or an unknown one when it is too large.
fn limited(ty: Ty) -> Ty {
    fn fits(ty: &Ty, left: &mut usize) -> bool {
        let Some(rest) = left.checked_sub(1) else {
            return false;
        };
        *left = rest;
        let mut all = |types: &[Ty]| types.iter().all(|ty| fits(ty, left));
        match ty {
            Ty::Adt(adt) => all(&adt.args),
            Ty::Ref(inner) | Ty::Slice(inner) => fits(inner, left),
            Ty::Tuple(types) => all(types),
            Ty::Fn(inputs, output) => all(inputs) && fits(output, left),
            Ty::Traits(bounds) => bounds.iter().all(|bound| {
                all(&bound.args)
                    && bound
                        .bindings
                        .iter()
                        .all(|(_, ty)| all(std::slice::from_ref(ty)))
            }),
            Ty::Unknown | Ty::Never | Ty::Param(_) | Ty::Var(_) | Ty::Undeclared(..) => true,
        }
    }
    let mut left = MAX_TYPE_PARTS;
    if fits(&ty, &mut left) {
        ty
    } else {
        Ty::Unknown
    }
}

/// Whether a type has a parameter in it.
fn has_param(ty: &Ty) -> bool {
    match ty {
        Ty::Param(_) => true,
        Ty::Adt(adt) => adt.args.iter().any(has_param),
        Ty::Ref(inner) | Ty::Slice(inner) => has_param(inner),
        Ty::Tuple(types) => types.iter().any(has_param),
        Ty::Fn(inputs, output) => inputs.iter().any(has_param) || has_param(output),
        Ty::Traits(bounds) => bounds.iter().flat_map(|bound| &bound.args).any(has_param),
        Ty::Unknown | Ty::Never | Ty::Var(_) | Ty::Undeclared(..) => false,
    }
}

fn uncertain(callee: Callee<'_>) -> Callee<'_> {
    Callee {
        is_certain: false,
        ..callee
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
    limited(filled(first, second))
}

fn filled(first: Ty, second: Ty) -> Ty {
    match (first, second) {
        (Ty::Unknown | Ty::Never, second) => second,
        (Ty::Adt(first), Ty::Adt(second))
            if first.def == second.def && first.args.len() == second.args.len() =>
        {
            let args = first.args.into_iter().zip(second.args);
            Ty::Adt(Adt {
                def: first.def,
                args: args.map(|(first, second)| filled(first, second)).collect(),
                via: first.via.or(second.via),
            })
        }
        (Ty::Ref(first), Ty::Ref(second)) => Ty::Ref(Box::new(filled(*first, *second))),
        (Ty::Slice(first), Ty::Slice(second)) => Ty::Slice(Box::new(filled(*first, *second))),
        (Ty::Tuple(first), Ty::Tuple(second)) if first.len() == second.len() => Ty::Tuple(
            first
                .into_iter()
                .zip(second)
                .map(|(first, second)| filled(first, second))
                .collect(),
        ),
        (first, _) => first,
    }
}

/// The type of two branches, which must be the same one. Where they differ, the
/// model is wrong about one of them, or both turn into a third type.
fn join(first: Ty, second: Ty) -> Ty {
    fn all(first: Vec<Ty>, second: Vec<Ty>) -> Vec<Ty> {
        let pairs = first.into_iter().zip(second);
        pairs.map(|(first, second)| joined(first, second)).collect()
    }
    fn joined(first: Ty, second: Ty) -> Ty {
        match (first, second) {
            (Ty::Unknown | Ty::Never, other) | (other, Ty::Unknown | Ty::Never) => other,
            (Ty::Adt(first), Ty::Adt(second))
                if first.def == second.def && first.args.len() == second.args.len() =>
            {
                Ty::Adt(Adt {
                    args: all(first.args, second.args),
                    ..first
                })
            }
            (Ty::Ref(first), Ty::Ref(second)) => reference(joined(*first, *second)),
            (Ty::Slice(first), Ty::Slice(second)) => Ty::Slice(Box::new(joined(*first, *second))),
            (Ty::Tuple(first), Ty::Tuple(second)) if first.len() == second.len() => {
                Ty::Tuple(all(first, second))
            }
            (first, second) if first == second => first,
            _ => Ty::Unknown,
        }
    }
    limited(joined(first, second))
}

/// Whether a type is certainly one of a pattern that it was matched with.
fn is_exact(pattern: &Ty, actual: &Ty) -> bool {
    let all = |patterns: &[Ty], types: &[Ty]| {
        patterns.len() == types.len()
            && patterns
                .iter()
                .zip(types)
                .all(|(pattern, actual)| is_exact(pattern, actual))
    };
    match (pattern, actual) {
        (Ty::Var(_), _) => true,
        (Ty::Adt(pattern), Ty::Adt(actual)) => all(&pattern.args, &actual.args),
        (Ty::Ref(pattern), Ty::Ref(actual)) | (Ty::Slice(pattern), Ty::Slice(actual)) => {
            is_exact(pattern, actual)
        }
        (Ty::Tuple(pattern), Ty::Tuple(actual)) => all(pattern, actual),
        (Ty::Fn(inputs, output), Ty::Fn(actual_inputs, actual_output)) => {
            all(inputs, actual_inputs) && is_exact(output, actual_output)
        }
        (pattern, actual) => *actual != Ty::Unknown && pattern == actual,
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
        (Ty::Unknown | Ty::Never, _) | (_, Ty::Unknown | Ty::Never) => true,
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
    /// How many types were read for the expression that the walk is at.
    steps: Cell<usize>,
    /// The aliases and the types with default parameters being read, the
    /// outermost first. One that names itself has no end.
    expanding: RefCell<Vec<Def>>,
    std_traits: RefCell<HashMap<String, Option<Def>>>,
    known_members: RefCell<HashMap<String, Rc<Members<'w>>>>,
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

    /// Whether the search for a type can go on.
    fn may_go_on(&self, depth: usize) -> bool {
        self.steps.set(self.steps.get() + 1);
        depth <= MAX_DEPTH && self.steps.get() <= MAX_STEPS
    }

    fn ty(&self, ty: &TypeExpr, env: &Env<'_>, depth: usize) -> Ty {
        if !self.may_go_on(depth) {
            return Ty::Unknown;
        }
        let depth = depth + 1;
        limited(match ty {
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
            TypeExpr::Never => Ty::Never,
            TypeExpr::Unknown => Ty::Unknown,
        })
    }

    fn path_type(&self, path: &PathExpr, env: &Env<'_>, depth: usize) -> Ty {
        let segments = &path.segments;
        if let Some(base) = &path.qself {
            let base = self.ty(base, env, depth);
            let Some((name, of_trait)) = segments.split_last() else {
                return Ty::Unknown;
            };
            if of_trait.is_empty() {
                return self.projection(&base, name, None, depth);
            }
            let of_trait = PathExpr {
                absolute: path.absolute,
                segments: of_trait.to_vec(),
                ..PathExpr::default()
            };
            return match self.names.trait_at(env.place, &of_trait) {
                Some(of_trait) => self.projection(&base, name, Some(of_trait), depth),
                None => Ty::Unknown,
            };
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
                let args = path.args.iter().map(|ty| self.ty(ty, env, depth)).collect();
                return Ty::Undeclared(via.clone(), args);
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
    fn adt(&self, def: Def, args: Vec<Ty>, via: Option<Via>, depth: usize) -> Ty {
        let item = &self.names.world.entry(def).item;
        let is_plain =
            args.len() >= item.generics.params.len() && !matches!(item.kind, TypeKind::Alias(_));
        if is_plain {
            return self.applied(def, args, via, depth);
        }
        if !self.may_go_on(depth) || self.expanding.borrow().contains(&def) {
            return Ty::Unknown;
        }
        self.expanding.borrow_mut().push(def);
        let ty = self.applied(def, args, via, depth);
        self.expanding.borrow_mut().pop();
        limited(ty)
    }

    fn applied(&self, def: Def, mut args: Vec<Ty>, via: Option<Via>, depth: usize) -> Ty {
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

    /// A trait of the standard library by its name in the model.
    fn std_trait(&self, name: &str) -> Option<Def> {
        if let Some(def) = self.std_traits.borrow().get(name) {
            return *def;
        }
        let types = &self.names.world.items(STD).types;
        let index = types
            .iter()
            .position(|entry| entry.name == name && matches!(entry.item.kind, TypeKind::Trait(_)));
        let def = index.map(|index| Def { krate: STD, index });
        self.std_traits.borrow_mut().insert(name.to_string(), def);
        def
    }

    fn is_of_function(&self, of: Def) -> bool {
        of.krate == STD
            && matches!(
                self.names.world.entry(of).name.as_str(),
                "Fn" | "FnMut" | "FnOnce"
            )
    }

    fn is_ours(&self, krate: usize) -> bool {
        self.names.world.is_in_workspace(krate)
    }

    /// The `impl` blocks that may be for a type: those of its own crate and of
    /// the workspace, and those of the crate `also`. With `function`, only those
    /// that write a function of the name.
    fn impls(
        &self,
        ty: &Ty,
        also: Option<usize>,
        function: Option<&str>,
    ) -> Vec<(usize, &'w ImplEntry)> {
        let world = self.names.world;
        let mut names = Rc::default();
        let (key, own) = match referent(ty) {
            Ty::Adt(adt) => {
                names = self.names.names_of(adt.def);
                ("", adt.def.krate)
            }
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
        let mut keys: Vec<&str> = names.iter().map(String::as_str).collect();
        if !key.is_empty() {
            keys.push(key);
        }
        crates
            .into_iter()
            .flat_map(|krate| {
                let items = world.items(krate);
                let found = match function {
                    Some(function) => items.impls_with(&keys, function),
                    None => items.impls_of(keys.iter().copied()).collect(),
                };
                found.into_iter().map(move |entry| (krate, entry))
            })
            .collect()
    }

    /// The parameters of an `impl` block, when it is for the type, and whether
    /// that is certain. It is not when a part of the type is unknown that the
    /// block asks for.
    fn matches(&self, krate: usize, entry: &ImplEntry, ty: &Ty) -> Option<(Subst, bool)> {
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
        let mut subst = Subst::new();
        let is_exact = is_exact(&pattern, ty) && !entry.item.is_for_mut;
        unify(&pattern, ty, &mut subst).then_some((subst, is_exact))
    }

    /// Whether a type has the bounds of an `impl` block. `None` says that it is
    /// not known.
    fn has_bounds(
        &self,
        krate: usize,
        entry: &ImplEntry,
        subst: &Subst,
        depth: usize,
    ) -> Option<bool> {
        let place = Place {
            krate,
            module: entry.module,
        };
        let subst = completed(&entry.item.generics, subst.clone());
        let env = Env {
            place,
            subst: &subst,
            self_type: &Ty::Unknown,
        };
        let mut all = Some(true);
        for (of, bounds) in &entry.item.generics.bounds {
            let ty = self.ty(of, &env, depth);
            for bound in bounds {
                let has = match self.names.trait_at(place, bound) {
                    Some(def) => self.has_trait(&ty, def, depth + 1),
                    None => None,
                };
                match has {
                    Some(true) => {}
                    Some(false) => return Some(false),
                    None => all = None,
                }
            }
        }
        all
    }

    /// Whether a type implements a trait. `None` says that it is not known.
    fn has_trait(&self, ty: &Ty, of: Def, depth: usize) -> Option<bool> {
        let name = self.names.world.entry(of).name.as_str();
        if of.krate == STD && matches!(name, "Send" | "Sized" | "Sync" | "Unpin") {
            return Some(true);
        }
        let of_function = matches!(name, "Fn" | "FnMut" | "FnOnce") && of.krate == STD;
        let bounds = match ty {
            Ty::Unknown | Ty::Never | Ty::Var(_) | Ty::Undeclared(..) => return None,
            Ty::Fn(..) if of_function => return Some(true),
            Ty::Traits(bounds) => bounds.clone(),
            Ty::Param(param) => self.param_bounds(param),
            _ if of_function => return Some(false),
            _ => Vec::new(),
        };
        let mut is_unknown = depth > MAX_DEREFS || !self.may_go_on(depth);
        for bound in bounds {
            let Some(def) = bound.def else {
                is_unknown = true;
                continue;
            };
            let lineage = self.names.lineage(def);
            if lineage.traits.contains(&of) {
                return Some(true);
            }
            is_unknown |= lineage.has_unknown;
        }
        if is_unknown {
            return None;
        }
        let (found, may_have) = self.implementations(ty, of, depth);
        if found.iter().any(|found| found.is_certain) {
            Some(true)
        } else if may_have || !found.is_empty() {
            None
        } else {
            Some(false)
        }
    }

    /// The associated type `name` of a type.
    fn projection(&self, ty: &Ty, name: &str, of_trait: Option<Def>, depth: usize) -> Ty {
        if !self.may_go_on(depth) {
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
            Ty::Unknown | Ty::Never | Ty::Var(_) | Ty::Undeclared(..) => return Ty::Unknown,
            Ty::Traits(bounds) => return bound(bounds),
            Ty::Param(param) => return bound(&self.param_bounds(param)),
            // A trait of another crate can have an `Output` of its own.
            Ty::Fn(_, output) if of_trait.is_some_and(|of| self.is_of_function(of)) => {
                return (**output).clone();
            }
            Ty::Ref(inner) if name == "Target" => return (**inner).clone(),
            _ => {}
        }
        let mut found: Option<Ty> = None;
        for (krate, entry) in self.impls(ty, of_trait.map(|of| of.krate), None) {
            let Some((_, target)) = entry.item.types.iter().find(|(known, _)| known == name) else {
                continue;
            };
            if of_trait.is_some() && self.names.trait_of(krate, entry) != of_trait {
                continue;
            }
            let Some((subst, _)) = self.matches(krate, entry, ty) else {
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
            // Two blocks that fit leave open which one is meant.
            if found.is_some_and(|found| found != target) {
                return Ty::Unknown;
            }
            found = Some(target);
        }
        match (ty, found) {
            (_, Some(found)) => found,
            // `&mut I` is an iterator as well.
            (Ty::Ref(inner), None) => self.projection(inner, name, of_trait, depth + 1),
            _ => Ty::Unknown,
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
        for entry in self.names.world.items(krate).impls_of([""]) {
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
            Ty::Adt(_) | Ty::Param(_) => self.projection(ty, "Target", self.std_trait("Deref"), 0),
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
    fn trait_function(&self, def: Def, name: &str) -> Option<(Def, &'w FunctionItem)> {
        let lineage = self.names.lineage(def);
        lineage.traits.iter().find_map(|&def| {
            let TypeKind::Trait(item) = &self.names.world.entry(def).item.kind else {
                return None;
            };
            Some((def, item.functions.get(name)?))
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
        let (declared, function) = self.trait_function(def, name)?;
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
            is_opaque: false,
            is_one: true,
        })
    }

    /// Whether a trait of the standard library that is in scope has a function
    /// of the name which the model does not have. `traits` are those with the
    /// function that it has.
    fn may_be_of_std_trait(&self, name: &str, traits: &[(Def, Option<Via>, Def)]) -> bool {
        STD_TRAIT_FUNCTIONS.keys().any(|of| {
            let is_known = traits.iter().any(|(.., declared)| {
                declared.krate == STD && self.names.world.entry(*declared).name == *of
            });
            !is_known && self.is_of_std_trait(of, name)
        })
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
        for name in PRELUDE_TRAITS {
            traits.extend(self.std_trait(name).map(|def| (def, None)));
        }
        traits
    }

    /// How a type gets a trait, and whether it may also have it in a way that
    /// the model does not show.
    fn implementations(&self, ty: &Ty, of: Def, depth: usize) -> (Vec<Implementation<'w>>, bool) {
        let world = self.names.world;
        let name = &world.entry(of).name;
        let mut found = Vec::new();
        let mut may_have = false;
        let blankets = [of.krate, self.here.krate].into_iter().flat_map(|krate| {
            let blocks = world.items(krate).impls_of([""]);
            blocks.map(move |entry| (krate, entry))
        });
        let mut blocks = self.impls(ty, Some(of.krate), None);
        blocks.extend(blankets);
        blocks.dedup_by_key(|(_, entry)| std::ptr::from_ref::<ImplEntry>(entry));
        for (krate, entry) in blocks {
            let Some(path) = &entry.item.of_trait else {
                continue;
            };
            match self.names.trait_of(krate, entry) {
                Some(def) if def == of => {}
                None if path.segments.last() == Some(name) => {
                    may_have |= self.matches(krate, entry, ty).is_some();
                    continue;
                }
                _ => continue,
            }
            let Some((subst, is_exact)) = self.matches(krate, entry, ty) else {
                continue;
            };
            let has_bounds = self.has_bounds(krate, entry, &subst, depth);
            if has_bounds != Some(false) {
                found.push(Implementation {
                    subst,
                    entry: Some((krate, entry)),
                    is_certain: is_exact && has_bounds == Some(true),
                });
            }
        }
        may_have |= match ty {
            Ty::Adt(adt) => {
                let of_type = world.entry(adt.def);
                let derives = &of_type.item.derives;
                if of.krate == STD && STD_DERIVES.contains(&name.as_str()) && derives.contains(name)
                {
                    found.push(Implementation {
                        subst: Subst::new(),
                        entry: None,
                        is_certain: true,
                    });
                }
                // Only a macro of the workspace implements a trait of the
                // workspace.
                let can_derive = !self.is_ours(of.krate)
                    || world.has_own_macro(name)
                    || world.may_derive(&of_type.item, name);
                // The macro can be invoked in the crate of the trait as well.
                let is_by_trait = self.names.may_be_written_in(of.krate, adt.def, name);
                is_by_trait
                    || if adt.def.krate == STD {
                        of.krate == STD && !lacks_std_trait(&of_type.name, name)
                    } else {
                        // None of the known derives writes a `Deref`.
                        let is_deref = of.krate == STD && name == "Deref";
                        (can_derive && self.names.has_macros(adt.def, is_deref))
                            || self.names.may_be_written(adt.def, name)
                    }
            }
            // No block of the standard library gives these to every type, so a
            // parameter and a trait object have them by their bounds only.
            Ty::Param(_) | Ty::Traits(_) if of.krate == STD && is_of_iterators(name) => {
                let bounds = match ty {
                    Ty::Param(param) => self.param_bounds(param),
                    Ty::Traits(bounds) => bounds.clone(),
                    _ => Vec::new(),
                };
                bounds.iter().any(|bound| {
                    bound.def.is_none_or(|def| {
                        let lineage = self.names.lineage(def);
                        lineage.has_unknown || lineage.traits.contains(&of)
                    })
                })
            }
            // `&I` has the traits of an iterator when `I` has them.
            Ty::Ref(inner) if of.krate == STD && is_of_iterators(name) => {
                self.has_trait(inner, of, depth + 1) != Some(false)
            }
            _ => of.krate == STD || world.items(of.krate).has_macro_with(name),
        };
        (found, may_have)
    }

    /// The traits in scope that have a function of the name, with the trait
    /// that declares it.
    fn traits_with(&self, name: &str, methods: bool) -> Vec<(Def, Option<Via>, Def)> {
        let traits = self.traits_in_scope().into_iter();
        let mut found: Vec<(Def, Option<Via>, Def)> = traits
            .filter_map(|(def, via)| {
                let (declared, function) = self.trait_function(def, name)?;
                (function.has_self() || !methods).then_some((def, via, declared))
            })
            .collect();
        // A supertrait can come in by its own import as well.
        let named: Vec<Def> = found.iter().map(|(def, ..)| *def).collect();
        found.retain(|(def, _, declared)| def == declared || !named.contains(declared));
        found
    }

    /// The functions `name` of a type itself, without those of what it
    /// dereferences to. `methods` asks for functions with a `self` only.
    fn members(
        &self,
        ty: &Ty,
        name: &str,
        methods: bool,
        traits: &[(Def, Option<Via>, Def)],
    ) -> Rc<Members<'w>> {
        // The bounds of a parameter depend on the item around the call.
        if has_param(ty) {
            return Rc::new(self.members_of(ty, name, methods, traits));
        }
        let key = format!("{:?} {methods} {name} {ty:?}", self.here);
        if let Some(found) = self.known_members.borrow().get(&key) {
            return Rc::clone(found);
        }
        let found = Rc::new(self.members_of(ty, name, methods, traits));
        // An answer that the limit cut short does not count for other calls.
        if self.steps.get() <= MAX_STEPS {
            let mut known = self.known_members.borrow_mut();
            known.insert(key, Rc::clone(&found));
        }
        found
    }

    fn members_of(
        &self,
        ty: &Ty,
        name: &str,
        methods: bool,
        traits: &[(Def, Option<Via>, Def)],
    ) -> Members<'w> {
        let world = self.names.world;
        let mut members = Members::default();
        let bounds = match ty {
            Ty::Unknown | Ty::Never | Ty::Var(_) => {
                members.hidden = Some(Hidden::Any);
                return members;
            }
            // A trait in scope that has it is the answer when code reaches both
            // through one dependency.
            Ty::Undeclared(via, _) => {
                members.hidden = Some(Hidden::Of(
                    self.target_of(via, STD).map(|target| target.krate),
                ));
                for (def, via, _) in traits {
                    let callee = self.trait_callee(*def, via.clone(), name, &[], ty);
                    members.of_traits.extend(callee.map(uncertain));
                }
                return members;
            }
            Ty::Traits(bounds) => bounds.clone(),
            Ty::Param(param) => self.param_bounds(param),
            _ => Vec::new(),
        };
        for bound in bounds {
            let Some(def) = bound.def else {
                members.hidden = Some(Hidden::Any);
                continue;
            };
            match self.trait_callee(def, bound.via, name, &bound.args, ty) {
                Some(callee) if methods && !callee.function.has_self() => {}
                Some(callee) => members.inherent.push(callee),
                None if self.names.lineage(def).has_unknown => {
                    members.hidden = Some(Hidden::Any);
                }
                None => {}
            }
        }
        self.add_inherent(&mut members, ty, name, methods);
        for (def, via, declared) in traits {
            // The path names the trait that is in scope.
            let own_via = via.as_ref().filter(|_| def == declared);
            let (found, may_have) = self.implementations(ty, *declared, 0);
            let has_arguments = !world.entry(*declared).item.generics.params.is_empty();
            if may_have && (has_arguments || !found.iter().any(|found| found.is_certain)) {
                let callee = self.trait_callee(*def, via.clone(), name, &[], ty);
                members.of_traits.extend(callee.map(uncertain));
            }
            let is_one = found.len() == 1;
            let are_certain = found.iter().all(|found| found.is_certain);
            let mut crates = BTreeSet::new();
            for found in found {
                // Of the blocks that one crate has for different arguments of the
                // trait, the trait says what their functions have in common.
                if !is_one && !crates.insert(found.entry.map(|(krate, _)| krate)) {
                    continue;
                }
                let callee = self.callee_of(&found, *declared, own_via, name, ty);
                let common = self
                    .trait_callee(*declared, None, name, &[], ty)
                    .filter(|_| !is_one);
                members.of_traits.extend(callee.map(|callee| match common {
                    Some(common) => Callee {
                        owner: callee.owner,
                        is_certain: are_certain,
                        is_opaque: callee.is_opaque,
                        is_one: false,
                        ..common
                    },
                    None => callee,
                }));
            }
        }
        // The model of the standard library does not have every function of its
        // traits, but the `impl` block of a type says what the type has.
        for (krate, entry) in self.impls(ty, None, Some(name)) {
            if let Some(function) = entry.item.functions.get(name)
                && let Some(last) = entry
                    .item
                    .of_trait
                    .as_ref()
                    .and_then(|of| of.segments.last())
                && self.is_of_std_trait(last, name)
                && (function.has_self() || !methods)
                && self
                    .names
                    .trait_of(krate, entry)
                    .is_none_or(|def| self.trait_function(def, name).is_none())
                && let Some((subst, is_certain)) = self.matches(krate, entry, ty)
            {
                let callee = self.function_of(krate, entry, function, subst, None, ty);
                members.of_traits.push(Callee {
                    is_certain,
                    ..callee
                });
            }
        }
        // A type has one function of a name of its own.
        if members.inherent.is_empty() {
            let has_std_trait = members.of_traits.iter().any(|callee| {
                callee.is_certain && callee.trait_of_function().is_some_and(|of| of.krate == STD)
            });
            let hidden = self.may_hide(ty, name, methods, traits, has_std_trait);
            members.hidden = members.hidden.or(hidden);
        }
        members
    }

    /// A function that an `impl` block writes.
    fn function_of(
        &self,
        krate: usize,
        entry: &'w ImplEntry,
        function: &'w FunctionItem,
        subst: Subst,
        of_trait: Option<(Def, Option<Via>)>,
        ty: &Ty,
    ) -> Callee<'w> {
        Callee {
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
            is_opaque: false,
            is_one: true,
        }
    }

    /// Adds the functions of the type's own `impl` blocks. One that is written
    /// for another platform counts when there is no other.
    fn add_inherent(&self, members: &mut Members<'w>, ty: &Ty, name: &str, methods: bool) {
        let mut others = Vec::new();
        let mut has_own = false;
        for (krate, entry) in self.impls(ty, None, Some(name)) {
            let Some(function) = entry.item.functions.get(name) else {
                continue;
            };
            let is_visible = function.is_public || krate == self.here.krate;
            if entry.item.of_trait.is_some() || !is_visible || (methods && !function.has_self()) {
                continue;
            }
            let Some((subst, is_exact)) = self.matches(krate, entry, ty) else {
                continue;
            };
            let has_bounds = self.has_bounds(krate, entry, &subst, 0);
            if has_bounds == Some(false) {
                continue;
            }
            let callee = Callee {
                is_certain: is_exact && has_bounds == Some(true),
                ..self.function_of(krate, entry, function, subst, None, ty)
            };
            if entry.other_platform || function.other_platform {
                others.push(callee);
            } else {
                has_own = true;
                members.inherent.push(callee);
            }
        }
        if !has_own {
            members.inherent.extend(others.into_iter().next());
        }
    }

    /// The function that a type has by a trait.
    fn callee_of(
        &self,
        found: &Implementation<'w>,
        of: Def,
        via: Option<&Via>,
        name: &str,
        ty: &Ty,
    ) -> Option<Callee<'w>> {
        let callee = match found.entry {
            Some((krate, entry)) => match entry.item.functions.get(name) {
                Some(function) => {
                    let of_trait = Some((of, via.cloned()));
                    self.function_of(krate, entry, function, found.subst.clone(), of_trait, ty)
                }
                None => {
                    let args = self.trait_args(krate, entry, &found.subst, ty);
                    let callee = self.trait_callee(of, via.cloned(), name, &args, ty)?;
                    // The macro may write the function that is not there.
                    let is_known = !entry.item.has_macro;
                    Callee {
                        is_certain: is_known,
                        is_opaque: !is_known,
                        ..callee
                    }
                }
            },
            None => self.trait_callee(of, via.cloned(), name, &[], ty)?,
        };
        Some(Callee {
            is_certain: callee.is_certain && found.is_certain,
            ..callee
        })
    }

    /// Whether a type may have a function of the name that the model does not
    /// show. With `has_std_trait`, the model has it as the function of a trait
    /// of the standard library.
    fn may_hide(
        &self,
        ty: &Ty,
        name: &str,
        methods: bool,
        traits: &[(Def, Option<Via>, Def)],
        has_std_trait: bool,
    ) -> Option<Hidden> {
        let world = self.names.world;
        let std_type = match ty {
            Ty::Adt(adt) if adt.def.krate != STD => {
                // The functions that a derive of the standard library gives do not
                // get a second one of the name.
                let is_hidden = self.names.may_be_written(adt.def, name)
                    || (!has_std_trait && self.names.has_macros(adt.def, true));
                return is_hidden.then(|| {
                    let target = self.target(adt.def, adt.via.as_ref());
                    Hidden::Of(target.map(|target| target.krate))
                });
            }
            Ty::Adt(adt) => world.entry(adt.def).name.as_str(),
            Ty::Slice(_) => "[]",
            Ty::Ref(_) => return None,
            _ => "",
        };
        // The list of all methods does not tell those of a type from those of a
        // trait. For some types there is a list of their own.
        let is_explained = has_std_trait && !has_std_list(std_type);
        let may_hide = (!is_explained && may_have_std_function(std_type, name, methods))
            || (!has_std_trait && self.may_be_of_std_trait(name, traits));
        may_hide.then_some(Hidden::Of(None))
    }

    /// The number of the crate that a call of a function names.
    fn crate_of(&self, callee: &Callee<'_>) -> Option<usize> {
        self.owner(callee).map(|target| target.krate)
    }

    /// One answer for functions of which any may be meant. All of them must
    /// name the same crate.
    fn settled(&self, found: Vec<Callee<'w>>, name: &str) -> Option<Callee<'w>> {
        let mut found = found.into_iter();
        let mut chosen = found.next()?;
        for other in found {
            let is_same = std::ptr::eq(chosen.function, other.function)
                && chosen.owner == other.owner
                && chosen.self_type == other.self_type;
            if is_same {
                continue;
            }
            if self.crate_of(&chosen) != self.crate_of(&other) {
                return None;
            }
            // The trait says what the functions of its `impl` blocks have in
            // common.
            let of_trait = chosen
                .trait_of_function()
                .filter(|_| chosen.trait_of_function() == other.trait_of_function());
            let output = of_trait
                .filter(|_| chosen.self_type == other.self_type)
                .and_then(|def| self.trait_callee(def, None, name, &[], &chosen.self_type));
            chosen = match output {
                Some(declared) => Callee {
                    owner: chosen.owner,
                    is_certain: chosen.is_certain && other.is_certain,
                    is_one: false,
                    ..declared
                },
                None => Callee {
                    is_certain: false,
                    is_opaque: chosen.is_opaque
                        || other.is_opaque
                        || self.output(&chosen) != self.output(&other),
                    ..chosen
                },
            };
        }
        Some(chosen)
    }

    /// The result of a function, as far as the type it belongs to tells.
    fn output(&self, callee: &Callee<'_>) -> Ty {
        let subst: Subst = [callee.outer, &callee.function.generics]
            .into_iter()
            .flat_map(|generics| completed(generics, callee.subst.clone()))
            .collect();
        let env = Env {
            place: callee.place,
            subst: &subst,
            self_type: &callee.self_type,
        };
        self.ty(&callee.function.output, &env, 0)
    }

    /// Checks an answer against the functions that may be hidden before it.
    fn checked(&self, callee: Callee<'w>, hidden: &[Hidden]) -> Lookup<'w> {
        if hidden.is_empty() {
            return Lookup::Found(Box::new(callee));
        }
        let krate = self.crate_of(&callee);
        if hidden.iter().any(|hidden| *hidden != Hidden::Of(krate)) {
            return Lookup::Unknown;
        }
        Lookup::Found(Box::new(Callee {
            is_certain: false,
            is_opaque: true,
            ..callee
        }))
    }

    /// The function that `Type::name` means. `is_inferred` says that the path
    /// leaves the arguments of the type out, so that every `impl` block is for it.
    fn own_function(&self, ty: &Ty, name: &str, is_inferred: bool) -> Lookup<'w> {
        let members = self.members(ty, name, false, &self.traits_with(name, false));
        let members = Members::clone(&members);
        let (certain, possible): (Vec<_>, Vec<_>) = members
            .of_traits
            .into_iter()
            .partition(|callee| callee.is_certain);
        let is_known = is_inferred || members.inherent.iter().all(|callee| callee.is_certain);
        let of_traits = if certain.is_empty() {
            possible
        } else {
            certain
        };
        let (found, hidden) = if members.inherent.is_empty() {
            (of_traits, members.hidden)
        } else if is_known {
            (members.inherent, None)
        } else {
            (
                members.inherent.into_iter().chain(of_traits).collect(),
                None,
            )
        };
        if found.is_empty() {
            return match hidden {
                Some(_) => Lookup::Unknown,
                None => Lookup::Missing,
            };
        }
        match self.settled(found, name) {
            Some(callee) => self.checked(callee, hidden.as_slice()),
            None => Lookup::Unknown,
        }
    }

    /// The function that `<Type as Trait<Args>>::name` means.
    fn function_by_trait(
        &self,
        ty: &Ty,
        of: (Def, Option<Via>),
        args: &[Ty],
        name: &str,
    ) -> Option<Callee<'w>> {
        let (def, via) = of;
        let (declared, _) = self.trait_function(def, name)?;
        let of_trait = self.trait_callee(def, via.clone(), name, args, ty)?;
        if declared != def {
            return Some(of_trait);
        }
        let (found, may_have) = self.implementations(ty, def, 0);
        let mut found = found.into_iter().filter(|found| match found.entry {
            Some((krate, entry)) => {
                let given = self.trait_args(krate, entry, &found.subst, ty);
                given
                    .iter()
                    .zip(args)
                    .all(|(given, wanted)| unify(given, wanted, &mut Subst::new()))
            }
            None => true,
        });
        match (found.next(), found.next()) {
            (Some(one), None) if one.is_certain && !may_have => {
                self.callee_of(&one, def, via.as_ref(), name, ty)
            }
            _ => Some(uncertain(of_trait)),
        }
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
    ///
    /// At each step of the dereferences the compiler first looks for a method
    /// that takes the value as it is, then for one that takes `&value`, and then
    /// for one that takes `&mut value`. Each time the methods of the type come
    /// before those of the traits.
    fn method(&self, receiver: &Ty, name: &str) -> Lookup<'w> {
        let traits = self.traits_with(name, true);
        let steps = self.derefs(receiver);
        // What may be meant instead of a method that is found later.
        let mut possible: Vec<Callee<'w>> = Vec::new();
        let mut hidden: Vec<Hidden> = Vec::new();
        let mut asked: Vec<(Ty, Members<'w>)> = Vec::new();
        let mut is_later = false;
        let has_unknown_trait = self.names.traits(self.here).has_unknown;
        for step in &steps {
            let mut by_value = vec![(step.clone(), &[Receiver::Value, Receiver::Other][..])];
            if let Ty::Ref(inner) = step {
                by_value.push(((**inner).clone(), &[Receiver::Ref, Receiver::RefMut][..]));
            }
            let by_reference = vec![
                (step.clone(), &[Receiver::Ref][..]),
                (reference(step.clone()), &[Receiver::Value][..]),
            ];
            let by_mutable = vec![(step.clone(), &[Receiver::RefMut][..])];
            for phase in [by_value, by_reference, by_mutable] {
                let mut inherent = Vec::new();
                let mut certain = Vec::new();
                let mut uncertain = Vec::new();
                let mut before = Vec::new();
                for (ty, receivers) in phase {
                    let at = asked.iter().position(|(known, _)| *known == ty);
                    let at = at.unwrap_or_else(|| {
                        let members = Members::clone(&self.members(&ty, name, true, &traits));
                        asked.push((ty, members));
                        asked.len() - 1
                    });
                    let members = &mut asked[at].1;
                    let is_asked = |callee: &Callee<'_>| receivers.contains(&callee.receiver());
                    inherent.extend(members.inherent.extract_if(.., |callee| is_asked(callee)));
                    before.extend(members.hidden.take());
                    for callee in members.of_traits.extract_if(.., |callee| is_asked(callee)) {
                        if callee.is_certain {
                            certain.push(callee);
                        } else {
                            uncertain.push(callee);
                        }
                    }
                }
                let is_known = inherent.iter().all(|callee| callee.is_certain);
                let found = if inherent.is_empty() && certain.is_empty() {
                    possible.append(&mut uncertain);
                    hidden.append(&mut before);
                    is_later = true;
                    continue;
                } else if inherent.is_empty() {
                    hidden.append(&mut before);
                    certain
                } else if is_known {
                    inherent
                } else {
                    inherent
                        .into_iter()
                        .chain(certain)
                        .chain(uncertain)
                        .collect()
                };
                possible.extend(found);
                // Its methods come first when they take the value as it is, or
                // a value that this one is dereferenced from.
                hidden.extend((has_unknown_trait && is_later).then_some(Hidden::Any));
                return match self.settled(possible, name) {
                    Some(callee) => self.checked(callee, &hidden),
                    None => Lookup::Unknown,
                };
            }
        }
        // An import that is not found may be one of a trait, and the last type may
        // dereference to one that is not known.
        let deref = self.std_trait("Deref");
        let may_have_more = has_unknown_trait
            || self.may_be_of_std_trait(name, &traits)
            || steps.last().is_some_and(|step| {
                matches!(step, Ty::Adt(adt) if adt.def.krate != STD)
                    && deref.is_some_and(|deref| self.has_trait(step, deref, 0) != Some(false))
            });
        hidden.extend(may_have_more.then_some(Hidden::Any));
        if !possible.is_empty() {
            return match self.settled(possible, name) {
                Some(callee) => self.checked(callee, &hidden),
                None => Lookup::Unknown,
            };
        }
        // The only function that can be meant is one that a macro writes.
        let Some(Hidden::Of(krate)) = hidden.first().copied() else {
            return if hidden.is_empty() {
                Lookup::Missing
            } else {
                Lookup::Unknown
            };
        };
        if hidden.iter().any(|hidden| *hidden != Hidden::Of(krate)) {
            return Lookup::Unknown;
        }
        let targets = steps.iter().filter_map(|step| match referent(step) {
            Ty::Adt(adt) => self.target(adt.def, adt.via.as_ref()),
            _ => None,
        });
        targets
            .into_iter()
            .find(|target| Some(target.krate) == krate)
            .map_or(Lookup::Unknown, Lookup::Undeclared)
    }

    /// The function of the workspace that a call certainly runs, or the one
    /// that a trait provides when the call may run it.
    fn our_function(&self, callee: &Callee<'_>, name: &str) -> Option<Use> {
        if !self.is_ours(callee.place.krate) {
            return None;
        }
        let file = self.names.world.file_of(callee.place)?.to_string();
        let at = callee.function.at;
        let is_certain = callee.is_certain && callee.is_one;
        let is_dispatched = matches!(
            referent(&callee.self_type),
            Ty::Traits(_) | Ty::Param(_) | Ty::Unknown | Ty::Never | Ty::Var(_)
        );
        match &callee.owner {
            // Any type with the trait may be behind a parameter or a trait
            // object.
            Owner::Trait { def, .. } if is_dispatched || !is_certain => {
                let may_run =
                    callee.function.is_provided && self.names.may_use_provided(*def, name);
                may_run.then_some(Use::Provided(ProvidedBody {
                    of: *def,
                    file,
                    at,
                    is_certain: is_dispatched || is_certain,
                }))
            }
            _ => is_certain.then_some(Use::Ours(file, at)),
        }
    }

    /// Whether no type of the workspace is a part of a type, so that all of its
    /// own methods are written elsewhere.
    fn is_foreign(&self, ty: &Ty) -> bool {
        let all = |types: &[Ty]| types.iter().all(|ty| self.is_foreign(ty));
        match ty {
            Ty::Adt(adt) => {
                let params = &self.names.world.entry(adt.def).item.generics.params;
                !self.is_ours(adt.def.krate) && adt.args.len() >= params.len() && all(&adt.args)
            }
            Ty::Undeclared(_, args) => all(args),
            Ty::Ref(inner) | Ty::Slice(inner) => self.is_foreign(inner),
            Ty::Tuple(types) => all(types),
            _ => false,
        }
    }

    /// Whether a trait of the workspace that is in scope may have a method.
    fn may_be_of_our_trait(&self, name: &str) -> bool {
        let of_trait = |(def, _, declared): &(Def, Option<Via>, Def)| {
            self.is_ours(def.krate) || self.is_ours(declared.krate)
        };
        self.names.traits(self.here).has_unknown_own
            || self.traits_with(name, true).iter().any(of_trait)
            || self.names.may_write_trait(self.here.krate, name)
    }

    /// Whether a method call may mean a function of the workspace.
    fn may_be_ours(&self, receiver: &Ty, name: &str, found: &Lookup<'w>) -> bool {
        let is_ours = |callee: &Callee<'_>| {
            self.is_ours(callee.place.krate)
                || matches!(callee.owner, Owner::Type { written_by, .. } if self.is_ours(written_by))
                // Any type of the workspace with the trait may be behind it.
                || matches!(referent(&callee.self_type), Ty::Traits(_) | Ty::Param(_))
        };
        if let Lookup::Found(callee) = found
            && callee.is_certain
        {
            return is_ours(callee);
        }
        let steps = self.derefs(receiver);
        let is_complete = steps.len() < MAX_DEREFS
            && self.steps.get() <= MAX_STEPS
            && !self.names.traits(self.here).has_unknown_own;
        let deref = self.std_trait("Deref");
        let ends = steps.last().is_some_and(|step| {
            !matches!(step, Ty::Adt(_))
                || deref.is_some_and(|deref| self.has_trait(step, deref, 0) == Some(false))
        });
        if !is_complete || !ends {
            return true;
        }
        let traits = self.traits_with(name, true);
        steps.iter().any(|step| {
            let is_of_type = match referent(step) {
                Ty::Unknown | Ty::Never | Ty::Var(_) | Ty::Param(_) | Ty::Traits(_) => return true,
                Ty::Adt(adt) => self.is_ours(adt.def.krate),
                _ => false,
            };
            [step.clone(), reference(step.clone())].iter().any(|ty| {
                let members = self.members(ty, name, true, &traits);
                members
                    .inherent
                    .iter()
                    .chain(&members.of_traits)
                    .any(is_ours)
                    || members.hidden == Some(Hidden::Any)
                    || (is_of_type && members.hidden.is_some())
            })
        })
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
            Ty::Undeclared(via, _) => self.target_of(via, STD),
            _ => None,
        };
        match &callee.owner {
            Owner::Module(_) => None,
            // A trait of the workspace can add methods to a foreign type.
            Owner::Type { written_by, .. } if self.is_ours(*written_by) => None,
            Owner::Type {
                written_by,
                of_trait,
            } => {
                // The crate of a trait can implement it for a type of another.
                let is_of_type =
                    matches!(&callee.self_type, Ty::Adt(adt) if adt.def.krate == *written_by);
                of_type.filter(|_| is_of_type).or_else(|| {
                    let (def, via) = of_trait.as_ref()?;
                    self.target(*def, via.as_ref())
                })
            }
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

/// Whether a trait is one of those about iterators.
fn is_of_iterators(name: &str) -> bool {
    matches!(
        name,
        "DoubleEndedIterator" | "ExactSizeIterator" | "IntoIterator" | "Iterator"
    )
}

/// Whether a type of the standard library has no `impl` block for a trait of it.
/// The model leaves most blocks out, and this names those that matter at a step
/// of the dereferences.
fn lacks_std_trait(ty: &str, of: &str) -> bool {
    let is_guard = matches!(
        ty,
        "LazyCell"
            | "LazyLock"
            | "MutexGuard"
            | "Ref"
            | "RefMut"
            | "RwLockReadGuard"
            | "RwLockWriteGuard"
    );
    match of {
        // The model has the block that gives `Box` the trait of its content.
        "Iterator" if ty == "Box" => true,
        "DoubleEndedIterator" | "ExactSizeIterator" | "Iterator" => {
            is_guard || matches!(ty, "Arc" | "Cow" | "Rc" | "String" | "Vec")
        }
        "IntoIterator" => is_guard || matches!(ty, "Arc" | "Cow" | "Rc" | "String"),
        "Extend" => is_guard || matches!(ty, "Arc" | "Box" | "Rc"),
        "AsMut" | "AsRef" | "Clone" | "Ord" | "ToOwned" => is_guard,
        "Deref" | "DerefMut" => true,
        _ => false,
    }
}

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
    /// Whether no type of the workspace can be a part of the result of the
    /// method call that was walked last.
    is_foreign: bool,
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
        self.types.steps.set(0);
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
                let of_trait = item.trait_.as_ref().and_then(|(path, _)| {
                    let names = walker.types.names;
                    names.trait_at(walker.types.here, &read_path(None, path))
                });
                for member in &item.items {
                    match member {
                        syn::ImplItem::Fn(function) => {
                            if let Some(def) = of_trait {
                                let name = &function.sig.ident;
                                let start = name.span().start();
                                let at = (start.line, start.column + 1, name.to_string());
                                walker.found.implementing.push((at, def));
                            }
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
                    match member {
                        syn::TraitItem::Fn(function) => {
                            walker.attributes(&function.attrs, &function.sig.ident.to_string());
                            if let Some(block) = &function.default {
                                walker.function(&function.sig, block);
                            }
                        }
                        syn::TraitItem::Const(constant) => {
                            if let Some((_, value)) = &constant.default {
                                let ty = walker.types.written(&constant.ty);
                                walker.expr(value, &ty);
                            }
                        }
                        _ => {}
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
            let mut never_ends = false;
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
                        never_ends |= ty == Ty::Never;
                        match semicolon {
                            None => ty,
                            // What is called may never return.
                            Some(_) if ty == Ty::Unknown && is_call(expr) => ty,
                            Some(_) => Types::unit(),
                        }
                    }
                    syn::Stmt::Macro(statement) => {
                        let ty = walker.macro_call(&statement.mac, &Ty::Unknown);
                        never_ends |= ty == Ty::Never;
                        walker.bind_again(&statement.mac);
                        if statement.semi_token.is_some() && ty != Ty::Unknown {
                            Types::unit()
                        } else {
                            ty
                        }
                    }
                };
            }
            if never_ends { Ty::Never } else { last }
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

    /// Whether the name of a struct is a value: that of a tuple struct or of a
    /// unit struct. A function can have the name of a struct with named fields.
    fn is_value(&self, def: Def, path: &PathExpr) -> bool {
        let Some(fields) = self.fields(def, None) else {
            return false;
        };
        let has_names = fields
            .first()
            .is_some_and(|field| !field.name.starts_with(|first: char| first.is_ascii_digit()));
        let names = self.types.names;
        !has_names
            && !names
                .resolve(
                    self.types.here,
                    &path.segments,
                    path.absolute,
                    Namespace::Value,
                )
                .iter()
                .any(|found| matches!(found.item, Item::Value(..)))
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
            .map(|field| (field.name.clone(), self.types.ty(&field.ty, &env, 0)))
            .collect()
    }

    /// The type of an expression. The walk goes through it once, and records
    /// the calls in it. `expected` is what the code around needs.
    fn expr(&mut self, expr: &syn::Expr, expected: &Ty) -> Ty {
        self.types.steps.set(0);
        let ty = self.expr_type(expr, expected);
        self.types.steps.set(0);
        limited(ty)
    }

    fn expr_type(&mut self, expr: &syn::Expr, expected: &Ty) -> Ty {
        let unknown = &Ty::Unknown;
        match expr {
            syn::Expr::Paren(paren) => self.expr(&paren.expr, expected),
            syn::Expr::Group(group) => self.expr(&group.expr, expected),
            syn::Expr::Path(path) => {
                let value = self.value(path);
                self.function_value(path, &value);
                self.type_of_value(value)
            }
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
                        join(then, otherwise)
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
                let mut result = Ty::Never;
                for arm in &choice.arms {
                    let arm = self.scoped(|walker| {
                        walker.pattern(&arm.pat, ty.clone());
                        walker.expr(&arm.body, expected)
                    });
                    result = join(result, arm);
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
                    of = join(of, self.expr(element, wanted));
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
                    of = join(of, self.expr(end, unknown));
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
                Ty::Never
            }
            syn::Expr::Break(result) => {
                if let Some(value) = &result.expr {
                    self.expr(value, unknown);
                }
                Ty::Never
            }
            syn::Expr::Yield(result) => {
                if let Some(value) = &result.expr {
                    self.expr(value, unknown);
                }
                Ty::Unknown
            }
            syn::Expr::Continue(_) => Ty::Never,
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
                    let fields = self.fields(adt.def, None).into_iter().flatten();
                    let field = fields.into_iter().find(|field| field.name == name);
                    let is_by_macro = self
                        .types
                        .names
                        .world
                        .entry(adt.def)
                        .item
                        .by_macro
                        .is_some();
                    if field.is_none() && is_by_macro {
                        return Ty::Unknown;
                    }
                    if field.is_some_and(|field| self.is_visible(field, adt.def)) {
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

    /// Whether the code here can name a field. The compiler passes over one that
    /// it cannot, and goes on with what the type dereferences to.
    fn is_visible(&self, field: &Field, of: Def) -> bool {
        let here = self.types.here;
        match field.visibility {
            Visibility::Public => true,
            Visibility::Crate => here.krate == of.krate,
            Visibility::Module => {
                let place = self.types.names.world.place_of(of);
                here.krate == of.krate && self.types.names.is_inside(here, place)
            }
        }
    }

    fn index(&self, base: &Ty, is_range: bool) -> Ty {
        for step in self.types.derefs(base) {
            match &step {
                Ty::Slice(_) if is_range => return step,
                Ty::Slice(element) => return (**element).clone(),
                Ty::Adt(_) if self.types.is_std(&step, "str") => return step,
                Ty::Adt(_) => {
                    let output =
                        self.types
                            .projection(&step, "Output", self.types.std_trait("Index"), 0);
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

    /// Forgets the types of the locals that a macro is given and may bind again,
    /// as `($x:ident) => { let $x = ..; }` does.
    fn bind_again(&mut self, call: &syn::Macro) {
        let path = crate::lowering::path_to_string(&call.path);
        let names = self.types.names;
        if names.may_write(self.types.here, &path, GIVEN_PATTERN) {
            for name in names_of(&call.tokens) {
                if self.local(&name).is_some() {
                    self.bind(name, Ty::Unknown);
                }
            }
        }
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
        let mut items = None;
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
            Err(_) => items = MacroCode::read(&call.tokens),
        }
        let was_in_macro = std::mem::replace(&mut self.in_macro, true);
        match items {
            Some(MacroCode::Arguments(of)) => arguments = of,
            Some(MacroCode::Block(block)) => {
                self.block(&block, &Ty::Unknown);
            }
            Some(MacroCode::Items(items)) => self.items(items.iter()),
            None => {}
        }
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
                let of = types.into_iter().fold(Ty::Unknown, join);
                self.types.std_type(&["vec", "Vec"], vec![of])
            }
            "dbg" if types.len() == 1 => types.into_iter().next().unwrap_or(Ty::Unknown),
            "println" | "eprintln" | "print" | "eprint" | "assert" | "assert_eq" | "assert_ne"
            | "debug_assert" | "debug_assert_eq" | "debug_assert_ne" => Types::unit(),
            "panic" | "todo" | "unimplemented" | "unreachable" => Ty::Never,
            _ => Ty::Unknown,
        }
    }

    /// Whether no type of the workspace can be a part of an argument.
    fn is_foreign_argument(&mut self, argument: &syn::Expr) -> bool {
        match argument {
            syn::Expr::Lit(_) => true,
            syn::Expr::Paren(inner) => self.is_foreign_argument(&inner.expr),
            syn::Expr::Reference(inner) => self.is_foreign_argument(&inner.expr),
            syn::Expr::Path(path) => {
                let name = path.path.get_ident().map(ToString::to_string);
                let ty = name.and_then(|name| self.local(&name).cloned());
                ty.is_some_and(|ty| self.types.is_foreign(&ty))
            }
            _ => false,
        }
    }

    /// Calls a method, and notes whether no type of the workspace can be a part
    /// of the result, even when its type is not known. Nothing but the call
    /// tells the type of a value that is used at once.
    fn method_call(&mut self, call: &syn::ExprMethodCall, expected: &Ty) -> Ty {
        let receiver = self.expr(&call.receiver, &Ty::Unknown);
        let is_foreign = self.types.is_foreign(&receiver)
            || (receiver == Ty::Unknown && self.is_foreign && ends_in_call(&call.receiver));
        let name = call.method.to_string();
        let gives_foreign = is_foreign
            && call.turbofish.is_none()
            && call
                .args
                .iter()
                .all(|argument| self.is_foreign_argument(argument))
            && !self.types.may_be_of_our_trait(&name);
        let result = self.method_result(call, (receiver, is_foreign), expected);
        self.is_foreign = gives_foreign;
        result
    }

    fn method_result(
        &mut self,
        call: &syn::ExprMethodCall,
        (receiver, is_foreign): (Ty, bool),
        expected: &Ty,
    ) -> Ty {
        let name = call.method.to_string();
        let found = self.types.method(&receiver, &name);
        let may_be_ours = self.types.may_be_ours(&receiver, &name, &found)
            && (!is_foreign || self.types.may_be_of_our_trait(&name));
        let target = match &found {
            Lookup::Found(callee) => self.types.owner(callee).map(|target| {
                match (&callee.owner, referent(&callee.self_type)) {
                    (Owner::Trait { .. }, Ty::Adt(adt))
                        if callee.is_certain && self.types.is_ours(adt.def.krate) =>
                    {
                        Use::Inherited(target)
                    }
                    (Owner::Trait { def, .. }, Ty::Traits(_) | Ty::Param(_)) => {
                        Use::Dispatched(target, *def)
                    }
                    _ => Use::Known(target),
                }
            }),
            Lookup::Undeclared(target) => Some(Use::Known(target.clone())),
            Lookup::Missing | Lookup::Unknown => self
                .guess(&name)
                .map(|target| Use::Guess(target, may_be_ours)),
        };
        let target = target.or_else(|| {
            if let Lookup::Found(callee) = &found
                && let Some(ours) = self.types.our_function(callee, &name)
            {
                return Some(ours);
            }
            (!may_be_ours).then_some(Use::Elsewhere)
        });
        let written = crate::lowering::receiver_text(&call.receiver);
        self.record(
            crate::lowering::start_of_call(&call.attrs, &call.receiver),
            &call.method,
            written,
            target,
        );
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
        let (mut result, self_type, _) = self.call_function(&callee, &args, &turbofish, expected);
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
                .trait_function(*def, name)
                .is_some_and(|(_, function)| function.has_self())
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

    /// Walks over the arguments of a call, and gives the type of its result, that
    /// of the value or the type it is made on, and that of an argument that
    /// stands for `self`.
    fn call_function(
        &mut self,
        callee: &Callee<'w>,
        args: &[&syn::Expr],
        turbofish: &[Ty],
        expected: &Ty,
    ) -> (Ty, Ty, Ty) {
        let mut itself = Ty::Unknown;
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
            if function.has_self() && args.len() == function.inputs.len() + 1 {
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
                    let actual = self.expr(argument, &Ty::Unknown);
                    if at == 0 && function.has_self() {
                        itself = actual;
                    }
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
        if callee.is_opaque {
            return (Ty::Unknown, callee.self_type.clone(), itself);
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
        (output, self_type, itself)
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
            let of_trait = self.types.std_trait("Fn").filter(|_| is_callable);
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
        let Some(name) = path.path.segments.last() else {
            return Ty::Unknown;
        };
        let start = crate::lowering::start_of_call(&call.attrs, &call.func);
        let function = name.ident.to_string();
        let target = self.target_of_value(&value, &function);
        if let Value::Function(callee, turbofish) = value {
            let (result, _, itself) = self.call_function(&callee, &args, &turbofish, expected);
            let of_value = self.by_first_argument(&callee, &itself, &function);
            self.record(start, &name.ident, String::new(), of_value.or(target));
            return result;
        }
        self.record(start, &name.ident, String::new(), target);
        match value {
            Value::Function(..) => Ty::Unknown,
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

    /// Which function of the workspace `Trait::function(&value)` runs, when the
    /// type of the value is known.
    fn by_first_argument(&self, callee: &Callee<'w>, itself: &Ty, name: &str) -> Option<Use> {
        let Owner::Trait { def, .. } = &callee.owner else {
            return None;
        };
        let ty = referent(itself);
        // Behind an object or a parameter there can be any type with the trait.
        let is_open = matches!(ty, Ty::Unknown | Ty::Traits(_) | Ty::Param(_));
        if callee.self_type != Ty::Unknown || is_open || !self.types.is_ours(def.krate) {
            return None;
        }
        let found = self.types.function_by_trait(ty, (*def, None), &[], name)?;
        self.types.our_function(&found, name)
    }

    /// What of a dependency, or which function of the workspace, a path means.
    fn target_of_value(&self, value: &Value<'w>, name: &str) -> Option<Use> {
        let target = match value {
            Value::Function(callee, _) if matches!(callee.owner, Owner::Module(_)) => {
                self.module_of(callee).map(Use::Foreign)
            }
            Value::Function(callee, _) => {
                self.types.owner(callee).map(|target| match &callee.owner {
                    // `Trait::function(value)` may run the function of any
                    // type with the trait.
                    Owner::Trait { def, .. } => Use::Dispatched(target, *def),
                    _ => Use::Known(target),
                })
            }
            Value::Constructor(def, Some(_), Ty::Adt(adt)) => {
                self.types.target(*def, adt.via.as_ref()).map(Use::Known)
            }
            _ => None,
        };
        target.or_else(|| match &value {
            Value::Function(callee, _) => self.types.our_function(callee, name),
            _ => None,
        })
    }

    /// The module that a function of another crate stands in, by the path that
    /// the code reaches it with. A name that a glob import brings, and a module
    /// that a crate passes on under another name, have one too.
    fn module_of(&self, callee: &Callee<'_>) -> Option<Target> {
        let Owner::Module(Some(via)) = &callee.owner else {
            return None;
        };
        let krate = callee.place.krate;
        if krate == STD || self.types.is_ours(krate) {
            return None;
        }
        let target = self.types.target_of(via, krate)?;
        let (path, _) = target.path.rsplit_once("::")?;
        Some(Target {
            path: path.to_string(),
            ..target
        })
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

    /// Notes a function that is given as a value. All paths of an expansion
    /// have the place of the invocation, so what the others mean counts too.
    fn function_value(&mut self, path: &syn::ExprPath, value: &Value<'w>) {
        let is_function = matches!(value, Value::Function(..));
        if !is_function && self.expansion.is_none() {
            return;
        }
        let written = crate::callee_text_from_expr(&syn::Expr::Path(path.clone()));
        if let Some(site) = self.expansion {
            let found = (site, written, is_function);
            self.found.expanded_values.push(found);
        } else {
            let start = path.span().start();
            self.found
                .values
                .push(((start.line, start.column + 1), written));
        }
        if let Some(name) = path.path.segments.last().filter(|_| is_function) {
            let target = self.target_of_value(value, &name.ident.to_string());
            self.record(path.span(), &name.ident, VALUE.to_string(), target);
        }
    }

    fn type_of_value(&mut self, value: Value<'w>) -> Ty {
        match value {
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
                if callee.function.has_self() {
                    inputs.insert(0, Ty::Unknown);
                }
                let output = if callee.is_opaque {
                    Ty::Unknown
                } else {
                    self.types.ty(&callee.function.output, &env, 0)
                };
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
            && (variant.is_some() || self.is_value(def, &written))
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
            if written.qself.is_some() && segments.len() > 1 {
                // `<Type as Trait>::function` means that trait, whatever else
                // the type has.
                let of = read_path(None, &of);
                let args: Vec<Ty> = of.args.iter().map(|ty| types.ty(ty, &env, 0)).collect();
                let bound = types.bound(&of, &env, 0);
                let callee = bound
                    .def
                    .and_then(|def| types.function_by_trait(&base, (def, bound.via), &args, &name));
                return match callee {
                    Some(callee) => Value::Function(Box::new(callee), turbofish),
                    None => Value::Other(Ty::Unknown),
                };
            }
            if base != Ty::Unknown {
                // What the path leaves out is for the compiler to find.
                let is_inferred = of.segments.last().is_some_and(|last| {
                    last.arguments.is_empty()
                        && matches!(&base, Ty::Adt(adt)
                            if last.ident == types.names.world.entry(adt.def).name)
                });
                return match types.own_function(&base, &name, is_inferred) {
                    Lookup::Found(callee) => Value::Function(callee, turbofish),
                    Lookup::Missing => Value::Other(types.constant(&base, &name)),
                    _ => Value::Other(Ty::Unknown),
                };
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
                via,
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
                    owner: Owner::Module(via.clone()),
                    is_certain: true,
                    is_opaque: false,
                    is_one: true,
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
        let mut found: Option<Ty> = None;
        for (krate, entry) in self.impls(ty, None, None) {
            let constant = entry.item.constants.iter().find(|(known, _)| known == name);
            if let Some((_, constant)) = constant
                && let Some((subst, _)) = self.matches(krate, entry, ty)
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
                let constant = self.ty(constant, &env, 0);
                if found.is_some_and(|found| found != constant) {
                    return Ty::Unknown;
                }
                found = Some(constant);
            }
        }
        found.unwrap_or(Ty::Unknown)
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

/// Whether the value of an expression comes from the method call that it ends
/// in.
fn ends_in_call(mut value: &syn::Expr) -> bool {
    loop {
        value = match value {
            syn::Expr::MethodCall(_) => return true,
            syn::Expr::Await(of) => &of.base,
            syn::Expr::Field(of) => &of.base,
            syn::Expr::Paren(of) => &of.expr,
            syn::Expr::Reference(of) => &of.expr,
            syn::Expr::Try(of) => &of.expr,
            syn::Expr::Unary(of) => &of.expr,
            _ => return false,
        };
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

/// Whether an expression runs code that is not here.
fn is_call(expr: &syn::Expr) -> bool {
    matches!(
        expr,
        syn::Expr::Await(_)
            | syn::Expr::Block(_)
            | syn::Expr::Call(_)
            | syn::Expr::If(_)
            | syn::Expr::Loop(_)
            | syn::Expr::Macro(_)
            | syn::Expr::Match(_)
            | syn::Expr::MethodCall(_)
            | syn::Expr::Unsafe(_)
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
