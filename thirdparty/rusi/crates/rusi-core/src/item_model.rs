//! What the sources of a crate declare: its modules, imports, types, functions
//! and `impl` blocks, with the types as they are written.
//!
//! The model is read from a syntax tree on the thread that parsed it and holds
//! no part of the tree, so that it can move to other threads. What a name in
//! it stands for is the subject of [`crate::type_names`].

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::cfg::CfgEvaluator;
use crate::import_resolution::collect_use_records;
use crate::{HashMap, HashSet, item_attrs};

/// A type as the source writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TypeExpr {
    Path(PathExpr),
    /// A reference or a raw pointer.
    Ref(Box<TypeExpr>),
    /// A slice or an array.
    Slice(Box<TypeExpr>),
    Tuple(Vec<TypeExpr>),
    /// `impl Trait` or `dyn Trait`.
    Traits(Vec<PathExpr>),
    /// `fn(A) -> B`.
    Fn(Vec<TypeExpr>, Box<TypeExpr>),
    /// `_`, or a type this model does not describe.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct PathExpr {
    /// The `T` of `<T as Trait>::Name`.
    pub(crate) qself: Option<Box<TypeExpr>>,
    /// Whether the path starts with `::`.
    pub(crate) absolute: bool,
    pub(crate) segments: Vec<String>,
    /// The type arguments of the last segment that has any.
    pub(crate) args: Vec<TypeExpr>,
    /// The associated types of the last segment (`Item = u8`). `Fn(A) -> B` has
    /// a tuple as its argument, and `B` as its `Output`.
    pub(crate) bindings: Vec<(String, TypeExpr)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GenericsItem {
    pub(crate) params: Vec<(String, Option<TypeExpr>)>,
    pub(crate) bounds: Vec<(TypeExpr, Vec<PathExpr>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FunctionItem {
    pub(crate) generics: GenericsItem,
    pub(crate) has_self: bool,
    /// The types of the parameters without `self`.
    pub(crate) inputs: Vec<TypeExpr>,
    pub(crate) output: TypeExpr,
    pub(crate) is_async: bool,
    pub(crate) is_public: bool,
    /// Whether it is written for another platform than the reference one.
    pub(crate) other_platform: bool,
}

pub(crate) type Fields = Vec<(String, TypeExpr)>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TypeKind {
    /// A struct or a union.
    Struct(Fields),
    Enum(Vec<(String, Fields)>),
    Alias(TypeExpr),
    Trait(TraitItem),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TraitItem {
    pub(crate) supertraits: Vec<PathExpr>,
    pub(crate) functions: Functions,
    /// The associated types with their bounds.
    pub(crate) types: Vec<(String, Vec<PathExpr>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TypeItem {
    /// The macro that is given the type, and may add to it.
    pub(crate) by_macro: Option<String>,
    /// Whether a derive or another attribute may implement traits on it.
    pub(crate) has_macros: bool,
    pub(crate) generics: GenericsItem,
    pub(crate) kind: TypeKind,
}

/// The functions of an `impl` block or a trait by name.
pub(crate) type Functions = HashMap<String, FunctionItem>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ImplItem {
    pub(crate) generics: GenericsItem,
    pub(crate) of_trait: Option<PathExpr>,
    pub(crate) self_type: Option<TypeExpr>,
    pub(crate) functions: Functions,
    pub(crate) types: Vec<(String, TypeExpr)>,
    pub(crate) constants: Vec<(String, TypeExpr)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ValueItem {
    Function(FunctionItem),
    /// A constant or a static.
    Constant(TypeExpr),
}

/// One name that a `use` item brings into a module, or a glob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UseItem {
    pub(crate) path: Vec<String>,
    pub(crate) absolute: bool,
    /// The name in the module. Empty for a glob.
    pub(crate) name: String,
}

impl UseItem {
    pub(crate) fn is_glob(&self) -> bool {
        self.name.is_empty()
    }
}

/// An item with what decides who sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Declared<T> {
    pub(crate) name: String,
    pub(crate) item: T,
    pub(crate) is_public: bool,
    /// Whether it is written for another platform than the reference one.
    pub(crate) other_platform: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ModuleBody {
    Inline(Box<Module>),
    /// `mod name;` with the value of its `path` attribute.
    File(Option<String>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Module {
    pub(crate) uses: Vec<Declared<UseItem>>,
    /// The crates of `#[macro_use] extern crate`, with the macros it names.
    pub(crate) macro_uses: Vec<(String, Vec<String>)>,
    pub(crate) types: Vec<Declared<TypeItem>>,
    pub(crate) values: Vec<Declared<ValueItem>>,
    /// The macros of a module that code of other modules can name.
    pub(crate) macros: Vec<Declared<()>>,
    pub(crate) modules: Vec<Declared<ModuleBody>>,
    /// The items of function bodies, by the position of the block.
    pub(crate) blocks: Vec<(String, Module)>,
    pub(crate) impls: Vec<Declared<ImplItem>>,
    /// What the macros of the file do to the items they are given.
    macro_rules: MacroRules,
}

/// The macros of `macro_rules!` whose effect on the items of a module is known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MacroRules {
    /// Those that put a `cfg` on what they are given, with whether the
    /// reference platform and any platform keep it.
    gates: HashMap<String, (bool, bool)>,
    /// Those that take nothing, with the items they write.
    bodies: HashMap<String, Module>,
    /// The structs and enums that the others write under a fixed name.
    types: HashMap<String, Module>,
}

impl MacroRules {
    /// The macros of several files. A name that two files give a different
    /// meaning is left out.
    pub(crate) fn of_files<'m>(files: impl Iterator<Item = &'m FileModel>) -> Self {
        fn add<T: Clone + PartialEq>(
            to: &mut HashMap<String, Option<T>>,
            from: &HashMap<String, T>,
        ) {
            for (name, rule) in from {
                match to.get_mut(name) {
                    Some(known) if known.as_ref() != Some(rule) => *known = None,
                    Some(_) => {}
                    None => {
                        to.insert(name.clone(), Some(rule.clone()));
                    }
                }
            }
        }
        fn kept<T>(rules: HashMap<String, Option<T>>) -> HashMap<String, T> {
            rules
                .into_iter()
                .filter_map(|(name, rule)| Some((name, rule?)))
                .collect()
        }
        let mut gates = HashMap::default();
        let mut bodies = HashMap::default();
        let mut types = HashMap::default();
        for file in files {
            add(&mut gates, &file.module.macro_rules.gates);
            add(&mut bodies, &file.module.macro_rules.bodies);
            add(&mut types, &file.module.macro_rules.types);
        }
        Self {
            gates: kept(gates),
            bodies: kept(bodies),
            types: kept(types),
        }
    }
}

/// The model of a source file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FileModel {
    pub(crate) module: Module,
    /// Names in macro invocations whose items are not read. Any of them may be
    /// the name of a function.
    pub(crate) hidden: HashSet<String>,
}

impl FileModel {
    /// Adds the next piece of the file.
    pub(crate) fn append(&mut self, mut next: FileModel) {
        let rules = std::mem::take(&mut next.module.macro_rules);
        self.module.macro_rules.gates.extend(rules.gates);
        self.module.macro_rules.bodies.extend(rules.bodies);
        self.module.macro_rules.types.extend(rules.types);
        self.module.absorb(next.module, false);
        self.hidden.extend(next.hidden);
    }
}

/// How the `cfg` attributes of a file are read.
#[derive(Clone, Copy)]
pub(crate) enum Conditions<'e> {
    /// The code of the workspace, as the analysis reads it.
    Workspace(&'e CfgEvaluator),
    /// The code of a dependency. The evaluator describes one fixed platform, so
    /// that the model is the same on every host. An item of another platform
    /// is kept, and counts when the fixed one has none of its name.
    Dependency(&'e CfgEvaluator),
}

impl Conditions<'_> {
    /// Whether the code that is analyzed can call a function. A call passes over
    /// the private ones of another crate.
    fn is_callable(&self, is_public: bool) -> bool {
        is_public || matches!(self, Self::Workspace(_))
    }

    /// Whether an item exists, and whether it is one of another platform.
    fn read(&self, attrs: &[syn::Attribute]) -> Option<bool> {
        if !attrs.iter().any(|attr| attr.path().is_ident("cfg")) {
            return Some(false);
        }
        match self {
            Self::Workspace(evaluator) => evaluator.attrs_enabled(attrs).then_some(false),
            Self::Dependency(evaluator) => {
                if evaluator.attrs_enabled(attrs) {
                    Some(false)
                } else {
                    (!evaluator.attrs_disabled_on_every_target(attrs)).then_some(true)
                }
            }
        }
    }

    fn evaluator(&self) -> &CfgEvaluator {
        match self {
            Self::Workspace(evaluator) | Self::Dependency(evaluator) => evaluator,
        }
    }
}

/// Reads the model of a file. The items inside of function bodies are read when
/// the bodies are in the tree.
pub(crate) fn read_file(
    file: &syn::File,
    conditions: Conditions<'_>,
    expansions: &Expansions,
) -> FileModel {
    let mut reader = Reader {
        conditions,
        expansions,
        expansion: None,
        hidden: HashSet::default(),
        rules: MacroRules::default(),
        macro_name: None,
    };
    let mut module = Module::default();
    reader.read_items(file.items.iter(), false, &mut module);
    module.macro_rules = std::mem::take(&mut reader.rules);
    FileModel {
        module,
        hidden: reader.hidden,
    }
}

/// Puts what the invocations of macros write into the modules around them. A
/// macro of the file itself comes before one of `others`, the macros of all
/// files of the crate.
pub(crate) fn apply_macros(file: &mut FileModel, others: &MacroRules) {
    let own = std::mem::take(&mut file.module.macro_rules);
    apply_to(&mut file.module, &[&own, others]);
}

fn apply_to(module: &mut Module, rules: &[&MacroRules; 2]) {
    module.modules.retain_mut(|declared| {
        let Some(name) = declared.name.strip_suffix('!') else {
            if let ModuleBody::Inline(inner) = &mut declared.item {
                apply_to(inner, rules);
            }
            return true;
        };
        let (here, anywhere) = rules
            .iter()
            .find_map(|rules| rules.gates.get(name))
            .copied()
            .unwrap_or((true, true));
        declared.other_platform |= !here;
        anywhere
    });
    let (invocations, modules) = std::mem::take(&mut module.modules)
        .into_iter()
        .partition::<Vec<_>, _>(|declared| declared.name.ends_with('!'));
    module.modules = modules;
    for invocation in invocations {
        if let ModuleBody::Inline(mut inner) = invocation.item {
            let name = invocation.name.trim_end_matches('!');
            if *inner == Module::default()
                && let Some(body) = rules.iter().find_map(|rules| rules.bodies.get(name))
            {
                *inner = body.clone();
            }
            if let Some(types) = rules.iter().find_map(|rules| rules.types.get(name)) {
                module.absorb(types.clone(), invocation.other_platform);
            }
            apply_to(&mut inner, rules);
            module.absorb(*inner, invocation.other_platform);
        }
    }
}

impl Module {
    fn absorb(&mut self, inner: Module, other_platform: bool) {
        fn add<T>(to: &mut Vec<Declared<T>>, from: Vec<Declared<T>>, other_platform: bool) {
            to.extend(from.into_iter().map(|declared| Declared {
                other_platform: declared.other_platform || other_platform,
                ..declared
            }));
        }
        add(&mut self.uses, inner.uses, other_platform);
        add(&mut self.types, inner.types, other_platform);
        add(&mut self.values, inner.values, other_platform);
        add(&mut self.macros, inner.macros, other_platform);
        add(&mut self.modules, inner.modules, other_platform);
        add(&mut self.impls, inner.impls, other_platform);
        self.macro_uses.extend(inner.macro_uses);
        self.blocks.extend(inner.blocks);
    }
}

struct Reader<'e> {
    conditions: Conditions<'e>,
    expansions: &'e Expansions,
    /// The invocation whose expansion is read.
    expansion: Option<Site>,
    hidden: HashSet<String>,
    rules: MacroRules,
    /// The macro whose tokens are read.
    macro_name: Option<String>,
}

/// Adds the structs and enums that the tokens of a macro name.
fn declare_types(tokens: &TokenStream, by: &str, module: &mut Module) {
    let mut is_public = false;
    let mut keyword: Option<bool> = None;
    for token in tokens.clone() {
        let TokenTree::Ident(word) = token else {
            // The parentheses of `pub(crate)`.
            is_public &= !matches!(token, TokenTree::Group(_));
            if let TokenTree::Group(group) = &token {
                declare_types(&group.stream(), by, module);
            }
            keyword = None;
            continue;
        };
        if let Some(is_enum) = keyword.take() {
            module.types.push(Declared {
                name: word.to_string(),
                item: TypeItem {
                    by_macro: Some(by.to_string()),
                    has_macros: true,
                    generics: GenericsItem::default(),
                    kind: if is_enum {
                        TypeKind::Enum(Vec::new())
                    } else {
                        TypeKind::Struct(Fields::default())
                    },
                },
                is_public,
                other_platform: false,
            });
            is_public = false;
        } else if word == "pub" {
            is_public = true;
        } else if word == "struct" || word == "enum" {
            keyword = Some(word == "enum");
        } else {
            is_public = false;
        }
    }
}

/// Leaves out the marks that a macro takes behind the name of an item, as in
/// `pub struct Closure #full { .. }`.
fn without_marks(tokens: TokenStream) -> TokenStream {
    let mut tokens = tokens.into_iter().peekable();
    let mut kept = Vec::new();
    while let Some(token) = tokens.next() {
        let is_mark = matches!(&token, TokenTree::Punct(punct) if punct.as_char() == '#')
            && matches!(tokens.peek(), Some(TokenTree::Ident(_)));
        if is_mark {
            tokens.next();
        } else {
            kept.push(token);
        }
    }
    kept.into_iter().collect()
}

/// What a macro of the form `() => { .. }` writes, when that is all it can do.
fn plain_body(tokens: TokenStream) -> Option<TokenStream> {
    let mut tokens = tokens.into_iter();
    let (Some(TokenTree::Group(pattern)), Some(_), Some(_), Some(TokenTree::Group(body))) =
        (tokens.next(), tokens.next(), tokens.next(), tokens.next())
    else {
        return None;
    };
    let has_more = tokens.any(|token| !matches!(token, TokenTree::Punct(_)));
    (pattern.stream().is_empty() && !has_more).then(|| body.stream())
}

fn is_public(visibility: &syn::Visibility) -> bool {
    matches!(visibility, syn::Visibility::Public(_))
}

/// The place of a macro invocation in its file: the line and the column, as the
/// report has them.
pub(crate) type Site = (usize, usize);

/// What the macros of the workspace write in a file, by the place of the
/// invocation.
pub(crate) type Expansions = HashMap<Site, String>;

pub(crate) fn site_of(call: &syn::Macro) -> Site {
    let start = call.path.span().start();
    (start.line, start.column + 1)
}

/// The code that an invocation in a body stands for.
pub(crate) fn expanded_block(text: &str) -> Option<syn::Block> {
    syn::parse_str(&format!("{{ {text} }}")).ok()
}

/// The name a block of a function body has among the modules. The positions in
/// what a macro writes count from its own start.
pub(crate) fn block_name(block: &syn::Block, expansion: Option<Site>) -> String {
    let start = block.brace_token.span.open().start();
    let (line, column) = expansion.unwrap_or_default();
    format!("{{{line}:{column}:{}:{}}}", start.line, start.column)
}

pub(crate) fn items_of(block: &syn::Block) -> impl Iterator<Item = &syn::Item> + Clone {
    block.stmts.iter().filter_map(|statement| match statement {
        syn::Stmt::Item(item) => Some(item),
        _ => None,
    })
}

impl Reader<'_> {
    fn read_items<'i>(
        &mut self,
        items: impl Iterator<Item = &'i syn::Item>,
        in_block: bool,
        module: &mut Module,
    ) {
        for item in items {
            let attrs = item_attrs(item);
            let Some(other_platform) = self.conditions.read(attrs) else {
                continue;
            };
            self.read_item(item, attrs, other_platform, in_block, module);
        }
    }

    fn read_item(
        &mut self,
        item: &syn::Item,
        attrs: &[syn::Attribute],
        other_platform: bool,
        in_block: bool,
        module: &mut Module,
    ) {
        let macro_name = self.macro_name.clone();
        let mut add_type = |ident: &syn::Ident, vis: &syn::Visibility, generics, kind| {
            module.types.push(Declared {
                name: ident.to_string(),
                item: TypeItem {
                    by_macro: macro_name.clone(),
                    has_macros: attrs.iter().any(|attr| {
                        let path = attr.path();
                        path.is_ident("derive")
                            || path.is_ident("cfg_attr")
                            || path.segments.len() > 1
                    }),
                    generics: read_generics(generics),
                    kind,
                },
                is_public: is_public(vis),
                other_platform,
            });
        };
        match item {
            syn::Item::Struct(item) => {
                let kind = TypeKind::Struct(self.read_fields(&item.fields));
                add_type(&item.ident, &item.vis, &item.generics, kind);
            }
            syn::Item::Union(item) => {
                let fields = item.fields.named.iter().filter_map(|field| {
                    Some((field.ident.as_ref()?.to_string(), read_type(&field.ty)))
                });
                let kind = TypeKind::Struct(fields.collect());
                add_type(&item.ident, &item.vis, &item.generics, kind);
            }
            syn::Item::Enum(item) => {
                let variants = item
                    .variants
                    .iter()
                    .map(|variant| (variant.ident.to_string(), self.read_fields(&variant.fields)));
                let kind = TypeKind::Enum(variants.collect());
                add_type(&item.ident, &item.vis, &item.generics, kind);
            }
            syn::Item::Type(item) => {
                let kind = TypeKind::Alias(read_type(&item.ty));
                add_type(&item.ident, &item.vis, &item.generics, kind);
            }
            syn::Item::Trait(item) => {
                let kind = TypeKind::Trait(self.read_trait(item));
                add_type(&item.ident, &item.vis, &item.generics, kind);
            }
            syn::Item::Fn(item) => {
                self.read_proc_macro(item, module);
                if !self.conditions.is_callable(is_public(&item.vis)) {
                    return;
                }
                module.values.push(Declared {
                    name: item.sig.ident.to_string(),
                    item: ValueItem::Function(read_function(
                        &item.sig,
                        is_public(&item.vis),
                        other_platform,
                    )),
                    is_public: is_public(&item.vis),
                    other_platform,
                });
                self.read_body(&item.block, module);
            }
            syn::Item::Const(item) => {
                module.values.push(Declared {
                    name: item.ident.to_string(),
                    item: ValueItem::Constant(read_type(&item.ty)),
                    is_public: is_public(&item.vis),
                    other_platform,
                });
                self.read_blocks(module, |blocks| blocks.visit_expr(&item.expr));
            }
            syn::Item::Static(item) => {
                module.values.push(Declared {
                    name: item.ident.to_string(),
                    item: ValueItem::Constant(read_type(&item.ty)),
                    is_public: is_public(&item.vis),
                    other_platform,
                });
                self.read_blocks(module, |blocks| blocks.visit_expr(&item.expr));
            }
            syn::Item::Impl(item) => self.read_impl(item, other_platform, module),
            syn::Item::Use(item) => {
                let mut records = Vec::new();
                collect_use_records(item, &[], &mut records);
                module
                    .uses
                    .extend(records.into_iter().map(|record| Declared {
                        name: String::new(),
                        item: read_use(&record),
                        is_public: is_public(&item.vis),
                        other_platform,
                    }));
            }
            syn::Item::ExternCrate(item) => self.read_extern_crate(item, attrs, module),
            syn::Item::Mod(item) => {
                let body = match &item.content {
                    Some((_, items)) => {
                        let mut inner = Module::default();
                        self.read_items(items.iter(), false, &mut inner);
                        ModuleBody::Inline(Box::new(inner))
                    }
                    None => ModuleBody::File(self.conditions.evaluator().path_attr(attrs)),
                };
                module.modules.push(Declared {
                    name: item.ident.to_string(),
                    item: body,
                    is_public: is_public(&item.vis),
                    other_platform,
                });
            }
            syn::Item::Macro(item) => {
                self.read_macro(item, attrs, other_platform, in_block, module);
            }
            _ => {}
        }
    }

    fn read_fields(&self, fields: &syn::Fields) -> Fields {
        fields
            .iter()
            .enumerate()
            .filter(|(_, field)| self.conditions.read(&field.attrs).is_some())
            .map(|(index, field)| {
                let name = field
                    .ident
                    .as_ref()
                    .map_or_else(|| index.to_string(), ToString::to_string);
                (name, read_type(&field.ty))
            })
            .collect()
    }

    fn read_trait(&mut self, item: &syn::ItemTrait) -> TraitItem {
        let mut read = TraitItem {
            supertraits: read_bounds(&item.supertraits),
            ..TraitItem::default()
        };
        for member in &item.items {
            match member {
                syn::TraitItem::Fn(function) => {
                    if let Some(other_platform) = self.conditions.read(&function.attrs) {
                        let item = read_function(&function.sig, true, other_platform);
                        read.functions.insert(function.sig.ident.to_string(), item);
                    }
                }
                syn::TraitItem::Type(ty) => {
                    let bounds = read_bounds(&ty.bounds);
                    read.types.push((ty.ident.to_string(), bounds));
                }
                syn::TraitItem::Macro(invocation) => self.hide(&invocation.mac.tokens),
                _ => {}
            }
        }
        read
    }

    fn read_impl(&mut self, item: &syn::ItemImpl, other_platform: bool, module: &mut Module) {
        let mut read = ImplItem {
            generics: read_generics(&item.generics),
            of_trait: item.trait_.as_ref().map(|(path, _)| read_path(None, path)),
            self_type: Some(read_type(&item.self_ty)),
            ..ImplItem::default()
        };
        for member in &item.items {
            match member {
                syn::ImplItem::Fn(function) => {
                    if let Some(other_function) = self.conditions.read(&function.attrs) {
                        let is_public = item.trait_.is_some() || is_public(&function.vis);
                        if !self.conditions.is_callable(is_public) {
                            continue;
                        }
                        let read_function = read_function(
                            &function.sig,
                            is_public,
                            other_function || other_platform,
                        );
                        let name = function.sig.ident.to_string();
                        // The same function can be written once for each
                        // platform.
                        if read
                            .functions
                            .get(&name)
                            .is_none_or(|known| known.other_platform)
                        {
                            read.functions.insert(name, read_function);
                        }
                    } else if let Conditions::Dependency(_) = self.conditions {
                        // The build script of a crate can set the condition.
                        self.hidden.insert(function.sig.ident.to_string());
                    }
                    self.read_body(&function.block, module);
                }
                syn::ImplItem::Type(ty) => {
                    read.types.push((ty.ident.to_string(), read_type(&ty.ty)));
                }
                syn::ImplItem::Const(constant) => {
                    read.constants
                        .push((constant.ident.to_string(), read_type(&constant.ty)));
                }
                syn::ImplItem::Macro(invocation) => self.hide(&invocation.mac.tokens),
                _ => {}
            }
        }
        module.impls.push(Declared {
            name: String::new(),
            item: read,
            is_public: true,
            other_platform,
        });
    }

    fn read_extern_crate(
        &mut self,
        item: &syn::ItemExternCrate,
        attrs: &[syn::Attribute],
        module: &mut Module,
    ) {
        for attr in attrs {
            if attr.path().is_ident("macro_use") {
                let mut names = Vec::new();
                if let syn::Meta::List(list) = &attr.meta {
                    let words = list.tokens.clone().into_iter();
                    names.extend(words.filter_map(|token| match token {
                        TokenTree::Ident(name) => Some(name.to_string()),
                        _ => None,
                    }));
                }
                module.macro_uses.push((item.ident.to_string(), names));
            }
        }
        let name = item
            .rename
            .as_ref()
            .map_or(&item.ident, |(_, alias)| alias)
            .to_string();
        let itself = item.ident == "self";
        module.uses.push(Declared {
            name: String::new(),
            item: UseItem {
                path: vec![if itself {
                    "crate".to_string()
                } else {
                    item.ident.to_string()
                }],
                absolute: !itself,
                name,
            },
            is_public: is_public(&item.vis),
            other_platform: false,
        });
    }

    /// Notes the macro that a function of a macro crate defines.
    fn read_proc_macro(&mut self, item: &syn::ItemFn, module: &mut Module) {
        for attr in &item.attrs {
            let name = if attr.path().is_ident("proc_macro_derive") {
                let syn::Meta::List(list) = &attr.meta else {
                    continue;
                };
                match list.tokens.clone().into_iter().next() {
                    Some(TokenTree::Ident(name)) => name.to_string(),
                    _ => continue,
                }
            } else if attr.path().is_ident("proc_macro_attribute")
                || attr.path().is_ident("proc_macro")
            {
                item.sig.ident.to_string()
            } else {
                continue;
            };
            module.macros.push(Declared {
                name,
                item: (),
                is_public: true,
                other_platform: false,
            });
        }
    }

    fn read_macro(
        &mut self,
        item: &syn::ItemMacro,
        attrs: &[syn::Attribute],
        other_platform: bool,
        in_block: bool,
        module: &mut Module,
    ) {
        if let Some(name) = &item.ident {
            self.hidden.insert(format!("{name}!"));
            if let Some(items) = plain_body(item.mac.tokens.clone()) {
                let mut inner = Module::default();
                if self.read_tokens(items, &mut inner) {
                    // A body that invokes itself has no end.
                    inner.modules.retain(|declared| {
                        declared.name.strip_suffix('!') != Some(&name.to_string())
                    });
                    self.rules.bodies.insert(name.to_string(), inner);
                }
            } else {
                if let Some(gate) = self.read_gate(item.mac.tokens.clone()) {
                    self.rules.gates.insert(name.to_string(), gate);
                }
                let mut types = Module::default();
                declare_types(&item.mac.tokens, &name.to_string(), &mut types);
                if !types.types.is_empty() {
                    self.rules.types.insert(name.to_string(), types);
                }
            }
            if attrs
                .iter()
                .any(|attr| attr.path().is_ident("macro_export"))
            {
                module.macros.push(Declared {
                    name: name.to_string(),
                    item: (),
                    is_public: true,
                    other_platform,
                });
            }
            note_functions(item.mac.tokens.clone(), &mut self.hidden);
            return;
        }
        let Some(name) = item.mac.path.segments.last() else {
            return;
        };
        let site = site_of(&item.mac);
        if self.expansion.is_none()
            && let Some(text) = self.expansions.get(&site)
            && let Ok(file) = syn::parse_str::<syn::File>(text)
        {
            self.expansion = Some(site);
            let mut inner = Module::default();
            self.read_items(file.items.iter(), in_block, &mut inner);
            self.expansion = None;
            module.absorb(inner, other_platform);
            return;
        }
        // Many macros only repeat the items they are given.
        let mut inner = Module::default();
        let around = self.macro_name.replace(name.ident.to_string());
        let is_read = self.read_tokens(item.mac.tokens.clone(), &mut inner);
        self.macro_name = around;
        if !is_read {
            self.hide(&item.mac.tokens);
            declare_types(&item.mac.tokens, &name.ident.to_string(), &mut inner);
        }
        if in_block {
            module.absorb(inner, other_platform);
            return;
        }
        // Where the macro is defined may not be read yet.
        module.modules.push(Declared {
            name: format!("{}!", name.ident),
            item: ModuleBody::Inline(Box::new(inner)),
            is_public: true,
            other_platform,
        });
    }

    /// Reads the tokens of a macro as items, or those of each group in braces.
    fn read_tokens(&mut self, tokens: TokenStream, module: &mut Module) -> bool {
        let file = syn::parse2::<syn::File>(tokens.clone())
            .or_else(|_| syn::parse2::<syn::File>(without_marks(tokens.clone())));
        if let Ok(file) = file {
            self.read_items(file.items.iter(), false, module);
            return true;
        }
        let mut found = false;
        let mut condition: Option<syn::Attribute> = None;
        let mut after_hash = false;
        for token in tokens {
            match token {
                TokenTree::Group(group)
                    if group.delimiter() == Delimiter::Bracket && after_hash =>
                {
                    let text = group.stream();
                    let read = syn::parse2::<ConditionAttribute>(quote::quote!(#[#text]));
                    condition = read.ok().map(|read| read.0);
                }
                TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => {
                    let gate = condition.take();
                    let Some(other_platform) = self.conditions.read(gate.as_slice()) else {
                        found = true;
                        continue;
                    };
                    let mut inner = Module::default();
                    if self.read_tokens(group.stream(), &mut inner) {
                        found = true;
                        module.absorb(inner, other_platform);
                    }
                }
                TokenTree::Punct(punct) if punct.as_char() == '#' => {
                    after_hash = true;
                    continue;
                }
                _ => {}
            }
            after_hash = false;
        }
        found
    }

    /// The condition that a macro puts on the items it is given.
    fn read_gate(&self, tokens: TokenStream) -> Option<(bool, bool)> {
        let mut after_hash = false;
        for token in tokens {
            if let TokenTree::Group(group) = &token {
                if after_hash
                    && group.delimiter() == Delimiter::Bracket
                    && matches!(group.stream().into_iter().next(),
                        Some(TokenTree::Ident(name)) if name == "cfg")
                {
                    let text = group.stream();
                    let read = syn::parse2::<ConditionAttribute>(quote::quote!(#[#text])).ok()?;
                    return Some(match self.conditions.read(&[read.0]) {
                        Some(other_platform) => (!other_platform, true),
                        None => (false, false),
                    });
                }
                if let Some(found) = self.read_gate(group.stream()) {
                    return Some(found);
                }
            }
            after_hash = matches!(&token, TokenTree::Punct(punct) if punct.as_char() == '#');
        }
        None
    }

    /// Notes every name in the tokens of a macro that is not understood.
    fn hide(&mut self, tokens: &TokenStream) {
        for token in tokens.clone() {
            match token {
                TokenTree::Ident(name) => {
                    self.hidden.insert(name.to_string());
                }
                TokenTree::Group(group) => self.hide(&group.stream()),
                _ => {}
            }
        }
    }

    fn read_body(&mut self, block: &syn::Block, module: &mut Module) {
        if !block.stmts.is_empty() {
            self.read_blocks(module, |blocks| blocks.visit_block(block));
        }
    }

    /// Adds the items that blocks of the code hold to the module.
    fn read_blocks(&mut self, module: &mut Module, visit: impl FnOnce(&mut Blocks<'_, '_>)) {
        let mut blocks = Blocks {
            reader: self,
            found: Vec::new(),
        };
        visit(&mut blocks);
        module.blocks.extend(blocks.found);
    }
}

/// Collects the blocks of a body that hold items. An outer block is in front of
/// the blocks inside of it.
struct Blocks<'r, 'e> {
    reader: &'r mut Reader<'e>,
    found: Vec<(String, Module)>,
}

impl<'ast> Visit<'ast> for Blocks<'_, '_> {
    fn visit_block(&mut self, block: &'ast syn::Block) {
        if items_of(block).next().is_some() {
            let mut module = Module::default();
            self.reader.read_items(items_of(block), true, &mut module);
            let outer = std::mem::take(&mut self.found);
            syn::visit::visit_block(self, block);
            module.blocks.append(&mut self.found);
            self.found = outer;
            self.found
                .push((block_name(block, self.reader.expansion), module));
        } else {
            syn::visit::visit_block(self, block);
        }
    }

    fn visit_macro(&mut self, call: &'ast syn::Macro) {
        let site = site_of(call);
        if self.reader.expansion.is_none()
            && let Some(text) = self.reader.expansions.get(&site)
            && let Some(block) = expanded_block(text)
        {
            self.reader.expansion = Some(site);
            // The block lives as long as this visit.
            let mut blocks = Blocks {
                reader: self.reader,
                found: Vec::new(),
            };
            blocks.visit_block(&block);
            let found = blocks.found;
            self.reader.expansion = None;
            self.found.extend(found);
        }
    }

    // The items read their own bodies.
    fn visit_item(&mut self, _: &'ast syn::Item) {}
}

struct ConditionAttribute(syn::Attribute);

impl syn::parse::Parse for ConditionAttribute {
    fn parse(input: syn::parse::ParseStream<'_>) -> syn::Result<Self> {
        let mut attrs = input.call(syn::Attribute::parse_outer)?;
        attrs
            .pop()
            .map(Self)
            .ok_or_else(|| input.error("an attribute"))
    }
}

/// The names after `fn` in the tokens of a macro.
fn note_functions(tokens: TokenStream, names: &mut HashSet<String>) {
    // `impl Deref for Name` gives methods to the type.
    let mut after_fn = false;
    for token in tokens {
        match token {
            TokenTree::Ident(name) => {
                if after_fn {
                    names.insert(name.to_string());
                }
                after_fn = name == "fn" || name == "for";
                continue;
            }
            TokenTree::Group(group) => note_functions(group.stream(), names),
            _ => {}
        }
        after_fn = false;
    }
}

fn read_use(record: &crate::import_resolution::UseRecord) -> UseItem {
    let path: Vec<String> = record
        .path
        .split("::")
        .filter(|segment| !segment.is_empty())
        .map(|segment| segment.trim_start_matches("r#").to_string())
        .collect();
    let name = match &record.alias {
        _ if record.is_glob => String::new(),
        Some(alias) => alias.clone(),
        None => path.last().cloned().unwrap_or_default(),
    };
    UseItem {
        absolute: record.path.starts_with("::"),
        path,
        name,
    }
}

pub(crate) fn read_generics(generics: &syn::Generics) -> GenericsItem {
    let mut read = GenericsItem::default();
    for parameter in generics.type_params() {
        let name = parameter.ident.to_string();
        if !parameter.bounds.is_empty() {
            let bounds = read_bounds(&parameter.bounds);
            read.bounds.push((named_type(&name), bounds));
        }
        let default = parameter.default.as_ref().map(|(_, ty)| read_type(ty));
        read.params.push((name, default));
    }
    if let Some(clause) = &generics.where_clause {
        for predicate in &clause.predicates {
            if let syn::WherePredicate::Type(predicate) = predicate {
                let bounds = read_bounds(&predicate.bounds);
                read.bounds.push((read_type(&predicate.bounded_ty), bounds));
            }
        }
    }
    read.params.shrink_to_fit();
    read.bounds.shrink_to_fit();
    read
}

pub(crate) fn named_type(name: &str) -> TypeExpr {
    TypeExpr::Path(PathExpr {
        segments: vec![name.to_string()],
        ..PathExpr::default()
    })
}

fn read_bounds<'b>(bounds: impl IntoIterator<Item = &'b syn::TypeParamBound>) -> Vec<PathExpr> {
    exact(bounds.into_iter().filter_map(|bound| match bound {
        syn::TypeParamBound::Trait(bound) => Some(read_path(None, &bound.path)),
        _ => None,
    }))
}

/// Collects without spare room. A model has very many lists of one element.
fn exact<T>(items: impl Iterator<Item = T>) -> Vec<T> {
    let mut items: Vec<T> = items.collect();
    items.shrink_to_fit();
    items
}

pub(crate) fn read_function(
    signature: &syn::Signature,
    is_public: bool,
    other_platform: bool,
) -> FunctionItem {
    let inputs = signature.inputs.iter().filter_map(|input| match input {
        syn::FnArg::Typed(typed) => Some(read_type(&typed.ty)),
        syn::FnArg::Receiver(_) => None,
    });
    FunctionItem {
        generics: read_generics(&signature.generics),
        has_self: signature.receiver().is_some(),
        inputs: exact(inputs),
        output: read_output(&signature.output),
        is_async: signature.asyncness.is_some(),
        is_public,
        other_platform,
    }
}

fn read_output(output: &syn::ReturnType) -> TypeExpr {
    match output {
        syn::ReturnType::Default => TypeExpr::Tuple(Vec::new()),
        syn::ReturnType::Type(_, ty) => read_type(ty),
    }
}

pub(crate) fn read_type(ty: &syn::Type) -> TypeExpr {
    match ty {
        syn::Type::Path(path) => TypeExpr::Path(read_path(path.qself.as_ref(), &path.path)),
        syn::Type::Reference(reference) => TypeExpr::Ref(Box::new(read_type(&reference.elem))),
        syn::Type::Ptr(pointer) => TypeExpr::Ref(Box::new(read_type(&pointer.elem))),
        syn::Type::Paren(paren) => read_type(&paren.elem),
        syn::Type::Group(group) => read_type(&group.elem),
        syn::Type::Slice(slice) => TypeExpr::Slice(Box::new(read_type(&slice.elem))),
        syn::Type::Array(array) => TypeExpr::Slice(Box::new(read_type(&array.elem))),
        syn::Type::Tuple(tuple) => TypeExpr::Tuple(tuple.elems.iter().map(read_type).collect()),
        syn::Type::ImplTrait(traits) => TypeExpr::Traits(read_bounds(&traits.bounds)),
        syn::Type::TraitObject(traits) => TypeExpr::Traits(read_bounds(&traits.bounds)),
        syn::Type::FnPtr(function) => TypeExpr::Fn(
            function
                .inputs
                .iter()
                .map(|input| read_type(&input.ty))
                .collect(),
            Box::new(read_output(&function.output)),
        ),
        _ => TypeExpr::Unknown,
    }
}

pub(crate) fn read_path(qself: Option<&syn::QSelf>, path: &syn::Path) -> PathExpr {
    let mut read = PathExpr {
        qself: qself.map(|qself| Box::new(read_type(&qself.ty))),
        absolute: path.leading_colon.is_some(),
        segments: Vec::with_capacity(path.segments.len()),
        ..PathExpr::default()
    };
    for segment in &path.segments {
        let name = segment.ident.to_string();
        read.segments
            .push(name.strip_prefix("r#").unwrap_or(&name).to_string());
        match &segment.arguments {
            syn::PathArguments::None => {}
            syn::PathArguments::AngleBracketed(arguments) => {
                let args = arguments.args.iter();
                read.args = exact(args.filter_map(|argument| match argument {
                    syn::GenericArgument::Type(ty) => Some(read_type(ty)),
                    _ => None,
                }));
                let args = arguments.args.iter();
                read.bindings = exact(args.filter_map(|argument| match argument {
                    syn::GenericArgument::AssocType(binding) => {
                        Some((binding.ident.to_string(), read_type(&binding.ty)))
                    }
                    _ => None,
                }));
            }
            syn::PathArguments::Parenthesized(arguments) => {
                let inputs = arguments
                    .inputs
                    .iter()
                    .map(|input| read_type(&input.ty))
                    .collect();
                read.args = vec![TypeExpr::Tuple(inputs)];
                read.bindings = vec![("Output".to_string(), read_output(&arguments.output))];
            }
        }
    }
    read
}
