//! Code that runs outside of functions.
//!
//! The initializer of a `static` or a `const`, the length of an array, the
//! discriminant of an `enum` and what an item macro is given
//! (`fuzz_target!(|data| ..)`) call functions as a body does. Such an item gets
//! a record of its own, which is the caller of those calls. Nothing calls the
//! record itself, and its node says when the code runs (see [`Runs`]).
//!
//! The items inside of a function stay with the function.

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::{ToTokens, quote};
use syn::parse::{Parse, ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{Expr, Token};

use super::*;
use crate::ir::Runs;

/// The macros that make a lazy value of each `static` they are given.
const LAZY_MACROS: &[&str] = &["thread_local", "lazy_static"];

/// The types whose `new` keeps a function for the first use.
const LAZY_TYPES: &[&str] = &["Lazy", "LazyLock", "LazyCell"];

/// The macro whose closure gets the input of the fuzzer.
const FUZZ_TARGET: &str = "libfuzzer_sys::fuzz_target";

/// An item whose code runs outside of functions.
pub(crate) struct ItemCode {
    /// The declaration that the report has of the item anyway. The other items
    /// get one when they have code.
    pub(crate) declared: Option<Declaration>,
    pub(crate) name: String,
    pub(crate) kind: &'static str,
    pub(crate) qualified_name: String,
    pub(crate) span: Span,
    pub(crate) runs: Runs,
}

impl SourceCollector {
    pub(crate) fn is_workspace_file(&self) -> bool {
        self.expansion_scope == macro_expand::ExpansionScope::Workspace
    }

    /// Whether the walk is in a function or a closure.
    pub(crate) fn is_in_function(&self) -> bool {
        self.current_function
            .as_ref()
            .is_some_and(|frame| frame.runs.is_none())
    }

    /// The qualified name of an associated item of the enclosing `impl` or
    /// trait.
    fn associated_name(&self, name: &str) -> String {
        match &self.associated_prefix {
            Some(prefix) => format!("{prefix}::{name}"),
            None => self.module_qualified(name),
        }
    }

    /// Walks the code of an item with a record of the item as the caller.
    pub(crate) fn in_item_code(&mut self, item: ItemCode, visit: impl FnOnce(&mut Self)) {
        if !self.is_workspace_file() || self.is_in_function() {
            return visit(self);
        }
        let first_usage = self.usages.len();
        let at = self.declarations.len();
        let is_new = item.declared.is_none();
        let declaration = item.declared.unwrap_or_else(|| {
            let declaration = Declaration {
                // Several items of a module can have one name (`const _`, or
                // two invocations of a macro).
                id: stable_id(
                    "decl",
                    &[
                        &self.file_ctx.package_path,
                        &item.qualified_name,
                        item.kind,
                        &self.file_ctx.relative_file_path,
                        &self.evidence_span_key(item.span),
                    ],
                ),
                name: item.name,
                canonical_name: rusi_schema::canonical_name(&item.qualified_name),
                qualified_name: item.qualified_name,
                kind: item.kind.to_string(),
                package_path: self.file_ctx.package_path.clone(),
                file_path: self.file_ctx.relative_file_path.clone(),
                position: self.evidence_position(item.span),
                cfg_gate: self.current_cfg_gate(),
                expanded_from: self.current_expanded_from(),
                ..Declaration::default()
            };
            self.declarations.push(declaration.clone());
            declaration
        });
        let frame = FunctionFrame {
            runs: Some(item.runs),
            ..FunctionFrame::new(&declaration.id, self.collect_bodies)
        };
        let previous = self.current_function.replace(frame);
        visit(self);
        let finished = std::mem::replace(&mut self.current_function, previous);
        let Some(mut finished) = finished else {
            return;
        };
        let has_usage = self.usages[first_usage..]
            .iter()
            .any(|usage| usage.enclosing_declaration.as_deref() == Some(&*declaration.id));
        // The names in the types of a `struct` are lengths, never functions.
        let has_values =
            is_new && !(finished.values.is_empty() && finished.expanded_values.is_empty());
        if finished.direct_calls.is_empty() && !has_values && !has_usage {
            if is_new {
                self.declarations.remove(at);
            }
            return;
        }
        // What an initializer stores is kept with the statics (see
        // `StaticInitializer`), and a constant has no flow.
        if item.runs != Runs::ByMacro {
            finished.operations.clear();
            finished.loop_regions.clear();
        }
        finished.apply_bound_closures();
        self.stamp_expansion(&mut finished);
        let record = self.record(declaration, finished);
        self.functions.push(record);
    }

    /// Walks an item with the code it has outside of functions.
    pub(crate) fn visit_item_code(&mut self, node: &syn::Item, declared: Option<Declaration>) {
        let (name, kind, runs) = match node {
            syn::Item::Static(item) => (&item.ident, "static", self.static_runs(&item.expr)),
            syn::Item::Const(item) => (&item.ident, "const", self.constant_runs()),
            syn::Item::Struct(item) => (&item.ident, "struct", Runs::CompileTime),
            syn::Item::Enum(item) => (&item.ident, "enum", Runs::CompileTime),
            syn::Item::Union(item) => (&item.ident, "union", Runs::CompileTime),
            syn::Item::Trait(item) => (&item.ident, "trait", Runs::CompileTime),
            // `type` as a kind is a type of its own for the resolver.
            syn::Item::Type(item) => (&item.ident, "type-alias", Runs::CompileTime),
            _ => return syn::visit::visit_item(self, node),
        };
        let item = ItemCode {
            declared,
            name: name.to_string(),
            kind,
            qualified_name: self.module_qualified(&name.to_string()),
            span: name.span(),
            runs,
        };
        self.in_item_code(item, |collector| syn::visit::visit_item(collector, node));
    }

    /// Walks the value of an associated constant.
    pub(crate) fn visit_associated_constant(
        &mut self,
        name: &proc_macro2::Ident,
        attrs: &[syn::Attribute],
        visit: impl FnOnce(&mut Self),
    ) {
        if self.is_workspace_file() && !self.evaluator.is_enabled(&CfgExpr::from_attrs(attrs)) {
            return;
        }
        let item = ItemCode {
            declared: None,
            name: name.to_string(),
            kind: "const",
            qualified_name: self.associated_name(&name.to_string()),
            span: name.span(),
            runs: self.constant_runs(),
        };
        self.in_item_code(item, visit);
    }

    /// Walks an invocation in the place of an item. One of a macro of the
    /// workspace has the code only of what is no item in its expansion.
    pub(crate) fn visit_macro_item(&mut self, mac: &syn::Macro) {
        let name = mac.path.segments.last();
        let name = name.map(|last| format!("{}!", last.ident));
        let name = name.unwrap_or_default();
        let item = ItemCode {
            declared: None,
            kind: "macro-item",
            qualified_name: self.module_qualified(&name),
            name,
            span: mac.path.span(),
            runs: Runs::ByMacro,
        };
        self.in_item_code(item, |collector| collector.visit_macro_body(mac));
    }

    /// Collects the body that a trait provides for a method.
    pub(crate) fn collect_provided_method(
        &mut self,
        node: &syn::TraitItemFn,
        block: &syn::Block,
        gate: Option<String>,
    ) {
        let has_gate = gate.is_some();
        self.cfg_gates.extend(gate);
        let sig = &node.sig;
        let name = sig.ident.to_string();
        let qualified_name = self.associated_name(&name);
        let of_trait = self
            .associated_prefix
            .as_deref()
            .map(|prefix| last_segment(prefix).to_string());
        let kind = if matches!(sig.safety, syn::Safety::Unsafe(_)) {
            "unsafe-method"
        } else {
            "method"
        };
        let declaration = self.push_named_declaration(
            &name,
            kind,
            signature_text(sig),
            of_trait.clone(),
            sig.ident.span(),
            qualified_name,
        );
        let param_types = function_parameter_types(sig);
        let params = function_parameters(sig);
        let frame = FunctionFrame {
            operations: parameter_pattern_bindings(signature_patterns(sig)),
            receiver_type: of_trait.clone(),
            param_type_texts: params.iter().cloned().zip(param_types.clone()).collect(),
            ..FunctionFrame::new(&declaration.id, self.collect_bodies)
        };
        let previous = self.current_function.replace(frame);
        self.visit_constants_of_types(|found| found.visit_signature(sig));
        self.prescan_expression_macros(block);
        self.visit_block(block);
        let finished = std::mem::replace(&mut self.current_function, previous);
        if let Some(mut finished) = finished {
            finished
                .operations
                .extend(block_tail_expr(block).map(Operation::Return));
            finished.apply_bound_closures();
            let writes = finished.global_writes.iter();
            self.global_writes
                .extend(writes.map(|name| (declaration.id.clone(), name.clone())));
            self.stamp_expansion(&mut finished);
            self.functions.push(FunctionRecord {
                params,
                param_types,
                generic_params: sig_generic_params(&sig.generics),
                generic_bounds: generic_bound_texts(&sig.generics),
                param_source_categories: infer_param_source_categories_with_attrs(sig, &node.attrs),
                return_type: function_return_type(sig),
                receiver_type: of_trait,
                is_provided: true,
                ..self.record(declaration, finished)
            });
        }
        if has_gate {
            self.cfg_gates.pop();
        }
    }

    /// The record of what a frame collected, without a signature.
    fn record(&self, declaration: Declaration, frame: FunctionFrame) -> FunctionRecord {
        FunctionRecord {
            declaration,
            package_path: self.file_ctx.package_path.clone(),
            file_path: self.file_ctx.relative_file_path.clone(),
            params: Vec::new(),
            param_types: Vec::new(),
            generic_params: Vec::new(),
            generic_bounds: Vec::new(),
            param_source_categories: BTreeMap::new(),
            return_type: String::new(),
            operations: frame.operations,
            direct_calls: frame.direct_calls,
            receiver_type: None,
            loop_regions: frame.loop_regions,
            channel_pairs: frame.channel_pairs,
            declared_types: frame.declared_types,
            declared_type_texts: frame.declared_type_texts,
            declared_element_types: frame.declared_element_types,
            loop_iterables: frame.loop_iterables,
            closure_element: None,
            implemented_trait: None,
            has_body: self.collect_bodies,
            runs: frame.runs,
            is_provided: false,
            values: frame.values,
            expanded_values: frame.expanded_values,
            expanded_from: self.current_expanded_from(),
        }
    }

    /// Walks the array lengths and the constant arguments in types.
    pub(crate) fn visit_constants_of_types(&mut self, find: impl FnOnce(&mut TypeConstants)) {
        if !self.is_workspace_file() {
            return;
        }
        let mut found = TypeConstants::default();
        find(&mut found);
        for expr in &found.0 {
            syn::visit::visit_expr(self, expr);
        }
    }

    /// Walks the constants in the header of an `impl` block.
    pub(crate) fn visit_impl_header(&mut self, node: &syn::ItemImpl, name: &str) {
        let mut found = TypeConstants::default();
        found.visit_generics(&node.generics);
        if let Some((path, _)) = &node.trait_ {
            found.visit_path(path);
        }
        found.visit_type(&node.self_ty);
        if found.0.is_empty() {
            return;
        }
        let item = ItemCode {
            declared: None,
            name: name.to_string(),
            kind: "impl",
            qualified_name: self.module_qualified(name),
            span: node.self_ty.span(),
            runs: Runs::CompileTime,
        };
        if self.is_workspace_file() {
            self.in_item_code(item, |collector| {
                for expr in &found.0 {
                    syn::visit::visit_expr(collector, expr);
                }
            });
        }
    }

    fn constant_runs(&self) -> Runs {
        match self.given_to {
            Some(_) => Runs::ByMacro,
            None => Runs::CompileTime,
        }
    }

    fn static_runs(&self, value: &Expr) -> Runs {
        match (&self.given_to, value) {
            // `thread_local! { static A: T = const { .. }; }`
            (Some(_), Expr::Const(_)) => Runs::CompileTime,
            (Some(name), _) if LAZY_MACROS.contains(&&**name) => Runs::FirstUse,
            (Some(_), _) => Runs::ByMacro,
            (None, Expr::Call(call)) if is_lazy_constructor(&call.func) => Runs::FirstUse,
            (None, _) => Runs::CompileTime,
        }
    }

    /// Walks an argument of a macro. The closure of `fuzz_target!` gets what
    /// the fuzzer makes up, so its parameter is a source.
    pub(crate) fn visit_macro_argument(&mut self, argument: &Expr, resolved: Option<&str>) {
        match argument {
            Expr::Closure(closure) if resolved == Some(FUZZ_TARGET) && self.is_workspace_file() => {
                self.collect_inline_closure(closure, Some("fuzz-input"));
            }
            _ => syn::visit::visit_expr(self, argument),
        }
    }
}

/// Whether a path is the `new` of a type that calls its argument on first use.
fn is_lazy_constructor(function: &Expr) -> bool {
    let Expr::Path(path) = function else {
        return false;
    };
    let mut names = path.path.segments.iter().rev().map(|part| &part.ident);
    names.next().is_some_and(|name| name == "new")
        && names
            .next()
            .is_some_and(|name| LAZY_TYPES.iter().any(|lazy| name == lazy))
}

/// The expressions in types that may call something.
#[derive(Default)]
pub(crate) struct TypeConstants(Vec<Expr>);

impl<'ast> Visit<'ast> for TypeConstants {
    fn visit_expr(&mut self, node: &'ast Expr) {
        if !matches!(node, Expr::Lit(_) | Expr::Path(_)) {
            self.0.push(node.clone());
        }
    }

    // An attribute is no part of a type.
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}
}

/// The code that a macro is given, as far as it reads as Rust.
pub(crate) enum MacroCode {
    Arguments(Vec<Expr>),
    Block(syn::Block),
    Items(Vec<syn::Item>),
}

impl MacroCode {
    /// Reads the tokens of an invocation: as arguments (`write!`, `vec!`), as
    /// one expression, as statements (`lazy_static!`, once `static ref` is
    /// written as Rust), as items, and then in the forms that some macros add
    /// to these.
    pub(crate) fn read(tokens: &TokenStream) -> Option<Self> {
        let arguments = Punctuated::<Expr, Token![,]>::parse_terminated;
        if let Ok(arguments) = arguments.parse2(tokens.clone()) {
            return Some(Self::Arguments(arguments.into_iter().collect()));
        }
        // A single expression: `assert!(cond)` with a comma inside a call, and
        // similar.
        if let Ok(expression) = syn::parse2::<Expr>(tokens.clone()) {
            return Some(Self::Arguments(vec![expression]));
        }
        let statements = rewrite_static_ref_tokens(tokens.clone());
        if let Ok(block) = syn::parse2::<syn::Block>(quote! { { #statements } }) {
            return Some(Self::Block(block));
        }
        if let Ok(file) = syn::parse2::<syn::File>(statements) {
            return Some(Self::Items(file.items));
        }
        let arguments = Punctuated::<Labelled, Token![,]>::parse_terminated;
        if let Ok(arguments) = arguments.parse2(tokens.clone()) {
            let arguments = arguments.into_iter().map(|argument| argument.0);
            return Some(Self::Arguments(arguments.collect()));
        }
        let items = plain_items(tokens.clone())?;
        let file = syn::parse2::<syn::File>(items).ok()?;
        Some(Self::Items(file.items))
    }
}

/// An argument with a name: `init: { .. }`.
struct Labelled(Expr);

impl Parse for Labelled {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.peek(syn::Ident) && input.peek2(Token![:]) && !input.peek2(Token![::]) {
            input.parse::<syn::Ident>()?;
            input.parse::<Token![:]>()?;
        }
        input.parse().map(Self)
    }
}

/// Writes the items of `proptest!` and `bitflags!` as Rust, or gives nothing
/// when there are none:
///
/// * `fn holds(a in strategy()) { .. }` binds `a` in the body,
/// * `struct Flags: u32 { const A = 1; }` is an `impl` with constants.
fn plain_items(tokens: TokenStream) -> Option<TokenStream> {
    let mut output: Vec<TokenTree> = Vec::new();
    let mut is_changed = false;
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    let mut at = 0;
    while at < tokens.len() {
        let rest = &tokens[at..];
        if let [
            TokenTree::Ident(keyword),
            name @ TokenTree::Ident(_),
            TokenTree::Group(parameters),
            ..,
        ] = rest
            && keyword == "fn"
            && let Some((parameters, bindings)) = strategies(parameters.stream())
            && let Some(offset) = rest.iter().position(is_braced)
            && let TokenTree::Group(body) = &rest[offset]
        {
            let body = body.stream();
            output.extend([rest[0].clone(), name.clone()]);
            output.extend(quote! { (#parameters) });
            output.extend_from_slice(&rest[3..offset]);
            output.extend(quote! { { #bindings #body } });
            is_changed = true;
            at += offset + 1;
        } else if let [
            TokenTree::Ident(keyword),
            name @ TokenTree::Ident(_),
            TokenTree::Punct(colon),
            ..,
        ] = rest
            && keyword == "struct"
            && colon.as_char() == ':'
            && let Some(offset) = rest.iter().position(is_braced)
            && let TokenTree::Group(body) = &rest[offset]
        {
            let of: TokenStream = rest[3..offset].iter().cloned().collect();
            let constants = typed_constants(body.stream(), &of);
            // An `impl` block has no visibility.
            if matches!(output.last(), Some(TokenTree::Group(group))
                if group.delimiter() == Delimiter::Parenthesis)
            {
                output.pop();
            }
            if matches!(output.last(), Some(TokenTree::Ident(last)) if last == "pub") {
                output.pop();
            }
            output.extend(quote! { impl #name { #constants } });
            is_changed = true;
            at += offset + 1;
        } else {
            output.push(rest[0].clone());
            at += 1;
        }
    }
    is_changed.then(|| output.into_iter().collect())
}

fn is_braced(token: &TokenTree) -> bool {
    matches!(token, TokenTree::Group(group) if group.delimiter() == Delimiter::Brace)
}

/// Parts the parameters of a property into those of Rust, and those that get
/// their values from a strategy, as `let` statements.
fn strategies(parameters: TokenStream) -> Option<(TokenStream, TokenStream)> {
    let tokens: Vec<TokenTree> = parameters.into_iter().collect();
    let is_in = |token: &TokenTree| matches!(token, TokenTree::Ident(word) if word == "in");
    if !tokens.iter().any(is_in) {
        return None;
    }
    let is_comma =
        |token: &TokenTree| matches!(token, TokenTree::Punct(mark) if mark.as_char() == ',');
    let (mut plain, mut bindings) = (TokenStream::new(), TokenStream::new());
    for parameter in tokens.split(is_comma).filter(|part| !part.is_empty()) {
        let tokens = |part: &[TokenTree]| part.iter().cloned().collect::<TokenStream>();
        match parameter.iter().position(is_in) {
            Some(at) => {
                let (pattern, strategy) = (tokens(&parameter[..at]), tokens(&parameter[at + 1..]));
                bindings.extend(quote! { let #pattern = #strategy; });
            }
            None => {
                let parameter = tokens(parameter);
                plain.extend(quote! { #parameter, });
            }
        }
    }
    Some((plain, bindings))
}

/// Gives each `const NAME = ..` its type.
fn typed_constants(body: TokenStream, of: &TokenStream) -> TokenStream {
    let mut output = TokenStream::new();
    let mut before: [bool; 2] = [false; 2];
    for token in body {
        let is_equals = matches!(&token, TokenTree::Punct(mark) if mark.as_char() == '=');
        if is_equals && before[0] {
            output.extend(quote! { : #of });
        }
        before = [
            before[1] && matches!(token, TokenTree::Ident(_)),
            matches!(&token, TokenTree::Ident(word) if word == "const"),
        ];
        token.to_tokens(&mut output);
    }
    output
}
