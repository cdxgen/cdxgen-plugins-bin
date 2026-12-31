use super::*;

/// Extract `(tx_name, rx_name)` from a 2-element tuple pattern, when both
/// elements are simple identifiers (the `let (tx, rx) = ...` shape). Used
/// by the channel-pair discovery in P4.2.
pub(crate) fn channel_pair_names(pat: &syn::PatTuple) -> Option<(String, String)> {
    let mut elems = pat.elems.iter();
    let tx = match elems.next()? {
        Pat::Ident(ident) => ident.ident.to_string(),
        _ => return None,
    };
    let rx = match elems.next()? {
        Pat::Ident(ident) => ident.ident.to_string(),
        _ => return None,
    };
    if elems.next().is_some() {
        return None;
    }
    Some((tx, rx))
}

/// True when the local initializer looks like a channel construction:
/// `channel()`, `mpsc::channel()`, `unbounded()`, `sync_channel(...)`, etc.
/// Conservative — only matches the bare-call shape whose callee last
/// segment is one of the recognized constructor names.
pub(crate) fn channel_construction(init: &syn::LocalInit) -> bool {
    let expr = &init.expr;
    let callee = match expr.as_ref() {
        Expr::Call(ExprCall { func, .. }) => callee_text_from_expr(func),
        _ => return false,
    };
    let last = last_segment(&callee);
    matches!(
        last,
        "channel" | "sync_channel" | "unbounded_channel" | "unbounded" | "bounded"
    )
}

pub(crate) fn signature_text(sig: &Signature) -> String {
    let mut text = sig.to_token_stream().to_string();
    if let ReturnType::Default = sig.output {
        text = text.replace(" ->", "");
    }
    text
}

/// The key [`SourceCollector::local_type_names`] stores a type under.
pub(crate) fn module_item_key(module_path: &[String], name: &str) -> String {
    let mut key = module_path.join("::");
    key.push_str("::");
    key.push_str(name);
    key
}

/// A `use` path or a written type path made absolute: `crate::` becomes
/// the crate's own name, `self::` the module the path is written in, and
/// each leading `super::` one module up. Any other path is returned as is,
/// since it already starts at a crate.
pub(crate) fn absolute_item_path(path: &str, module_path: &[String], crate_path: &str) -> String {
    let path = path.strip_prefix("::").unwrap_or(path);
    if let Some(rest) = path.strip_prefix("crate::") {
        return format!("{crate_path}::{rest}");
    }
    let mut base: Vec<&str> = module_path.iter().map(String::as_str).collect();
    let mut rest = path;
    let mut relative = false;
    if let Some(after) = rest.strip_prefix("self::") {
        rest = after;
        relative = true;
    }
    while let Some(after) = rest.strip_prefix("super::") {
        base.pop();
        rest = after;
        relative = true;
    }
    if !relative {
        return path.to_string();
    }
    let mut segments = vec![crate_path];
    segments.extend(base);
    segments.push(rest);
    segments.join("::")
}

pub(crate) fn qualify_name(file_ctx: &FileContext, receiver: Option<&str>, name: &str) -> String {
    let mut segments = vec![file_ctx.crate_path.clone()];
    segments.extend(file_ctx.module_path.clone());
    if let Some(receiver) = receiver {
        segments.push(receiver.to_string());
    }
    segments.push(name.to_string());
    segments.join("::")
}

pub(crate) fn position_from_span(file_path: &str, span: Span) -> Position {
    let start = span.start();
    Position {
        filename: file_path.to_string(),
        line: start.line,
        column: start.column + 1,
    }
}

/// The local a chain of pointer-preserving calls starts from, looking through
/// borrows, dereferences and parentheses: `p`, `&mut p`, `(*p).add(1)` and
/// `p.add(1).add(2)` read as `p`. Any other expression has no single local
/// whose type it shares.
pub(crate) fn pointer_chain_root(expr: &Expr) -> Option<String> {
    const POINTER_PRESERVING: &[&str] = &[
        "add",
        "sub",
        "offset",
        "wrapping_add",
        "wrapping_sub",
        "wrapping_offset",
        "byte_add",
        "byte_sub",
        "byte_offset",
        "cast_mut",
        "cast_const",
    ];
    match expr {
        Expr::Path(ExprPath {
            qself: None, path, ..
        }) => path.get_ident().map(ToString::to_string),
        Expr::Reference(inner) => pointer_chain_root(&inner.expr),
        Expr::Paren(inner) => pointer_chain_root(&inner.expr),
        Expr::Unary(inner) if matches!(inner.op, syn::UnOp::Deref(_)) => {
            pointer_chain_root(&inner.expr)
        }
        Expr::MethodCall(call)
            if POINTER_PRESERVING.contains(&call.method.to_string().as_str()) =>
        {
            pointer_chain_root(&call.receiver)
        }
        _ => None,
    }
}

pub(crate) fn span_key(span: Span) -> String {
    let start = span.start();
    format!("{}:{}", start.line, start.column + 1)
}

/// Finds the macro invocations in expression position inside a body, and those
/// in the comma-separated arguments of a standard-library macro such as
/// `format!`, which the walk reads as expressions too.
#[derive(Default)]
pub(crate) struct MacroFinder {
    pub(crate) found: Vec<syn::Macro>,
    pub(crate) depth: usize,
}

impl<'ast> Visit<'ast> for MacroFinder {
    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        self.found.push(node.mac.clone());
        let path = path_to_string(&node.mac.path);
        let is_std = path
            .strip_prefix("std::")
            .or_else(|| path.strip_prefix("core::"))
            .unwrap_or(&path);
        if self.depth < 8
            && macro_expand::is_std_macro(is_std)
            && let Ok(arguments) =
                Punctuated::<Expr, Token![,]>::parse_terminated.parse2(node.mac.tokens.clone())
        {
            self.depth += 1;
            for argument in &arguments {
                self.visit_expr(argument);
            }
            self.depth -= 1;
        }
    }

    fn visit_item(&mut self, _: &'ast Item) {}
}

thread_local! {
    /// The value of an expression-position workspace macro invocation, as the
    /// simplified expression its expansion parses to, keyed by
    /// [`expansion_value_key`]. `simple_expr` runs on the enclosing statement
    /// before the collector walks the invocation, so the collector expands
    /// such invocations ahead of the statement and leaves their values here.
    pub(crate) static EXPANDED_VALUES: std::cell::RefCell<HashMap<(usize, usize, usize, u64), SimpleExpr>> =
        std::cell::RefCell::new(HashMap::with_hasher(Default::default()));
    /// The sequence number of the expansion being visited, zero for
    /// hand-written code. Part of the key, because tokens of two expansions
    /// can share a transcriber position.
    pub(crate) static EXPANSION_SEQUENCE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Identifies one macro invocation within one file: the expansion it sits in,
/// its start, and a hash of its tokens, since the copies of one template item
/// that a repetition produces share a start.
pub(crate) fn expansion_value_key(mac: &syn::Macro, sequence: usize) -> (usize, usize, usize, u64) {
    use std::hash::{Hash, Hasher};
    let start = mac.path.span().start();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    mac.tokens.to_string().hash(&mut hasher);
    (sequence, start.line, start.column, hasher.finish())
}

pub(crate) fn expanded_value(mac: &syn::Macro) -> Option<SimpleExpr> {
    let key = expansion_value_key(mac, EXPANSION_SEQUENCE.with(std::cell::Cell::get));
    EXPANDED_VALUES.with(|values| values.borrow().get(&key).cloned())
}

/// How many calls inside each other a record of a call shows. Each call of a
/// chain has a record with all the calls before it, so without a limit the
/// records of a long chain grow with the square of its length.
const MAX_NESTED_CALLS: usize = 256;

/// The expression below `expr` that is written first, such as the receiver of a
/// method call.
fn first_operand(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::MethodCall(call) => Some(&call.receiver),
        Expr::Call(call) => Some(&call.func),
        Expr::Field(field) => Some(&field.base),
        Expr::Try(inner) => Some(&inner.expr),
        Expr::Await(inner) => Some(&inner.base),
        Expr::Index(index) => Some(&index.expr),
        _ => None,
    }
}

/// Where a call starts, from its attributes and the expression it is written
/// after. `Spanned::span` writes out the whole call to find that.
pub(crate) fn start_of_call(attributes: &[syn::Attribute], mut first: &Expr) -> Span {
    if let Some(attribute) = attributes.first() {
        return attribute.span();
    }
    loop {
        let attributes = match first {
            Expr::MethodCall(call) => &call.attrs,
            Expr::Call(call) => &call.attrs,
            Expr::Field(field) => &field.attrs,
            Expr::Try(inner) => &inner.attrs,
            Expr::Await(inner) => &inner.attrs,
            Expr::Index(index) => &index.attrs,
            _ => return first.span(),
        };
        if let Some(attribute) = attributes.first() {
            return attribute.span();
        }
        match first_operand(first) {
            Some(operand) => first = operand,
            None => return first.span(),
        }
    }
}

/// The text of the receiver of a method call. Of a very long chain of calls it
/// has the first [`MAX_NESTED_CALLS`] only.
pub(crate) fn receiver_text(receiver: &Expr) -> String {
    let calls = |expr: &Expr| {
        std::iter::successors(Some(expr), |expr| first_operand(expr))
            .filter(|expr| matches!(expr, Expr::MethodCall(_)))
            .count()
    };
    let mut shown = receiver;
    let mut extra = calls(receiver).saturating_sub(MAX_NESTED_CALLS);
    while extra > 0
        && let Some(first) = first_operand(shown)
    {
        extra -= usize::from(matches!(shown, Expr::MethodCall(_)));
        shown = first;
    }
    shown.to_token_stream().to_string()
}

thread_local! {
    /// How many calls are around the expression that is being lowered.
    static CALLS_AROUND: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The value of an expression, for the data flow analysis. What is inside more
/// than [`MAX_NESTED_CALLS`] calls is unknown.
pub(crate) fn simple_expr(expr: &Expr) -> SimpleExpr {
    if !matches!(expr, Expr::Call(_) | Expr::MethodCall(_)) {
        return lowered(expr);
    }
    let around = CALLS_AROUND.get();
    if around >= MAX_NESTED_CALLS {
        return SimpleExpr::Unknown;
    }
    CALLS_AROUND.set(around + 1);
    let value = lowered(expr);
    CALLS_AROUND.set(around);
    value
}

fn lowered(expr: &Expr) -> SimpleExpr {
    match expr {
        Expr::Path(ExprPath { path, .. }) => SimpleExpr::Var(path_to_string(path)),
        Expr::Call(ExprCall { func, args, .. }) => {
            let span = func.span();
            let start = span.start();
            SimpleExpr::Call {
                callee: callee_text_from_expr(func),
                args: args.iter().map(simple_expr).collect(),
                position: Position {
                    filename: String::new(),
                    line: start.line,
                    column: start.column + 1,
                },
            }
        }
        Expr::MethodCall(ExprMethodCall {
            receiver,
            method,
            args,
            ..
        }) => {
            let span = method.span();
            let start = span.start();
            let callee_name = method_call_callee(receiver, &method.to_string());
            // A combinator whose result can be its closure's return value
            // (`opt.unwrap_or_else(|| env::var(..))`) reads that value
            // through the closure's tail expression; any other closure
            // argument is opaque here and analyzed as its own record.
            let closure_value = CLOSURE_VALUE_METHODS.contains(&method.to_string().as_str());
            let all_args = args
                .iter()
                .map(|arg| match arg {
                    Expr::Closure(closure) if closure_value => closure_value_expr(closure),
                    other => simple_expr(other),
                })
                .collect::<Vec<_>>();
            SimpleExpr::MethodCall {
                receiver: Box::new(simple_expr(receiver)),
                method: callee_name.clone(),
                args: all_args,
                position: Position {
                    filename: String::new(),
                    line: start.line,
                    column: start.column + 1,
                },
            }
        }
        Expr::Reference(ExprReference {
            expr, mutability, ..
        }) => SimpleExpr::Reference {
            expr: Box::new(simple_expr(expr)),
            mutable: mutability.is_some(),
        },
        Expr::Paren(ExprParen { expr, .. }) => simple_expr(expr),
        Expr::Field(ExprField { base, member, .. }) => SimpleExpr::Field {
            base: Box::new(simple_expr(base)),
            field: member_from_expr(member),
        },
        Expr::Return(ExprReturn {
            expr: Some(expr), ..
        }) => simple_expr(expr),
        Expr::Block(ExprBlock { block, .. }) => block
            .stmts
            .last()
            .map(stmt_tail_expr)
            .unwrap_or(SimpleExpr::Unknown),
        Expr::Tuple(ExprTuple { elems, .. }) if elems.len() == 1 => simple_expr(&elems[0]),
        Expr::Tuple(ExprTuple { elems, .. }) => {
            SimpleExpr::Compose(elems.iter().map(simple_expr).collect())
        }
        // An array literal holds its elements the way `vec![..]` does:
        // `[a, b].join("-")` and `.args(["-c", &t])` read them back out.
        Expr::Array(syn::ExprArray { elems, .. }) if elems.len() == 1 => simple_expr(&elems[0]),
        Expr::Array(syn::ExprArray { elems, .. }) => {
            SimpleExpr::Compose(elems.iter().map(simple_expr).collect())
        }
        Expr::Repeat(syn::ExprRepeat { expr, .. }) => simple_expr(expr),
        // `if let PAT = value` / `while let PAT = value`: the condition's data
        // is the scrutinee's, and the bindings are recorded by the visitor.
        Expr::Let(syn::ExprLet { expr, .. }) => simple_expr(expr),
        Expr::Await(syn::ExprAwait { base, .. }) => simple_expr(base),
        Expr::Macro(expr_macro) => expanded_value(&expr_macro.mac)
            .or_else(|| parse_macro_like_call(expr_macro))
            .unwrap_or(SimpleExpr::Unknown),
        Expr::Lit(lit) => SimpleExpr::Literal {
            text: match &lit.lit {
                Lit::Str(lit_str) => lit_str.value(),
                _ => String::new(),
            },
        },
        Expr::If(syn::ExprIf {
            cond,
            then_branch,
            else_branch,
            ..
        }) => {
            let mut items = vec![
                simple_expr(cond),
                then_branch
                    .stmts
                    .last()
                    .map(stmt_tail_expr)
                    .unwrap_or(SimpleExpr::Unknown),
            ];
            if let Some((_, else_expr)) = else_branch {
                items.push(simple_expr(else_expr));
            }
            SimpleExpr::Compose(items)
        }
        Expr::Match(syn::ExprMatch { expr, arms, .. }) => {
            let mut items = vec![simple_expr(expr)];
            items.extend(arms.iter().map(|arm| simple_expr(&arm.body)));
            SimpleExpr::Compose(items)
        }
        Expr::Try(syn::ExprTry { expr, .. }) => simple_expr(expr),
        Expr::Binary(syn::ExprBinary { left, right, .. }) => {
            SimpleExpr::Compose(vec![simple_expr(left), simple_expr(right)])
        }
        Expr::Cast(syn::ExprCast { expr, .. }) => simple_expr(expr),
        Expr::Index(syn::ExprIndex { expr, .. }) => simple_expr(expr),
        Expr::Unary(syn::ExprUnary {
            op: syn::UnOp::Deref(_),
            expr,
            ..
        }) => simple_expr(expr),
        Expr::Unary(syn::ExprUnary { expr, .. }) => simple_expr(expr),
        Expr::Assign(syn::ExprAssign { left, right, .. }) => {
            if let Expr::Field(field_expr) = &**left
                && let Some(_base) = extract_path_name(&field_expr.base)
            {
                let _result = simple_expr(right);
                SimpleExpr::Compose(vec![
                    SimpleExpr::Field {
                        base: Box::new(simple_expr(&field_expr.base)),
                        field: member_from_expr(&field_expr.member),
                    },
                    simple_expr(right),
                ])
            } else {
                SimpleExpr::Compose(vec![simple_expr(left), simple_expr(right)])
            }
        }
        Expr::Group(syn::ExprGroup { expr, .. }) => simple_expr(expr),
        Expr::Struct(syn::ExprStruct { fields, .. }) => {
            let items: Vec<SimpleExpr> = fields
                .iter()
                .map(|field| simple_expr(&field.expr))
                .collect();
            if items.len() == 1 {
                items.into_iter().next().unwrap_or(SimpleExpr::Unknown)
            } else {
                SimpleExpr::Compose(items)
            }
        }
        _ => SimpleExpr::Unknown,
    }
}

pub(crate) fn stmt_tail_expr(stmt: &Stmt) -> SimpleExpr {
    match stmt {
        Stmt::Expr(expr, _) => simple_expr(expr),
        _ => SimpleExpr::Unknown,
    }
}

pub(crate) fn block_tail_expr(block: &syn::Block) -> Option<SimpleExpr> {
    match block.stmts.last() {
        Some(Stmt::Expr(expr, _)) if !matches!(expr, Expr::Return(_)) => Some(simple_expr(expr)),
        _ => None,
    }
}

pub(crate) fn callee_text_from_expr(expr: &Expr) -> String {
    match expr {
        Expr::Path(ExprPath { path, .. }) => path_to_string(path),
        other => other.to_token_stream().to_string(),
    }
}

/// The parts of a fully qualified call expression, as written:
/// `<T as Trait<A>>::m(..)` carries a self type (`T`) and a trait with its
/// arguments, and `Trait::<A>::m(..)` a trait whose first segment carries a
/// turbofish. Everything else is `None`.
pub(crate) fn qualified_trait_call_parts(func: &Expr) -> Option<QualifiedTraitCall> {
    let Expr::Path(ExprPath { qself, path, .. }) = func else {
        return None;
    };
    let segment_text = |segment: &syn::PathSegment| {
        let arguments = match &segment.arguments {
            syn::PathArguments::None => String::new(),
            other => compact_type_text(&other.to_token_stream().to_string()),
        };
        format!("{}{}", segment.ident, arguments)
    };
    if let Some(qself) = qself {
        let position = qself.position.min(path.segments.len());
        let trait_with_args = path
            .segments
            .iter()
            .take(position)
            .map(segment_text)
            .collect::<Vec<_>>()
            .join("::");
        let method = path
            .segments
            .iter()
            .skip(position)
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        if trait_with_args.is_empty() || method.is_empty() {
            return None;
        }
        return Some(QualifiedTraitCall {
            self_type: Some(compact_type_text(&qself.ty.to_token_stream().to_string())),
            trait_with_args,
            method,
        });
    }
    // `Trait::<A>::m(..)`: the first segment carries a turbofish, and at
    // least one further segment names the method.
    let mut segments = path.segments.iter();
    let first = segments.next()?;
    let syn::PathArguments::AngleBracketed(_) = &first.arguments else {
        return None;
    };
    segments.next()?;
    let method = path
        .segments
        .iter()
        .skip(1)
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    Some(QualifiedTraitCall {
        self_type: None,
        trait_with_args: segment_text(first),
        method,
    })
}

pub(crate) fn path_to_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

/// Type text with the spaces a token stream puts between tokens removed,
/// except a space between two words (`&'a str`, `dyn Trait`), which is
/// part of the type.
pub(crate) fn compact_type_text(text: &str) -> String {
    let is_word = |ch: char| ch.is_alphanumeric() || ch == '_';
    let chars: Vec<char> = text.trim().chars().collect();
    let mut out = String::with_capacity(chars.len());
    for (index, &ch) in chars.iter().enumerate() {
        if ch.is_whitespace() {
            let before = out.chars().last();
            let after = chars[index + 1..].iter().find(|next| !next.is_whitespace());
            if before.is_some_and(is_word)
                && after.is_some_and(|next| is_word(*next) || *next == '\'')
                && !out.ends_with(' ')
            {
                out.push(' ');
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// A path as written, with each segment's generic arguments kept
/// (`ToJson<ApiCtx>`), whitespace-normalized.
pub(crate) fn path_with_arguments_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| {
            let arguments = match &segment.arguments {
                syn::PathArguments::None => String::new(),
                other => compact_type_text(&other.to_token_stream().to_string()),
            };
            format!("{}{}", segment.ident, arguments)
        })
        .collect::<Vec<_>>()
        .join("::")
}

/// A trait path's generic arguments as written (`ApiCtx` of
/// `ToJson<ApiCtx>`), split on top-level commas. Qualified arguments keep
/// their paths, so both sides of a comparison see the same spelling.
pub(crate) fn trait_argument_texts(trait_text: &str) -> Vec<String> {
    let Some(open) = trait_text.find('<') else {
        return Vec::new();
    };
    let Some(close) = trait_text.rfind('>').filter(|close| *close > open) else {
        return Vec::new();
    };
    let inner = &trait_text[open + 1..close];
    let mut arguments = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, ch) in inner.char_indices() {
        match ch {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if !inner[start..index].trim().is_empty() {
                    arguments.push(compact_type_text(&inner[start..index]));
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    if !inner[start..].trim().is_empty() {
        arguments.push(compact_type_text(&inner[start..]));
    }
    arguments
}

/// The trait bounds a generic parameter list and its `where` clause put on
/// each type parameter, with the traits' generic arguments as written.
pub(crate) fn generic_bound_texts(generics: &syn::Generics) -> Vec<(String, Vec<String>)> {
    let trait_bounds = |bounds: &syn::punctuated::Punctuated<
        syn::TypeParamBound,
        syn::Token![+],
    >| {
        bounds
            .iter()
            .filter_map(|bound| match bound {
                syn::TypeParamBound::Trait(bound) => Some(path_with_arguments_text(&bound.path)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for param in &generics.params {
        if let syn::GenericParam::Type(param) = param {
            let bounds = trait_bounds(&param.bounds);
            if !bounds.is_empty() {
                out.push((param.ident.to_string(), bounds));
            }
        }
    }
    if let Some(where_clause) = &generics.where_clause {
        for predicate in &where_clause.predicates {
            if let syn::WherePredicate::Type(predicate) = predicate
                && let syn::Type::Path(bounded) = &predicate.bounded_ty
                && bounded.qself.is_none()
                && let Some(ident) = bounded.path.get_ident()
            {
                let bounds = trait_bounds(&predicate.bounds);
                if !bounds.is_empty() {
                    out.push((ident.to_string(), bounds));
                }
            }
        }
    }
    out
}

/// A signature's own generic type parameters, by name.
pub(crate) fn sig_generic_params(generics: &syn::Generics) -> Vec<String> {
    generics
        .params
        .iter()
        .filter_map(|param| match param {
            syn::GenericParam::Type(param) => Some(param.ident.to_string()),
            _ => None,
        })
        .collect()
}

pub(crate) fn extract_path_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(ExprPath { path, .. }) => path.get_ident().map(|ident| ident.to_string()),
        Expr::Field(ExprField { base, .. }) => extract_path_name(base),
        _ => None,
    }
}

pub(crate) fn member_from_expr(member: &syn::Member) -> String {
    match member {
        syn::Member::Named(ident) => ident.to_string(),
        syn::Member::Unnamed(index) => format!("field_{}", index.index),
    }
}
