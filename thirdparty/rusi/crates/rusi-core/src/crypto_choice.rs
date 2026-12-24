//! How the algorithm of a crypto record was chosen: the values behind
//! `algorithmArgumentKind` and `algorithmArgumentKey`.
//!
//! [`ChoiceScanner`] reads each function of a file once, in statement order,
//! with the lexical scopes Rust gives its names, and notes what the rules need
//! later: the context of every path to a constant, the values of the arguments
//! of crypto calls, and the paths whose type argument is a generic parameter.
//! It only states what the syntax shows. A `mut` binding, a value that passed
//! through a function it does not know, a name bound by a macro or a `cfg`
//! gated `let`, and a constant of another crate have no known choice, and the
//! record then carries neither field.

use super::crypto_rules::lookup;
use super::*;

/// How a value was chosen, as far as the syntax shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Literal,
    Constant,
    /// Read from the environment variable of this name.
    Configuration(String),
    Parameter,
    Conditional,
    Unknown,
}

impl Value {
    /// The record's two fields. Both are absent when the choice is unknown.
    pub(crate) fn fields(&self) -> (Option<String>, Option<String>) {
        let kind = match self {
            Self::Literal => "literal",
            Self::Constant => "constant",
            Self::Configuration(_) => "configuration",
            Self::Parameter => "parameter",
            Self::Conditional => "conditional",
            Self::Unknown => return (None, None),
        };
        let key = match self {
            Self::Configuration(key) => Some(key.clone()),
            _ => None,
        };
        (Some(kind.to_string()), key)
    }

    /// What a variable bound to this value holds.
    fn bound(self) -> Self {
        match self {
            Self::Literal => Self::Constant,
            other => other,
        }
    }
}

/// One argument of a crypto call.
#[derive(Debug, Clone)]
pub(crate) struct Argument {
    pub(crate) value: Value,
    /// Whether the argument is a name the function does not bind itself, so
    /// that a constant of another file of the crate may still be behind it.
    pub(crate) free_name: bool,
}

/// What the scan of one file found, keyed by the span of a path.
#[derive(Default)]
pub(crate) struct Choices {
    /// Paths to constants in a position that states how they were chosen.
    pub(crate) constants: HashMap<String, Value>,
    /// The arguments of the calls of crypto functions, by the callee's path.
    pub(crate) arguments: HashMap<String, Vec<Argument>>,
    /// Paths whose type argument is a generic parameter in scope.
    pub(crate) generic_parameters: HashSet<String>,
}

#[derive(Debug, Clone)]
struct Binding {
    value: Value,
    /// The text of a string constant, which may name an environment variable.
    text: Option<String>,
    /// Whether an item binds the name, rather than a local of a function.
    item: bool,
}

impl Binding {
    fn of(value: Value) -> Self {
        Self {
            value,
            text: None,
            item: false,
        }
    }
}

/// The names bound at one position. A lookup costs the same however many
/// bindings came before it.
#[derive(Default)]
struct Scopes {
    names: HashMap<String, Vec<(usize, Binding)>>,
    log: Vec<String>,
    /// How deeply the current function is nested in other functions.
    frame: usize,
}

impl Scopes {
    fn bind(&mut self, name: String, binding: Binding) {
        self.log.push(name.clone());
        self.names
            .entry(name)
            .or_default()
            .push((self.frame, binding));
    }

    fn get(&self, name: &str) -> Option<&Binding> {
        let (frame, binding) = self.names.get(name)?.last()?;
        (binding.item || *frame == self.frame).then_some(binding)
    }

    fn leave(&mut self, mark: usize) {
        for name in self.log.drain(mark..) {
            if let Some(bindings) = self.names.get_mut(&name) {
                bindings.pop();
            }
        }
    }
}

/// Macros that read their arguments and never bind or assign a name.
const READING_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "eprint",
    "eprintln",
    "error",
    "format",
    "info",
    "panic",
    "print",
    "println",
    "trace",
    "vec",
    "warn",
    "write",
    "writeln",
];

/// How long a chain of calls may be before its value counts as unknown.
const MAX_CHAIN: usize = 32;

/// Whether an expression is a chain of more than [`MAX_CHAIN`] method calls.
fn long_chain(mut expr: &Expr) -> bool {
    for _ in 0..MAX_CHAIN {
        match unwrapped(expr) {
            Expr::MethodCall(call) => expr = &call.receiver,
            _ => return false,
        }
    }
    true
}

/// Methods that return their receiver's own value, the only ones a parameter
/// may pass through and still be unmodified.
const IDENTITY: &[&str] = &[
    "as_deref", "as_ref", "as_str", "clone", "cloned", "copied", "into",
];

/// Methods that hand their receiver's value on, or the value inside it.
const PASSTHROUGH: &[&str] = &[
    "as_deref",
    "as_ref",
    "as_str",
    "clone",
    "cloned",
    "context",
    "copied",
    "expect",
    "into",
    "into_string",
    "map_err",
    "ok",
    "ok_or",
    "ok_or_else",
    "parse",
    "to_ascii_lowercase",
    "to_ascii_uppercase",
    "to_lowercase",
    "to_owned",
    "to_str",
    "to_string",
    "to_uppercase",
    "trim",
    "unwrap",
    "unwrap_or_default",
    "with_context",
];

pub(crate) struct ChoiceScanner<'a> {
    collector: &'a mut SourceCollector,
    scopes: Scopes,
    generics: Vec<String>,
    pub(crate) choices: Choices,
}

fn unwrapped(expr: &Expr) -> &Expr {
    match expr {
        Expr::Reference(inner) => unwrapped(&inner.expr),
        Expr::Paren(inner) => unwrapped(&inner.expr),
        Expr::Group(inner) => unwrapped(&inner.expr),
        Expr::Try(inner) => unwrapped(&inner.expr),
        other => other,
    }
}

fn single_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(path) if path.qself.is_none() => path.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

/// `Some(x)` and `Ok(x)`, which hand `x` on.
fn wrapped(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::Call(call)
            if call.args.len() == 1
                && single_ident(&call.func).is_some_and(|name| name == "Some" || name == "Ok") =>
        {
            call.args.first()
        }
        _ => None,
    }
}

/// Whether an arm yields no value: it leaves the function or the loop, panics,
/// or is a `None` or an `Err`.
fn yields_nothing(expr: &Expr) -> bool {
    match expr {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Macro(mac) => mac.mac.path.segments.last().is_some_and(|last| {
            ["panic", "unreachable", "todo", "unimplemented", "bail"]
                .contains(&last.ident.to_string().as_str())
        }),
        Expr::Call(call) => single_ident(&call.func).is_some_and(|name| name == "Err"),
        Expr::Path(_) => single_ident(expr).is_some_and(|name| name == "None"),
        Expr::Block(block) => match block.block.stmts.last() {
            Some(syn::Stmt::Expr(tail, _)) => yields_nothing(tail),
            Some(syn::Stmt::Macro(mac)) => yields_nothing(&Expr::Macro(syn::ExprMacro {
                attrs: Vec::new(),
                mac: mac.mac.clone(),
            })),
            _ => false,
        },
        _ => false,
    }
}

/// The value of a block that is one expression.
fn block_value(block: &syn::Block) -> Option<&Expr> {
    match block.stmts.as_slice() {
        [syn::Stmt::Expr(tail, None)] => Some(tail),
        _ => None,
    }
}

fn tail_of(block: &syn::Block) -> Option<&Expr> {
    match block.stmts.last() {
        Some(syn::Stmt::Expr(tail, _)) => Some(tail),
        _ => None,
    }
}

/// The arms of an `if` chain or a `match`, each as its value expression or
/// block, and the expressions that select among them.
enum Arm<'e> {
    /// The pattern and the body of a `match` arm.
    Match(&'e Pat, &'e Expr),
    /// A block of an `if` chain, with the `let` condition that guards it.
    Block(Option<&'e syn::ExprLet>, &'e syn::Block),
}

impl<'e> Arm<'e> {
    fn pattern(&self) -> Option<&'e Pat> {
        match self {
            Self::Match(pattern, _) => Some(pattern),
            Self::Block(condition, _) => condition.map(|condition| &*condition.pat),
        }
    }

    /// The expression the arm yields.
    fn tail(&self) -> Option<&'e Expr> {
        match self {
            Self::Match(_, body) => Some(body),
            Self::Block(_, block) => tail_of(block),
        }
    }
}

fn branches(expr: &Expr) -> Option<(Vec<&Expr>, Vec<Arm<'_>>)> {
    match expr {
        Expr::Match(node) => Some((
            vec![&node.expr],
            node.arms
                .iter()
                .map(|arm| Arm::Match(&arm.pat, &arm.body))
                .collect(),
        )),
        Expr::If(node) => {
            let mut selectors = Vec::new();
            let mut arms = Vec::new();
            let mut next = node;
            loop {
                selectors.push(&*next.cond);
                let condition = match &*next.cond {
                    Expr::Let(condition) => Some(condition),
                    _ => None,
                };
                arms.push(Arm::Block(condition, &next.then_branch));
                match next.else_branch.as_ref().map(|(_, other)| &**other) {
                    Some(Expr::If(inner)) => next = inner,
                    Some(Expr::Block(block)) => {
                        arms.push(Arm::Block(None, &block.block));
                        break;
                    }
                    // Without an `else` the value is `()`.
                    _ => return None,
                }
            }
            Some((selectors, arms))
        }
        _ => None,
    }
}

fn pattern_names(pattern: &Pat, names: &mut Vec<String>) {
    struct Names<'n>(&'n mut Vec<String>);
    impl<'ast> Visit<'ast> for Names<'_> {
        fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
            self.0.push(node.ident.to_string());
            syn::visit::visit_pat_ident(self, node);
        }
    }
    Names(names).visit_pat(pattern);
}

/// Whether a `static` of this type can change after it is initialized.
fn interior_mutable(ty: &syn::Type) -> bool {
    let text = ty.to_token_stream().to_string();
    ["Atomic", "Cell", "Lazy", "Lock", "Mutex", "Once"]
        .iter()
        .any(|marker| text.contains(marker))
}

fn literal_text(expr: &Expr) -> Option<String> {
    match unwrapped(expr) {
        Expr::Lit(ExprLit {
            lit: Lit::Str(text),
            ..
        }) => Some(text.value()),
        _ => None,
    }
}

impl<'a> ChoiceScanner<'a> {
    pub(crate) fn new(collector: &'a mut SourceCollector) -> Self {
        Self {
            collector,
            scopes: Scopes::default(),
            generics: Vec::new(),
            choices: Choices::default(),
        }
    }

    /// The canonical path of a path written here, when a rule names it.
    fn rule_of(
        &mut self,
        path: &syn::Path,
    ) -> Option<(&'static super::crypto_rules::Rule, String)> {
        let full = self.collector.canonical_path(path)?;
        let found = lookup(&full)?;
        Some((found.rule, full.join("::")))
    }

    /// Whether the path names a constant or static the rules know.
    fn rule_constant(&mut self, expr: &Expr) -> bool {
        let Expr::Path(path) = expr else {
            return false;
        };
        if single_ident(expr).is_some_and(|name| self.scopes.get(&name).is_some()) {
            return false;
        }
        self.rule_of(&path.path)
            .is_some_and(|(rule, _)| !rule.allows_members)
    }

    /// The path of the standard library a path written here names.
    fn std_path(&mut self, path: &syn::Path) -> Option<String> {
        let mut segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        let head = segments.first()?.clone();
        if path.leading_colon.is_none() {
            if segments.len() == 1 && self.scopes.get(&head).is_some() {
                return None;
            }
            let module = self.collector.file_ctx.module_path.clone();
            let blocks = self.collector.block_scopes.clone();
            let bindings = self.collector.bindings_at(&module, &blocks);
            if let Some((_, imported)) = bindings.named.iter().rev().find(|(name, _)| *name == head)
            {
                let mut full = imported.clone();
                full.extend(segments.drain(1..));
                segments = full;
            } else if head != "std" || self.collector.declares(&module, &blocks, &head) {
                return None;
            }
        }
        (segments.first().is_some_and(|first| first == "std")).then(|| segments.join("::"))
    }

    /// The name of the environment variable a lookup reads, through the calls
    /// that pass its result on. A default that is not a constant hides it.
    fn environment_key(&mut self, expr: &Expr) -> Option<String> {
        if long_chain(expr) {
            return None;
        }
        match unwrapped(expr) {
            Expr::Call(call) => {
                let Expr::Path(function) = &*call.func else {
                    return None;
                };
                let path = self.std_path(&function.path)?;
                if !matches!(path.as_str(), "std::env::var" | "std::env::var_os") {
                    return None;
                }
                let name = call.args.first()?;
                literal_text(name).or_else(|| {
                    let name = single_ident(unwrapped(name))?;
                    self.scopes.get(&name)?.text.clone()
                })
            }
            Expr::MethodCall(call) => {
                let method = call.method.to_string();
                let keeps = match method.as_str() {
                    "unwrap_or" => call.args.first().is_some_and(|default| self.fixed(default)),
                    "unwrap_or_else" => match call.args.first() {
                        Some(Expr::Closure(closure)) => self.fixed(&closure.body),
                        _ => false,
                    },
                    "and_then" | "map" => call.args.first().is_some_and(|argument| {
                        matches!(argument, Expr::Closure(closure) if self.reshapes(closure))
                    }),
                    other => PASSTHROUGH.contains(&other),
                };
                if !keeps {
                    return None;
                }
                self.environment_key(&call.receiver)
            }
            _ => None,
        }
    }

    /// Whether a default is a literal or a constant.
    fn fixed(&mut self, expr: &Expr) -> bool {
        let expr = match unwrapped(expr) {
            Expr::Block(block) => match block_value(&block.block) {
                Some(value) => value,
                None => return false,
            },
            other => other,
        };
        // `String::from("sha256")`
        if let Expr::Call(call) = expr
            && call.args.len() == 1
            && let Expr::Path(function) = &*call.func
            && function
                .path
                .segments
                .last()
                .is_some_and(|last| last.ident == "from")
        {
            return literal_text(&call.args[0]).is_some();
        }
        matches!(
            self.value(expr),
            Value::Literal | Value::Constant | Value::Conditional
        )
    }

    /// Whether a closure only reshapes its argument, as `|v| v.parse().ok()`
    /// does.
    fn reshapes(&mut self, closure: &syn::ExprClosure) -> bool {
        let Some(Pat::Ident(parameter)) = closure.inputs.first() else {
            return false;
        };
        let mut body = &*closure.body;
        while let Expr::MethodCall(call) = body {
            if !PASSTHROUGH.contains(&call.method.to_string().as_str()) {
                return false;
            }
            body = &call.receiver;
        }
        single_ident(body).is_some_and(|name| parameter.ident == name)
    }

    /// The environment variable that alone decides what a selector yields.
    fn selector_key(&mut self, expr: &Expr) -> Option<String> {
        if long_chain(expr) {
            return None;
        }
        if let Some(key) = self.environment_key(expr) {
            return Some(key);
        }
        match unwrapped(expr) {
            Expr::Path(_) => match &self.scopes.get(&single_ident(unwrapped(expr))?)?.value {
                Value::Configuration(key) => Some(key.clone()),
                _ => None,
            },
            Expr::Let(node) => self.selector_key(&node.expr),
            Expr::Unary(node) => self.selector_key(&node.expr),
            Expr::MethodCall(call) => {
                if call.args.iter().all(|argument| self.fixed(argument)) {
                    self.selector_key(&call.receiver)
                } else {
                    None
                }
            }
            Expr::Binary(node) => {
                if self.fixed(&node.right) {
                    self.selector_key(&node.left)
                } else if self.fixed(&node.left) {
                    self.selector_key(&node.right)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// How the value of an expression was chosen.
    fn value(&mut self, expr: &Expr) -> Value {
        if long_chain(expr) {
            return Value::Unknown;
        }
        if let Some(inner) = wrapped(expr) {
            return self.value(inner);
        }
        if let Some(key) = self.environment_key(expr) {
            return Value::Configuration(key);
        }
        match unwrapped(expr) {
            Expr::Lit(_) => Value::Literal,
            Expr::Path(path) => match single_ident(unwrapped(expr))
                .and_then(|name| self.scopes.get(&name))
                .map(|binding| binding.value.clone())
            {
                Some(value) => value,
                None if self
                    .rule_of(&path.path)
                    .is_some_and(|(rule, _)| !rule.allows_members) =>
                {
                    Value::Constant
                }
                None => Value::Unknown,
            },
            Expr::Cast(cast) => self.value(&cast.expr),
            Expr::Block(block) => match block_value(&block.block) {
                Some(value) => self.value(value),
                None => Value::Unknown,
            },
            Expr::MethodCall(call) if PASSTHROUGH.contains(&call.method.to_string().as_str()) => {
                match self.value(&call.receiver) {
                    Value::Parameter if !IDENTITY.contains(&call.method.to_string().as_str()) => {
                        Value::Unknown
                    }
                    value => value,
                }
            }
            other => match branches(other) {
                Some((selectors, arms)) => self.chosen(&selectors, &arms),
                None => Value::Unknown,
            },
        }
    }

    /// The choice an `if` or a `match` makes. Every arm has to yield a known
    /// value, or nothing at all.
    fn chosen(&mut self, selectors: &[&Expr], arms: &[Arm<'_>]) -> Value {
        // The environment decides only when one variable decides every test.
        let mut keys = selectors.iter().map(|selector| self.selector_key(selector));
        let key = keys
            .next()
            .flatten()
            .filter(|first| keys.all(|key| key.as_ref() == Some(first)));
        let selected = key.clone().map_or(Value::Unknown, Value::Configuration);
        let mut values = Vec::new();
        for arm in arms {
            if arm.tail().is_some_and(yields_nothing) {
                continue;
            }
            let body = match arm {
                Arm::Match(_, body) => Some(*body),
                Arm::Block(_, block) => block_value(block),
            };
            let Some(body) = body else {
                return Value::Unknown;
            };
            let mark = self.scopes.log.len();
            if let Some(pattern) = arm.pattern() {
                self.bind_pattern(pattern, &selected);
            }
            let value = self.value(body);
            self.scopes.leave(mark);
            match value {
                Value::Literal | Value::Constant | Value::Conditional => values.push(value),
                Value::Configuration(found) if key.as_ref() == Some(&found) => {}
                _ => return Value::Unknown,
            }
        }
        match key {
            // An arm that chooses again decides together with the variable.
            _ if values.contains(&Value::Conditional) => Value::Conditional,
            Some(key) => Value::Configuration(key),
            None if values.len() > 1 => Value::Conditional,
            None => values.pop().unwrap_or(Value::Unknown),
        }
    }

    /// Records `value` for the constants an expression can yield. A branch
    /// states its own choice, unless the position it stands in already hides
    /// it. The first statement about a path wins, so an enclosing position is
    /// not overruled by one inside it.
    fn mark(&mut self, expr: &Expr, value: &Value, list: bool) {
        if *value != Value::Unknown
            && let Some((selectors, arms)) = branches(unwrapped(expr))
        {
            let chosen = self.chosen(&selectors, &arms);
            self.spread(expr, &chosen, list);
        } else {
            self.spread(expr, value, list);
        }
    }

    fn spread(&mut self, expr: &Expr, value: &Value, list: bool) {
        if let Some(inner) = wrapped(expr) {
            return self.spread(inner, value, list);
        }
        match unwrapped(expr) {
            path @ Expr::Path(inner) => {
                if self.rule_constant(path) {
                    let key = self.collector.evidence_span_key(inner.path.span());
                    self.choices
                        .constants
                        .entry(key)
                        .or_insert_with(|| value.clone());
                }
            }
            Expr::Cast(cast) => self.spread(&cast.expr, value, list),
            Expr::Block(block) => {
                if let Some(tail) = tail_of(&block.block) {
                    self.spread(tail, value, list);
                }
            }
            Expr::Array(array) if list => {
                for element in &array.elems {
                    self.spread(element, value, list);
                }
            }
            Expr::Macro(mac) if list && mac.mac.path.is_ident("vec") => {
                if let Ok(elements) = mac.mac.parse_body_with(
                    syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated,
                ) {
                    for element in &elements {
                        self.spread(element, value, list);
                    }
                }
            }
            other => {
                if let Some((_, arms)) = branches(other) {
                    for body in arms.iter().filter_map(Arm::tail) {
                        self.spread(body, value, list);
                    }
                }
            }
        }
    }

    /// Binds every name of a pattern to a value nothing is known about, or to
    /// the variable the pattern was selected by.
    fn bind_pattern(&mut self, pattern: &Pat, value: &Value) {
        let mut names = Vec::new();
        pattern_names(pattern, &mut names);
        for name in names {
            self.scopes.bind(name, Binding::of(value.clone()));
        }
    }

    /// The items of a block or a module, which are visible throughout it.
    fn bind_items<'i>(&mut self, items: impl Iterator<Item = &'i Item>) {
        for item in items {
            if !self
                .collector
                .evaluator
                .is_enabled(&CfgExpr::from_attrs(item_attrs(item)))
            {
                continue;
            }
            match item {
                Item::Const(item) => {
                    let binding = Binding {
                        value: Value::Constant,
                        text: literal_text(&item.expr),
                        item: true,
                    };
                    self.scopes.bind(item.ident.to_string(), binding);
                }
                Item::Static(item) => {
                    let fixed = matches!(item.mutability, syn::StaticMutability::None)
                        && !interior_mutable(&item.ty);
                    let binding = Binding {
                        value: if fixed {
                            Value::Constant
                        } else {
                            Value::Unknown
                        },
                        text: literal_text(&item.expr).filter(|_| fixed),
                        item: true,
                    };
                    self.scopes.bind(item.ident.to_string(), binding);
                }
                _ => {}
            }
        }
    }

    fn local(&mut self, node: &syn::Local) {
        let init = node.init.as_ref();
        if let Some(init) = init {
            self.visit_expr(&init.expr);
        }
        let pattern = match &node.pat {
            Pat::Type(typed) => &*typed.pat,
            other => other,
        };
        let gated = node.attrs.iter().any(|attr| attr.path().is_ident("cfg"));
        let plain = matches!(pattern, Pat::Ident(ident)
            if ident.mutability.is_none() && ident.by_ref.is_none() && ident.subpat.is_none());
        let mutable = matches!(pattern, Pat::Ident(ident) if ident.mutability.is_some());
        if let Some(init) = init {
            let value = if mutable || gated {
                Value::Unknown
            } else {
                Value::Constant
            };
            self.mark(&init.expr, &value, false);
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
            }
        }
        match (pattern, init) {
            (Pat::Ident(ident), Some(init)) if plain && !gated => {
                let binding = Binding {
                    value: self.value(&init.expr).bound(),
                    text: literal_text(&init.expr),
                    item: false,
                };
                self.scopes.bind(ident.ident.to_string(), binding);
            }
            (_, init) => {
                // `let Ok(name) = env::var(..) else { .. };`
                let value = match init {
                    Some(init) if !gated && !mutable => self
                        .environment_key(&init.expr)
                        .map_or(Value::Unknown, Value::Configuration),
                    _ => Value::Unknown,
                };
                self.bind_pattern(pattern, &value);
            }
        }
    }

    /// A macro may bind or assign the names it is given.
    fn forget_macro_names(&mut self, mac: &syn::Macro) {
        if mac
            .path
            .segments
            .last()
            .is_some_and(|last| READING_MACROS.contains(&last.ident.to_string().as_str()))
        {
            return;
        }
        let mut pending: Vec<proc_macro2::TokenStream> = vec![mac.tokens.clone()];
        while let Some(tokens) = pending.pop() {
            for token in tokens {
                match token {
                    proc_macro2::TokenTree::Ident(ident) => {
                        let name = ident.to_string();
                        if self.scopes.get(&name).is_some() {
                            self.scopes.bind(name, Binding::of(Value::Unknown));
                        }
                    }
                    proc_macro2::TokenTree::Group(group) => pending.push(group.stream()),
                    _ => {}
                }
            }
        }
    }

    fn function(&mut self, signature: &syn::Signature, block: Option<&syn::Block>) {
        let mark = self.scopes.log.len();
        let generics = self.generics.len();
        self.push_generics(&signature.generics);
        // A function sees no local of the one around it.
        self.scopes.frame += 1;
        for parameter in &signature.generics.params {
            if let syn::GenericParam::Const(parameter) = parameter {
                self.scopes
                    .bind(parameter.ident.to_string(), Binding::of(Value::Parameter));
            }
        }
        for input in &signature.inputs {
            let syn::FnArg::Typed(input) = input else {
                continue;
            };
            let exclusive = matches!(&*input.ty, syn::Type::Reference(reference)
                if reference.mutability.is_some());
            let value = match &*input.pat {
                Pat::Ident(ident)
                    if ident.mutability.is_none()
                        && ident.by_ref.is_none()
                        && ident.subpat.is_none()
                        && !exclusive =>
                {
                    Value::Parameter
                }
                _ => Value::Unknown,
            };
            self.bind_pattern(&input.pat, &value);
        }
        for input in &signature.inputs {
            self.visit_fn_arg(input);
        }
        self.visit_return_type(&signature.output);
        if let Some(block) = block {
            self.visit_block(block);
            // A function that returns one of several constants.
            if let Some(tail @ (Expr::If(_) | Expr::Match(_))) = tail_of(block) {
                let id = block_scope_id(block);
                self.collector.block_scopes.push(id);
                self.mark(tail, &Value::Literal, false);
                self.collector.block_scopes.pop();
            }
        }
        self.generics.truncate(generics);
        self.scopes.leave(mark);
        self.scopes.frame -= 1;
    }

    fn push_generics(&mut self, generics: &syn::Generics) {
        for parameter in &generics.params {
            if let syn::GenericParam::Type(parameter) = parameter {
                self.generics.push(parameter.ident.to_string());
            }
        }
    }

    fn call(&mut self, call: &ExprCall) {
        let Expr::Path(function) = &*call.func else {
            return;
        };
        if self.rule_of(&function.path).is_none() {
            return;
        }
        let arguments = call
            .args
            .iter()
            .map(|argument| {
                let inner = unwrapped(argument);
                let value = if self.rule_constant(inner) {
                    Value::Literal
                } else {
                    self.value(argument)
                };
                let free_name = matches!(inner, Expr::Path(path) if path.qself.is_none())
                    && single_ident(inner).is_none_or(|name| self.scopes.get(&name).is_none());
                Argument { value, free_name }
            })
            .collect();
        let key = self.collector.evidence_span_key(function.path.span());
        self.choices.arguments.insert(key, arguments);
    }
}

impl<'ast> Visit<'ast> for ChoiceScanner<'_> {
    fn visit_file(&mut self, node: &'ast syn::File) {
        self.bind_items(node.items.iter());
        syn::visit::visit_file(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let Some((_, items)) = &node.content else {
            return;
        };
        self.collector
            .file_ctx
            .module_path
            .push(node.ident.to_string());
        let blocks = std::mem::take(&mut self.collector.block_scopes);
        let scopes = std::mem::take(&mut self.scopes);
        self.bind_items(items.iter());
        syn::visit::visit_item_mod(self, node);
        self.scopes = scopes;
        self.collector.block_scopes = blocks;
        self.collector.file_ctx.module_path.pop();
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.collector.block_scopes.push(block_scope_id(node));
        let mark = self.scopes.log.len();
        self.bind_items(node.stmts.iter().filter_map(|stmt| match stmt {
            syn::Stmt::Item(item) => Some(item),
            _ => None,
        }));
        for stmt in &node.stmts {
            match stmt {
                syn::Stmt::Local(local) => self.local(local),
                syn::Stmt::Macro(mac) => self.forget_macro_names(&mac.mac),
                other => self.visit_stmt(other),
            }
        }
        self.scopes.leave(mark);
        self.collector.block_scopes.pop();
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.function(&node.sig, Some(&node.block));
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.function(&node.sig, Some(&node.block));
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.function(&node.sig, node.default.as_ref());
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        let generics = self.generics.len();
        self.push_generics(&node.generics);
        syn::visit::visit_item_impl(self, node);
        self.generics.truncate(generics);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        syn::visit::visit_item_const(self, node);
        self.mark(&node.expr, &Value::Constant, false);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        syn::visit::visit_item_static(self, node);
        if matches!(node.mutability, syn::StaticMutability::None) && !interior_mutable(&node.ty) {
            self.mark(&node.expr, &Value::Constant, false);
        }
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        syn::visit::visit_impl_item_const(self, node);
        self.mark(&node.expr, &Value::Constant, false);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        self.call(node);
        // `Some(..)` and `Ok(..)` hand their value on to the position they
        // stand in, which decides.
        if !(node.args.len() == 1
            && single_ident(&node.func).is_some_and(|name| name == "Some" || name == "Ok"))
        {
            for argument in &node.args {
                self.mark(argument, &Value::Literal, true);
            }
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        self.mark(&node.receiver, &Value::Literal, false);
        for argument in &node.args {
            self.mark(argument, &Value::Literal, true);
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let mark = self.scopes.log.len();
        for input in &node.inputs {
            self.bind_pattern(input, &Value::Unknown);
        }
        syn::visit::visit_expr_closure(self, node);
        self.scopes.leave(mark);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.visit_expr(&node.expr);
        let selected = self
            .selector_key(&node.expr)
            .map_or(Value::Unknown, Value::Configuration);
        for arm in &node.arms {
            let mark = self.scopes.log.len();
            self.bind_pattern(&arm.pat, &selected);
            // A guard is part of the pattern.
            self.visit_pat(&arm.pat);
            self.visit_expr(&arm.body);
            self.scopes.leave(mark);
        }
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let mark = self.scopes.log.len();
        self.visit_expr(&node.cond);
        self.visit_block(&node.then_branch);
        self.scopes.leave(mark);
        if let Some((_, other)) = &node.else_branch {
            self.visit_expr(other);
        }
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        self.visit_expr(&node.expr);
        let selected = self
            .environment_key(&node.expr)
            .map_or(Value::Unknown, Value::Configuration);
        self.bind_pattern(&node.pat, &selected);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.visit_expr(&node.expr);
        let mark = self.scopes.log.len();
        self.bind_pattern(&node.pat, &Value::Unknown);
        self.visit_block(&node.body);
        self.scopes.leave(mark);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let generic = node.segments.iter().any(|segment| {
            matches!(&segment.arguments, syn::PathArguments::AngleBracketed(arguments)
                if arguments.args.iter().find_map(|argument| match argument {
                    syn::GenericArgument::Type(syn::Type::Path(ty)) if ty.qself.is_none() => {
                        Some(&ty.path)
                    }
                    _ => None,
                })
                .and_then(syn::Path::get_ident)
                .is_some_and(|ident| self.generics.iter().any(|name| ident == name)))
        });
        if generic {
            let key = self.collector.evidence_span_key(node.span());
            self.choices.generic_parameters.insert(key);
        }
        syn::visit::visit_path(self, node);
    }
}
