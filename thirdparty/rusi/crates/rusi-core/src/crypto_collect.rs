//! Applies the tables of [`crypto_rules`](super::crypto_rules) to one file:
//! what each path refers to, which TLS configuration it sits in, and the RSA
//! key sizes that a constant of the same crate states.
//!
//! Paths are resolved through the `use` declarations in scope, including
//! renames, nested groups, `self` and glob imports, and through the items the
//! file declares, which shadow a crate or a glob of the same name. A glob is
//! followed only to names the rules know, and a re-export written in another
//! file of the workspace is not followed.

use std::cell::OnceCell;
use std::rc::Rc;

use super::crypto_choice::{ChoiceScanner, Choices, Value};
use super::crypto_rules::{
    Generic, Rule, TLS_CONFIG_OPERATION, TLS_GROUP_OPERATION, TLS_VERSION_OPERATION, apply_generic,
    canonical_segments, classify_crypto_import_path, is_open, is_rule_root, lookup,
    member_operation,
};
use super::*;

/// RSA moduli below this many bits are reported as weak.
const MIN_RSA_BITS: u64 = 2048;

/// How a `const` states an integer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ConstInit {
    Value(u64),
    /// Another constant, by the keys it may be declared under.
    Alias(Vec<String>),
}

/// A component whose key size is a constant that may sit in another file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingKeySize {
    /// Index into the file's `crypto.components`.
    pub(crate) component: usize,
    /// The keys the constant may be declared under, nearest first.
    pub(crate) candidates: Vec<String>,
    /// The function binds no variable of the argument's name, so finding the
    /// constant also shows that the size comes from it.
    pub(crate) free_name: bool,
}

/// One crypto API the file uses.
pub(crate) struct CryptoDetection {
    pub(crate) rule: Rule,
    pub(crate) operation: &'static str,
    pub(crate) symbol: String,
    pub(crate) properties: IndexMap<String, String>,
    /// How the algorithm, or for RSA and ECDSA the argument that selects the
    /// parameter set, was chosen.
    pub(crate) choice: Value,
}

/// The `use` bindings visible at one position.
#[derive(Default)]
pub(crate) struct Bindings {
    /// Name and imported path, nearest binding last.
    pub(crate) named: Vec<(String, Vec<String>)>,
    globs: Vec<Vec<String>>,
    globs_read: OnceCell<Globs>,
}

/// How many imports are followed for one path.
const MAX_EXPANSIONS: usize = 8;

/// A path whose head is replaced by what the imports by name bind it to.
#[derive(PartialEq)]
struct Expanded {
    path: Vec<String>,
    /// How many imports were followed.
    steps: usize,
    /// Whether it starts with a crate. The head of others can come from a glob
    /// import only.
    is_full: bool,
}

/// The glob imports visible at one position.
struct Globs {
    all: Vec<Expanded>,
    /// The paths that one or several of the globs, each importing the head of the
    /// next one, lead to and that a rule can start with. Each one has the
    /// smallest number of imports that it takes.
    leads: HashMap<Vec<String>, usize>,
    /// The smallest number of imports that lead to a path with a rule that
    /// everything behind it belongs to.
    any: Option<usize>,
}

impl Globs {
    fn new(all: Vec<Expanded>) -> Self {
        let mut leads: HashMap<Vec<String>, usize> = HashMap::default();
        let mut any: Option<usize> = None;
        let of_crates = all.iter().filter(|glob| glob.is_full);
        let mut queue: Vec<(Vec<String>, usize)> = of_crates
            .map(|glob| (glob.path.clone(), glob.steps + 1))
            .collect();
        while let Some((mut path, steps)) = queue.pop() {
            canonical_segments(&mut path);
            if steps > MAX_EXPANSIONS || leads.get(&path).is_some_and(|&known| known <= steps) {
                continue;
            }
            if !is_open(&path) {
                if lookup(&path).is_some() {
                    any = Some(any.map_or(steps, |known| known.min(steps)));
                }
                continue;
            }
            for glob in all.iter().filter(|glob| !glob.is_full) {
                let longer = [&*path, &*glob.path].concat();
                queue.push((longer, steps + 1 + glob.steps));
            }
            leads.insert(path, steps);
        }
        Self { all, leads, any }
    }

    /// Whether [`Self::expand`] finds a rule.
    fn has_rule(&self, segments: &[String], steps: usize) -> bool {
        self.any.is_some_and(|more| steps + more <= MAX_EXPANSIONS)
            || self.leads.iter().any(|(lead, more)| {
                steps + more <= MAX_EXPANSIONS
                    && canonical_rule([lead, segments].concat()).is_some()
            })
    }

    /// Finds the rule that a path means whose head comes from a glob import, the
    /// first one in the order of the imports.
    fn expand(&self, segments: &[String], steps: usize) -> Option<Vec<String>> {
        if !self.has_rule(segments, steps) {
            return None;
        }
        self.all.iter().find_map(|glob| {
            let steps = steps + 1 + glob.steps;
            if steps > MAX_EXPANSIONS {
                return None;
            }
            let path = [&*glob.path, segments].concat();
            canonical_rule(if glob.is_full {
                path
            } else {
                self.expand(&path, steps)?
            })
        })
    }
}

/// A path as the rules name it, when one of them has it.
fn canonical_rule(mut path: Vec<String>) -> Option<Vec<String>> {
    canonical_segments(&mut path);
    lookup(&path).is_some().then_some(path)
}

/// The crypto state of one file's walk.
#[derive(Default)]
pub(crate) struct CryptoScope {
    /// Names of the file's own items, keyed like `consts`.
    items: HashSet<String>,
    /// The integer constants, keyed by module path, blocks and name.
    pub(crate) consts: Vec<(String, ConstInit)>,
    pub(crate) pending: Vec<PendingKeySize>,
    bindings: HashMap<(Vec<String>, Vec<String>), Rc<Bindings>>,
    /// Paths already reported as part of another detection.
    consumed: HashSet<String>,
    /// The TLS configurations being built around the current expression,
    /// innermost last: role and position of the builder call.
    tls: Vec<(String, String)>,
    /// The components each `let` binding's value holds, keyed by the
    /// enclosing declaration and the name, so a provider or a version list
    /// built first and passed to a builder afterwards is linked to it.
    bound: HashMap<(String, String), std::ops::Range<usize>>,
    /// Components two configurations use, which belong to neither.
    shared: HashSet<usize>,
    choices: Choices,
}

fn scoped_key(module: &[String], blocks: &[String], name: &str) -> String {
    let mut parts: Vec<String> = module.to_vec();
    parts.extend(blocks.iter().map(|block| format!("{{{block}}}")));
    parts.push(name.to_string());
    parts.join("::")
}

fn path_segments(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect()
}

fn int_literal(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Int(int), ..
        }) => int.base10_parse().ok(),
        Expr::Paren(paren) => int_literal(&paren.expr),
        Expr::Group(group) => int_literal(&group.expr),
        _ => None,
    }
}

/// Collects the items a file declares ahead of the walk, so a path above the
/// declaration still sees it.
struct ItemScanner<'a> {
    evaluator: &'a CfgEvaluator,
    module: Vec<String>,
    blocks: Vec<String>,
    items: HashSet<String>,
    consts: Vec<(Vec<String>, Vec<String>, String, Expr)>,
}

impl<'ast> Visit<'ast> for ItemScanner<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        if !self
            .evaluator
            .is_enabled(&CfgExpr::from_attrs(item_attrs(node)))
        {
            return;
        }
        let name = match node {
            Item::Const(item) => {
                self.consts.push((
                    self.module.clone(),
                    self.blocks.clone(),
                    item.ident.to_string(),
                    (*item.expr).clone(),
                ));
                Some(&item.ident)
            }
            Item::Enum(item) => Some(&item.ident),
            Item::Fn(item) => Some(&item.sig.ident),
            Item::Mod(item) => Some(&item.ident),
            Item::Static(item) => Some(&item.ident),
            Item::Struct(item) => Some(&item.ident),
            Item::Trait(item) => Some(&item.ident),
            Item::Type(item) => Some(&item.ident),
            Item::Union(item) => Some(&item.ident),
            _ => None,
        };
        if let Some(name) = name {
            self.items
                .insert(scoped_key(&self.module, &self.blocks, &name.to_string()));
        }
        syn::visit::visit_item(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if node.content.is_none() {
            return;
        }
        self.module.push(node.ident.to_string());
        let outer = std::mem::take(&mut self.blocks);
        syn::visit::visit_item_mod(self, node);
        self.blocks = outer;
        self.module.pop();
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.blocks.push(block_scope_id(node));
        syn::visit::visit_block(self, node);
        self.blocks.pop();
    }
}

impl SourceCollector {
    /// Reads the file's own item names and integer constants.
    pub(crate) fn prepare_crypto_scope(&mut self, file: &syn::File) {
        let evaluator = self.evaluator.clone();
        let mut scanner = ItemScanner {
            evaluator: &evaluator,
            module: self.file_ctx.module_path.clone(),
            blocks: Vec::new(),
            items: HashSet::default(),
            consts: Vec::new(),
        };
        scanner.visit_file(file);
        self.crypto_scope.items = scanner.items;
        for (module, blocks, name, expr) in scanner.consts {
            let init = match &expr {
                Expr::Path(path) => ConstInit::Alias(self.const_candidates(
                    &path_segments(&path.path),
                    &module,
                    &blocks,
                )),
                other => match int_literal(other) {
                    Some(value) => ConstInit::Value(value),
                    None => continue,
                },
            };
            self.crypto_scope
                .consts
                .push((scoped_key(&module, &blocks, &name), init));
        }
        let mut scanner = ChoiceScanner::new(self);
        scanner.visit_file(file);
        let choices = scanner.choices;
        self.crypto_scope.choices = choices;
    }

    pub(crate) fn bindings_at(&mut self, module: &[String], blocks: &[String]) -> Rc<Bindings> {
        let key = (module.to_vec(), blocks.to_vec());
        if let Some(found) = self.crypto_scope.bindings.get(&key) {
            return Rc::clone(found);
        }
        let mut bindings = Bindings::default();
        for import in resolve_scoped_imports(&self.scoped_imports, module, blocks) {
            let mut path: Vec<String> = import.path.split("::").map(str::to_string).collect();
            if path.last().is_some_and(|last| last == "*") {
                path.pop();
                bindings.globs.push(path);
                continue;
            }
            // `use a::b::{self}` binds `b`.
            if path.len() > 1 && path.last().is_some_and(|last| last == "self") {
                path.pop();
            }
            let Some(name) = import.alias.clone().or_else(|| path.last().cloned()) else {
                continue;
            };
            bindings.named.push((name, path));
        }
        let bindings = Rc::new(bindings);
        self.crypto_scope.bindings.insert(key, Rc::clone(&bindings));
        bindings
    }

    pub(crate) fn declares(&self, module: &[String], blocks: &[String], name: &str) -> bool {
        (0..=blocks.len()).any(|depth| {
            self.crypto_scope
                .items
                .contains(&scoped_key(module, &blocks[..depth], name))
        })
    }

    /// Replaces the head of a path by what the `use` declarations bind it to.
    /// `None` for a path into the analyzed crate or an unknown one.
    fn expand_path(&mut self, segments: &[String], bindings: &Bindings) -> Option<Vec<String>> {
        let expanded = self.expand_named(segments, bindings)?;
        if expanded.is_full {
            return Some(expanded.path);
        }
        let globs = bindings.globs_read.get_or_init(|| {
            let mut globs: Vec<Expanded> = Vec::new();
            for glob in &bindings.globs {
                if let Some(glob) = self.expand_named(glob, bindings)
                    && !globs.contains(&glob)
                {
                    globs.push(glob);
                }
            }
            Globs::new(globs)
        });
        globs.expand(&expanded.path, expanded.steps)
    }

    /// Like [`Self::expand_path`], without the glob imports.
    fn expand_named(&self, segments: &[String], bindings: &Bindings) -> Option<Expanded> {
        let mut path = segments.to_vec();
        for steps in 0..=MAX_EXPANSIONS {
            let head = path.first()?.clone();
            if matches!(head.as_str(), "crate" | "self" | "super" | "Self") {
                return None;
            }
            let bound = bindings.named.iter().rev().find(|(name, _)| *name == head);
            let is_full = match bound {
                Some((_, bound)) => {
                    path.splice(..1, bound.iter().cloned());
                    // `use ring;` or `use rsa::rsa`: the head is the crate.
                    if bound.first() != Some(&head) {
                        continue;
                    }
                    true
                }
                None if self.declares(&self.file_ctx.module_path, &self.block_scopes, &head) => {
                    return None;
                }
                None => is_rule_root(&head) || classify_crypto_import_path(&head).is_some(),
            };
            return Some(Expanded {
                path,
                steps,
                is_full,
            });
        }
        None
    }

    /// The canonical path a path written here names.
    pub(crate) fn canonical_path(&mut self, path: &syn::Path) -> Option<Vec<String>> {
        let segments = path_segments(path);
        let mut full = if path.leading_colon.is_some() {
            segments
        } else {
            let module = self.file_ctx.module_path.clone();
            let blocks = self.block_scopes.clone();
            let bindings = self.bindings_at(&module, &blocks);
            self.expand_path(&segments, &bindings)?
        };
        canonical_segments(&mut full);
        Some(full)
    }

    /// The rule a path matches, with its generic argument applied and the
    /// member it names, without recording anything.
    fn match_path(&mut self, path: &syn::Path) -> Option<(Rule, &'static str, String)> {
        let full = self.canonical_path(path)?;
        let found = lookup(&full)?;
        let mut rule = found.rule.clone();
        let members = &full[found.length..];
        let operation = members
            .first()
            .map_or(rule.operation, |member| member_operation(&rule, member));
        if rule.generic != Generic::None
            && let Some(item) = path
                .segments
                .len()
                .checked_sub(members.len() + 1)
                .and_then(|index| path.segments.iter().nth(index))
            && let syn::PathArguments::AngleBracketed(arguments) = &item.arguments
        {
            let argument = arguments.args.iter().find_map(|argument| match argument {
                syn::GenericArgument::Type(syn::Type::Path(ty)) if ty.qself.is_none() => {
                    Some(&ty.path)
                }
                _ => None,
            });
            if let Some(argument) = argument
                && let Some((inner, ..)) = self.match_path(argument)
                && let Some(applied) = apply_generic(&rule, &inner)
            {
                rule = applied;
                let key = self.evidence_span_key(argument.span());
                self.crypto_scope.consumed.insert(key);
            }
        }
        Some((rule, operation, full.join("::")))
    }

    fn detection(&self, rule: Rule, operation: &'static str, symbol: String) -> CryptoDetection {
        let mut properties: IndexMap<String, String> = rule
            .properties
            .iter()
            .map(|(name, value)| (name.to_string(), value.clone()))
            .collect();
        if let Some(oid) = rule.oid {
            properties.insert("oid".to_string(), oid.to_string());
        }
        CryptoDetection {
            rule,
            operation,
            symbol,
            properties,
            choice: Value::Unknown,
        }
    }

    /// How the choice behind the record of a path was made. A constant is
    /// chosen by the position it stands in. A type or function names its
    /// algorithm, unless an argument or a type argument still selects it.
    fn path_choice(&self, detection: &CryptoDetection, path: &syn::Path) -> Value {
        let key = self.evidence_span_key(path.span());
        let choices = &self.crypto_scope.choices;
        let argument = |index: usize| {
            choices
                .arguments
                .get(&key)
                .and_then(|arguments| arguments.get(index))
                .map_or(Value::Unknown, |argument| argument.value.clone())
        };
        let rule = &detection.rule;
        let symbol = detection.symbol.as_str();
        if !rule.allows_members {
            return choices
                .constants
                .get(&key)
                .cloned()
                .unwrap_or(Value::Unknown);
        }
        if rule.generic != Generic::None {
            return if choices.generic_parameters.contains(&key) {
                Value::Parameter
            } else {
                Value::Unknown
            };
        }
        match rule.algorithm.as_str() {
            // The key alone does not say which JWT algorithm signs with it.
            "JWT" => Value::Unknown,
            // The first argument of `UnboundKey::new` is the algorithm.
            "Ring-AEAD" | "AWS-LC-AEAD" => argument(0),
            // The modulus size passed to a key generation.
            "RSA" if detection.operation == "keygen" => argument(0),
            // The first argument of these selects the curve and the hash.
            "ECDSA" if symbol.contains("::EcdsaKeyPair::") => argument(0),
            _ => Value::Literal,
        }
    }

    fn record_detection(&mut self, mut detection: CryptoDetection, span: Span) {
        if matches!(
            detection.rule.operation,
            TLS_GROUP_OPERATION | TLS_VERSION_OPERATION
        ) && let Some((role, config)) = self.crypto_scope.tls.last()
        {
            detection
                .properties
                .insert("tlsRole".to_string(), role.clone());
            detection
                .properties
                .insert("tlsConfig".to_string(), config.clone());
        }
        if detection.rule.operation == TLS_CONFIG_OPERATION {
            let position = self.evidence_position(span);
            detection.properties.insert(
                "tlsConfig".to_string(),
                format!("{}:{}", position.line, position.column),
            );
        }
        self.push_crypto_component(&detection, span, "syntax-path");
    }

    /// Records what one path in an expression or a type refers to.
    pub(crate) fn detect_crypto_path(&mut self, path: &syn::Path) {
        let key = self.evidence_span_key(path.span());
        if self.crypto_scope.consumed.contains(&key) {
            return;
        }
        let Some((rule, operation, symbol)) = self.match_path(path) else {
            // A full path into a crypto crate still shows the crate is used.
            if path.segments.len() > 1
                && let Some(full) = self.canonical_path(path)
                && let Some((provider, family)) = classify_crypto_import_path(&full.join("::"))
            {
                self.push_crypto_library(provider, family, path.span(), "path");
            }
            return;
        };
        if rule.function && path.segments.len() == 1 {
            return;
        }
        let mut detection = self.detection(rule, operation, symbol);
        detection.choice = self.path_choice(&detection, path);
        self.record_detection(detection, path.span());
    }

    /// The calls whose arguments matter: free functions, RSA key generation
    /// and AEAD key construction.
    pub(crate) fn detect_crypto_call(&mut self, call: &ExprCall) {
        let Expr::Path(function) = &*call.func else {
            return;
        };
        let path = &function.path;
        let Some((rule, operation, symbol)) = self.match_path(path) else {
            return;
        };
        let member = symbol.rsplit("::").next().unwrap_or_default().to_string();
        if symbol.starts_with("rsa::RsaPrivateKey::")
            && matches!(member.as_str(), "new" | "new_with_exp")
        {
            let detection = self.detection(rule, "keygen", symbol);
            self.consume(path);
            self.record_rsa_keygen(detection, call);
        } else if symbol.ends_with("::aead::UnboundKey::new") {
            // The constant passed in names the algorithm on its own.
            let named = call.args.first().is_some_and(|argument| {
                let argument = match argument {
                    Expr::Reference(reference) => &*reference.expr,
                    other => other,
                };
                matches!(argument, Expr::Path(path)
                    if self.match_path(&path.path).is_some_and(|(rule, ..)| rule.kind == "ae"))
            });
            if named {
                self.consume(path);
            }
        } else if matches!(
            symbol.as_str(),
            "aws_lc_rs::rsa::KeyPair::generate" | "aws_lc_rs::rsa::PrivateDecryptingKey::generate"
        ) && call.args.iter().any(|argument| {
            matches!(argument, Expr::Path(path)
                    if self.match_path(&path.path)
                        .is_some_and(|(_, _, size)| size.starts_with("aws_lc_rs::rsa::KeySize::")))
        }) {
            // The key size passed in reports the key generation.
            self.consume(path);
        } else if rule.function {
            let mut detection = self.detection(rule, operation, symbol);
            detection.choice = self.path_choice(&detection, path);
            self.consume(path);
            self.record_detection(detection, call.span());
        }
    }

    fn consume(&mut self, path: &syn::Path) {
        let key = self.evidence_span_key(path.span());
        self.crypto_scope.consumed.insert(key);
    }

    fn record_rsa_keygen(&mut self, mut detection: CryptoDetection, call: &ExprCall) {
        let size = call.args.iter().nth(1);
        let literal = size.and_then(int_literal);
        if let Some(bits) = literal {
            detection
                .properties
                .insert("keyBits".to_string(), bits.to_string());
        }
        // The choice recorded is that of the modulus size.
        let argument = match &*call.func {
            Expr::Path(function) => {
                let key = self.evidence_span_key(function.path.span());
                self.crypto_scope
                    .choices
                    .arguments
                    .get(&key)
                    .and_then(|arguments| arguments.get(1))
                    .cloned()
            }
            _ => None,
        };
        detection.choice = match &argument {
            Some(argument) => argument.value.clone(),
            None if literal.is_some() => Value::Literal,
            None => Value::Unknown,
        };
        let free_name = argument.is_some_and(|argument| argument.free_name);
        let symbol = detection.symbol.clone();
        let components = self.crypto.components.len();
        self.record_detection(detection, call.span());
        if self.crypto.components.len() == components {
            return;
        }
        match (literal, size) {
            (Some(bits), _) if bits < MIN_RSA_BITS => {
                let component = self.crypto.components[components].clone();
                push_weak_rsa_finding(&mut self.crypto, &component, &symbol, bits);
            }
            (None, Some(Expr::Path(path))) if path.qself.is_none() => {
                let candidates = self.const_candidates(
                    &path_segments(&path.path),
                    &self.file_ctx.module_path.clone(),
                    &self.block_scopes.clone(),
                );
                if !candidates.is_empty() {
                    self.crypto_scope.pending.push(PendingKeySize {
                        component: components,
                        candidates,
                        free_name,
                    });
                }
            }
            _ => {}
        }
    }

    /// The keys under which the constant a path names may be declared in this
    /// crate, nearest first.
    fn const_candidates(
        &mut self,
        segments: &[String],
        module: &[String],
        blocks: &[String],
    ) -> Vec<String> {
        let Some(head) = segments.first() else {
            return Vec::new();
        };
        let bindings = self.bindings_at(module, blocks);
        let in_crate = |segments: &[String]| -> Option<String> {
            let parts: Vec<&str> = segments.iter().map(String::as_str).collect();
            let (mut base, consumed) = absolutize_module_path(&parts, module)?;
            base.extend(segments[consumed..].iter().cloned());
            Some(base.join("::"))
        };
        if let Some(key) = in_crate(segments) {
            return vec![key];
        }
        // A constant of this module or of a block around the reference.
        if segments.len() == 1 {
            for depth in (0..=blocks.len()).rev() {
                let key = scoped_key(module, &blocks[..depth], head);
                if self.crypto_scope.items.contains(&key) {
                    return vec![key];
                }
            }
        }
        if let Some((_, path)) = bindings.named.iter().rev().find(|(name, _)| name == head) {
            let mut full = path.clone();
            full.extend_from_slice(&segments[1..]);
            let key = in_crate(&full).unwrap_or_else(|| {
                // A sibling path is relative to the module of the `use`.
                let mut base = module.to_vec();
                base.extend(full);
                base.join("::")
            });
            return vec![key];
        }
        let mut candidates = Vec::new();
        if segments.len() > 1 {
            let mut base = module.to_vec();
            base.extend_from_slice(segments);
            candidates.push(base.join("::"));
        }
        for glob in &bindings.globs {
            let mut full = glob.clone();
            full.extend_from_slice(segments);
            candidates.extend(in_crate(&full));
        }
        candidates
    }

    /// The role of the TLS configuration an expression builds, when it is a
    /// rustls builder call or a method chain that starts with one.
    fn tls_builder(&mut self, expr: &Expr) -> Option<(String, String)> {
        match expr {
            Expr::MethodCall(call) => self.tls_builder(&call.receiver),
            Expr::Try(inner) => self.tls_builder(&inner.expr),
            Expr::Paren(inner) => self.tls_builder(&inner.expr),
            Expr::Call(call) => {
                let Expr::Path(function) = &*call.func else {
                    return self.tls_builder(&call.func);
                };
                let (rule, ..) = self.match_path(&function.path)?;
                if rule.operation != TLS_CONFIG_OPERATION {
                    return None;
                }
                let role = rule
                    .properties
                    .iter()
                    .find(|(name, _)| *name == "tlsRole")?;
                let position = self.evidence_position(call.span());
                Some((
                    role.1.clone(),
                    format!("{}:{}", position.line, position.column),
                ))
            }
            _ => None,
        }
    }

    /// Notes what the value of `let name = ..` holds: the components added
    /// since there were `first` of them.
    pub(crate) fn bind_components(&mut self, pattern: &Pat, first: usize) {
        let pattern = match pattern {
            Pat::Type(typed) => &*typed.pat,
            other => other,
        };
        let Pat::Ident(binding) = pattern else {
            return;
        };
        let key = (
            self.current_declaration_id().unwrap_or_default(),
            binding.ident.to_string(),
        );
        self.crypto_scope
            .bound
            .insert(key, first..self.crypto.components.len());
    }

    /// Links the groups and versions of the local values among a
    /// configuration's arguments to the configuration being built.
    pub(crate) fn link_tls_arguments<'a>(&mut self, arguments: impl Iterator<Item = &'a Expr>) {
        let Some((role, config)) = self.crypto_scope.tls.last().cloned() else {
            return;
        };
        let owner = self.current_declaration_id().unwrap_or_default();
        for argument in arguments {
            let Some(name) = value_root(argument) else {
                continue;
            };
            let Some(range) = self.crypto_scope.bound.get(&(owner.clone(), name)) else {
                continue;
            };
            for index in range.clone() {
                let component = &mut self.crypto.components[index];
                if !matches!(
                    component.operation.as_str(),
                    TLS_GROUP_OPERATION | TLS_VERSION_OPERATION
                ) || self.crypto_scope.shared.contains(&index)
                {
                    continue;
                }
                let properties = &mut component.properties;
                if properties
                    .get("tlsConfig")
                    .is_some_and(|existing| *existing != config)
                {
                    properties.shift_remove("tlsRole");
                    properties.shift_remove("tlsConfig");
                    self.crypto_scope.shared.insert(index);
                } else {
                    properties.insert("tlsRole".to_string(), role.clone());
                    properties.insert("tlsConfig".to_string(), config.clone());
                }
            }
        }
    }

    /// Marks what follows as part of the TLS configuration `expr` builds.
    /// Returns whether there is one, for the matching [`Self::leave_tls`].
    pub(crate) fn enter_tls(&mut self, expr: &Expr) -> bool {
        let Some(context) = self.tls_builder(expr) else {
            return false;
        };
        self.crypto_scope.tls.push(context);
        true
    }

    pub(crate) fn leave_tls(&mut self, entered: bool) {
        if entered {
            self.crypto_scope.tls.pop();
        }
    }
}

/// The local a value is made of: `provider`, `&provider`, `provider.into()`,
/// `provider.clone()` or `Arc::new(provider)`.
fn value_root(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(path) if path.qself.is_none() => path.path.get_ident().map(ToString::to_string),
        Expr::Reference(reference) => value_root(&reference.expr),
        Expr::Paren(paren) => value_root(&paren.expr),
        Expr::MethodCall(call)
            if call.args.is_empty()
                && ["into", "clone", "as_slice"].contains(&call.method.to_string().as_str()) =>
        {
            value_root(&call.receiver)
        }
        Expr::Call(call) if call.args.len() == 1 => value_root(&call.args[0]),
        _ => None,
    }
}

fn push_weak_rsa_finding(
    crypto: &mut CryptoEvidence,
    component: &CryptoComponent,
    symbol: &str,
    bits: u64,
) {
    let finding = CryptoFinding {
        id: stable_id("crypto-finding", &["weak-crypto", symbol, &component.id]),
        category: "weak-crypto".to_string(),
        severity: "high".to_string(),
        confidence: "high".to_string(),
        summary: format!("RSA key generation with a {bits}-bit modulus, below {MIN_RSA_BITS} bits"),
        package_path: component.package_path.clone(),
        file_path: component.file_path.clone(),
        position: component.position.clone(),
        properties: IndexMap::new(),
        algorithm_argument_kind: component.algorithm_argument_kind.clone(),
        algorithm_argument_key: component.algorithm_argument_key.clone(),
    };
    if !crypto
        .findings
        .iter()
        .any(|existing| existing.id == finding.id)
    {
        crypto.findings.push(finding);
    }
}

/// The value of a constant of a crate, following aliases. Constants that the
/// candidates disagree about have none.
fn const_value(
    consts: &HashMap<(&str, &str), Option<&ConstInit>>,
    crate_path: &str,
    candidates: &[String],
    depth: usize,
) -> Option<u64> {
    let mut values = candidates.iter().filter_map(|key| {
        match consts.get(&(crate_path, key.as_str()))?.as_ref()? {
            ConstInit::Value(value) => Some(*value),
            ConstInit::Alias(next) if depth < 4 => const_value(consts, crate_path, next, depth + 1),
            ConstInit::Alias(_) => None,
        }
    });
    let first = values.next()?;
    values.all(|value| value == first).then_some(first)
}

/// Fills in the key sizes that were written as constants, once every file of
/// each crate has been read.
pub(crate) fn resolve_pending_key_sizes(files: &mut [AnalyzedFile]) {
    let mut resolved = Vec::new();
    {
        let mut consts: HashMap<(&str, &str), Option<&ConstInit>> = HashMap::default();
        for file in files.iter() {
            for (key, init) in &file.crypto_consts {
                consts
                    .entry((file.crate_path.as_str(), key.as_str()))
                    .and_modify(|existing| {
                        // Two targets of one crate name that disagree.
                        if *existing != Some(init) {
                            *existing = None;
                        }
                    })
                    .or_insert(Some(init));
            }
        }
        for (index, file) in files.iter().enumerate() {
            for pending in &file.crypto_pending {
                if let Some(bits) = const_value(&consts, &file.crate_path, &pending.candidates, 0) {
                    resolved.push((index, pending.component, bits, pending.free_name));
                }
            }
        }
    }
    for (file, component, bits, free_name) in resolved {
        let Some(crypto) = files[file].file.crypto.as_mut() else {
            continue;
        };
        let Some(entry) = crypto.components.get_mut(component) else {
            continue;
        };
        entry
            .properties
            .insert("keyBits".to_string(), bits.to_string());
        if free_name && entry.algorithm_argument_kind.is_none() {
            (entry.algorithm_argument_kind, entry.algorithm_argument_key) =
                Value::Constant.fields();
        }
        if bits < MIN_RSA_BITS {
            let entry = entry.clone();
            let symbol = entry.symbol.clone();
            push_weak_rsa_finding(crypto, &entry, &symbol, bits);
        }
    }
}
