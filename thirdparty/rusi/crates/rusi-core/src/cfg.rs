//! Conditional-compilation evaluation for the stable backend.
//!
//! The stable backend parses source with `syn` and therefore sees every item in
//! a file, including the ones `rustc` would have discarded: `#[cfg(test)]`
//! modules, platform-specific blocks, and code behind disabled Cargo features.
//! Without evaluation those items produce declarations, call-graph nodes, and
//! taint flows that do not exist in the artifact actually built.
//!
//! This module resolves the active cfg set (target atoms from `rustc --print
//! cfg`, features from the resolved Cargo dependency graph) and evaluates
//! `#[cfg(...)]` attributes against it.
//!
//! Evaluation is tri-state. A predicate we cannot interpret stays `Unknown` and
//! keeps the item enabled, so an unfamiliar cfg shape loses evidence in
//! neither direction; only a definitively false predicate drops code.
//!
//! A bare custom cfg such as `loom` or `tokio_unstable` is false unless
//! something sets it, as it is for `rustc`. What can set it is known: a
//! `--cfg` flag in `RUSTFLAGS` or a Cargo config file, which this module reads,
//! and a package's build script, which can print `cargo:rustc-cfg=NAME`. A
//! custom cfg is `Unknown` only for a package whose build script names it or
//! builds a cfg name at run time.

use std::collections::{BTreeMap, BTreeSet};

use cargo_metadata::Package;
use syn::punctuated::Punctuated;
use syn::{Attribute, Meta, Token};

/// The active conditional-compilation environment: bare atoms such as `unix`
/// plus key/value pairs such as `target_os = "linux"` and `feature = "tls"`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CfgOptions {
    atoms: BTreeSet<String>,
    key_values: BTreeSet<(String, String)>,
    /// Bare cfg names the package's build script may print as `rustc-cfg`.
    build_script_atoms: BTreeSet<String>,
    /// Whether the build script prints a `rustc-cfg` whose name is not a
    /// literal, so any bare custom cfg may be set.
    build_script_dynamic: bool,
    /// Features that only some platform's dependencies turn on, which a
    /// resolve graph for one platform does not show.
    other_platform_features: BTreeSet<String>,
}

/// The complete resolved cfg set of one package, as the dependency cache
/// key hashes it: the host atoms and target keys, the resolved features,
/// the rustflags cfgs, and what the package's build script may set. The
/// sets are BTree-backed, so iteration arrives sorted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CfgFacts {
    pub(crate) atoms: Vec<String>,
    pub(crate) key_values: Vec<(String, String)>,
    pub(crate) build_script_atoms: Vec<String>,
    pub(crate) build_script_dynamic: bool,
}

/// Bare cfg atoms that `rustc` derives from the build rather than from
/// `--print cfg`, so their absence from the host set proves nothing.
const BUILD_DEPENDENT_ATOMS: &[&str] = &["debug_assertions", "proc_macro", "overflow_checks"];

/// The largest build script read for `rustc-cfg` names.
const MAX_BUILD_SCRIPT_BYTES: u64 = 2 * 1024 * 1024;

impl CfgOptions {
    /// Builds the environment from `rustc --print cfg`, falling back to the
    /// atoms we can derive from the host when `rustc` is unavailable.
    pub(crate) fn from_host() -> Self {
        let output = crate::capture_command_output("rustc", &["--print", "cfg"]);
        if output != "unknown" {
            let parsed = Self::from_rustc_cfg_output(&output);
            if !parsed.is_empty() {
                return parsed;
            }
        }
        Self::from_host_constants()
    }

    /// Parses the `key="value"` / `atom` lines emitted by `rustc --print cfg`.
    pub(crate) fn from_rustc_cfg_output(output: &str) -> Self {
        let mut options = Self::default();
        for line in output.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match line.split_once('=') {
                Some((key, value)) => {
                    let value = value.trim().trim_matches('"');
                    options.insert_key_value(key.trim(), value);
                }
                None => options.insert_atom(line),
            }
        }
        options
    }

    /// Derives what we can from the compile-time host constants. Coarser than
    /// `rustc --print cfg`, but enough for the common `unix`/`windows` and
    /// `target_os` gates.
    fn from_host_constants() -> Self {
        let mut options = Self::default();
        options.insert_key_value("target_os", std::env::consts::OS);
        options.insert_key_value("target_arch", std::env::consts::ARCH);
        options.insert_key_value("target_pointer_width", &(usize::BITS as usize).to_string());
        options.insert_key_value(
            "target_endian",
            if cfg!(target_endian = "big") {
                "big"
            } else {
                "little"
            },
        );
        let family = if cfg!(windows) {
            "windows"
        } else if cfg!(unix) {
            "unix"
        } else {
            ""
        };
        if !family.is_empty() {
            options.insert_atom(family);
            options.insert_key_value("target_family", family);
        }
        options
    }

    /// Adds `feature = "..."` entries for the features Cargo actually resolved
    /// for `package`. Falls back to the manifest's `default` feature closure
    /// when the metadata carries no resolve graph (`--no-deps`).
    pub(crate) fn insert_package_features_from_node(
        &mut self,
        package: &Package,
        node: Option<&cargo_metadata::Node>,
    ) {
        let resolved = node.map(|node| {
            node.features
                .iter()
                .map(|feature| feature.to_string())
                .collect::<Vec<String>>()
        });
        // An empty resolved set is an answer, not missing data: a dependency
        // pulled in with `default-features = false` legitimately has no
        // features enabled, and falling back to the manifest's `default`
        // closure there would enable code Cargo never compiled.
        let features = match resolved {
            Some(features) => features,
            None => Self::default_feature_closure(package),
        };
        for feature in features {
            self.insert_key_value("feature", &feature);
        }
    }

    /// Notes the features of `package` that a dependency of another package
    /// turns on for some platforms only (`[target.'cfg(windows)'.dependencies]`).
    pub(crate) fn insert_other_platform_features(
        &mut self,
        package: &Package,
        packages: &[Package],
    ) {
        let mut features = Vec::new();
        for dependency in packages.iter().flat_map(|other| &other.dependencies) {
            if dependency.target.is_none() || dependency.name != *package.name {
                continue;
            }
            features.extend(dependency.features.iter().cloned());
            if dependency.uses_default_features {
                features.push("default".to_string());
            }
        }
        self.other_platform_features = Self::feature_closure(package, features)
            .into_iter()
            .collect();
    }

    /// Expands the manifest's `default` feature transitively. Only used when no
    /// resolve graph is available.
    fn default_feature_closure(package: &Package) -> Vec<String> {
        Self::feature_closure(package, vec!["default".to_string()])
    }

    /// The features `pending` turns on, with those the manifest adds to them.
    fn feature_closure(package: &Package, mut pending: Vec<String>) -> Vec<String> {
        let mut closure = BTreeSet::new();
        while let Some(feature) = pending.pop() {
            if !package.features.contains_key(&feature) || !closure.insert(feature.clone()) {
                continue;
            }
            for dependent in package.features.get(&feature).into_iter().flatten() {
                // `dep:foo` and `foo/bar` activate dependencies, not features of
                // this package, so they never become `feature = "..."` atoms.
                if !dependent.contains(':') && !dependent.contains('/') {
                    pending.push(dependent.clone());
                }
            }
        }
        closure.into_iter().collect()
    }

    /// Adds the `--cfg` flags from `RUSTFLAGS` and from the Cargo config files
    /// under `workspace_root`, which set custom cfgs for every package.
    pub(crate) fn insert_rustflags_cfgs(&mut self, workspace_root: &std::path::Path) {
        let mut words: Vec<String> = Vec::new();
        if let Ok(encoded) = std::env::var("CARGO_ENCODED_RUSTFLAGS") {
            words.extend(encoded.split('\u{1f}').map(str::to_string));
        } else if let Ok(flags) = std::env::var("RUSTFLAGS") {
            words.extend(flags.split_whitespace().map(str::to_string));
        }
        for name in [".cargo/config.toml", ".cargo/config"] {
            let Ok(text) = std::fs::read_to_string(workspace_root.join(name)) else {
                continue;
            };
            // Only the string literals matter: `rustflags` is an array of
            // flags or one string of them, and either way each literal is
            // one or more flag words.
            for literal in quoted_literals(&text) {
                words.extend(literal.split_whitespace().map(str::to_string));
            }
        }
        let mut iter = words.into_iter();
        while let Some(word) = iter.next() {
            let value = if word == "--cfg" {
                iter.next()
            } else {
                word.strip_prefix("--cfg=").map(str::to_string)
            };
            if let Some(value) = value {
                self.insert_cfg_flag(&value);
            }
        }
    }

    /// Adds the cfg a `--cfg` flag names: `name` or `key="value"`.
    fn insert_cfg_flag(&mut self, flag: &str) {
        match flag.split_once('=') {
            Some((key, value)) => self.insert_key_value(key.trim(), value.trim().trim_matches('"')),
            None => self.insert_atom(flag.trim()),
        }
    }

    /// Notes the cfg names the package's build script may set, so they stay
    /// `Unknown` rather than becoming false.
    pub(crate) fn insert_build_script_cfgs(&mut self, package: &Package) {
        let Some(script) = package.targets.iter().find(|target| {
            target
                .kind
                .iter()
                .any(|kind| kind.to_string() == "custom-build")
        }) else {
            return;
        };
        // A build dependency such as autocfg, version_check or rustc_version
        // emits cfgs whose names never appear as `rustc-cfg=` text in the
        // script, so any cfg of such a package may be set.
        if package
            .dependencies
            .iter()
            .any(|dependency| dependency.kind == cargo_metadata::DependencyKind::Build)
        {
            self.build_script_dynamic = true;
            return;
        }
        let path = script.src_path.as_std_path();
        let within_limit = std::fs::metadata(path)
            .map(|metadata| metadata.len() <= MAX_BUILD_SCRIPT_BYTES)
            .unwrap_or(false);
        let text = if within_limit {
            std::fs::read_to_string(path).ok()
        } else {
            None
        };
        match text {
            Some(text) => self.scan_build_script(&text),
            // A build script we cannot read may set anything.
            None => self.build_script_dynamic = true,
        }
    }

    fn scan_build_script(&mut self, text: &str) {
        const NEEDLE: &str = "rustc-cfg=";
        let mut rest = text;
        while let Some(found) = rest.find(NEEDLE) {
            rest = &rest[found + NEEDLE.len()..];
            let name: String = rest
                .chars()
                .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                .collect();
            if name.is_empty() {
                // `rustc-cfg={}` or a name assembled at run time.
                self.build_script_dynamic = true;
            } else {
                self.build_script_atoms.insert(name);
            }
        }
    }

    pub(crate) fn insert_atom(&mut self, atom: &str) {
        self.atoms.insert(atom.to_string());
    }

    pub(crate) fn insert_key_value(&mut self, key: &str, value: &str) {
        self.key_values.insert((key.to_string(), value.to_string()));
    }

    fn is_empty(&self) -> bool {
        self.atoms.is_empty() && self.key_values.is_empty()
    }

    fn contains_atom(&self, atom: &str) -> bool {
        self.atoms.contains(atom)
    }

    /// Whether `atom` may be set by something this evaluation cannot see.
    fn atom_may_be_set(&self, atom: &str) -> bool {
        self.build_script_dynamic
            || self.build_script_atoms.contains(atom)
            || BUILD_DEPENDENT_ATOMS.contains(&atom)
    }

    fn contains_key_value(&self, key: &str, value: &str) -> bool {
        self.key_values
            .contains(&(key.to_string(), value.to_string()))
    }

    /// Whether `key` is one we claim to know the full value set of. Used so an
    /// unlisted `target_os = "redox"` resolves to false rather than unknown,
    /// while a key we never populated (say `tokio_unstable`) stays unknown.
    fn knows_key(&self, key: &str) -> bool {
        self.key_values.iter().any(|(known, _)| known == key)
    }
}

/// One `cfg` predicate. `Unknown` covers shapes we do not interpret, so they
/// can propagate through `all`/`any`/`not` without silently flipping to false.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CfgPredicate {
    Atom(String),
    KeyValue { key: String, value: String },
    All(Vec<CfgPredicate>),
    Any(Vec<CfgPredicate>),
    Not(Box<CfgPredicate>),
    Unknown,
}

impl CfgPredicate {
    fn from_meta(meta: &Meta) -> Self {
        match meta {
            Meta::Path(path) => match path.get_ident() {
                Some(ident) => Self::Atom(ident.to_string()),
                None => Self::Unknown,
            },
            Meta::NameValue(name_value) => {
                let Some(ident) = name_value.path.get_ident() else {
                    return Self::Unknown;
                };
                match &name_value.value {
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(value),
                        ..
                    }) => Self::KeyValue {
                        key: ident.to_string(),
                        value: value.value(),
                    },
                    _ => Self::Unknown,
                }
            }
            Meta::List(list) => {
                let Some(ident) = list.path.get_ident() else {
                    return Self::Unknown;
                };
                let Ok(nested) = list
                    .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    .map(|nested| nested.iter().map(Self::from_meta).collect::<Vec<_>>())
                else {
                    return Self::Unknown;
                };
                match ident.to_string().as_str() {
                    "all" => Self::All(nested),
                    "any" => Self::Any(nested),
                    "not" => match <[Self; 1]>::try_from(nested) {
                        Ok([inner]) => Self::Not(Box::new(inner)),
                        // `not` takes exactly one predicate; anything else is
                        // not something we should guess about.
                        Err(_) => Self::Unknown,
                    },
                    _ => Self::Unknown,
                }
            }
        }
    }

    /// Renders the predicate back to `cfg`-attribute syntax for reporting.
    fn display(&self) -> String {
        match self {
            Self::Atom(atom) => atom.clone(),
            Self::KeyValue { key, value } => format!("{key} = \"{value}\""),
            Self::All(nested) => format!("all({})", Self::display_list(nested)),
            Self::Any(nested) => format!("any({})", Self::display_list(nested)),
            Self::Not(inner) => format!("not({})", inner.display()),
            Self::Unknown => "?".to_string(),
        }
    }

    fn display_list(nested: &[Self]) -> String {
        nested
            .iter()
            .map(Self::display)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The conjunction of every `#[cfg(...)]` attribute written on one item. An
/// empty expression means unconditional.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CfgExpr {
    predicates: Vec<CfgPredicate>,
}

impl CfgExpr {
    pub(crate) fn from_attrs(attrs: &[Attribute]) -> Self {
        let mut predicates = Vec::new();
        for attr in attrs {
            if !attr.path().is_ident("cfg") {
                continue;
            }
            match attr.parse_args::<Meta>() {
                Ok(meta) => predicates.push(CfgPredicate::from_meta(&meta)),
                // A `cfg` we cannot even parse must not drop the item.
                Err(_) => predicates.push(CfgPredicate::Unknown),
            }
        }
        Self { predicates }
    }

    /// The gate as written, for attaching to emitted evidence.
    pub(crate) fn display(&self) -> Option<String> {
        if self.predicates.is_empty() {
            return None;
        }
        Some(
            self.predicates
                .iter()
                .map(CfgPredicate::display)
                .collect::<Vec<_>>()
                .join(" && "),
        )
    }
}

/// Tri-state evaluation result. `Unknown` is treated as enabled by callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CfgOutcome {
    True,
    False,
    Unknown,
}

impl CfgOutcome {
    fn negate(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }
}

/// The `target_os` values whose builds have `unix` set. Another value says
/// nothing about it, except `windows`.
const UNIX_SYSTEMS: &[&str] = &[
    "android",
    "dragonfly",
    "freebsd",
    "illumos",
    "ios",
    "linux",
    "macos",
    "netbsd",
    "openbsd",
    "solaris",
    "tvos",
    "visionos",
    "watchos",
];

/// The target keys that have one value in a build.
const SINGLE_VALUED_KEYS: &[&str] = &[
    "target_arch",
    "target_endian",
    "target_env",
    "target_os",
    "target_pointer_width",
    "target_vendor",
];

/// The most combinations of target facts that are tried to show that a
/// predicate holds on no target.
const MAX_TARGETS_TRIED: usize = 1024;

/// What the evaluation takes for the target of the build.
#[derive(Clone, Copy)]
enum Target<'t> {
    /// The target the analysis runs for.
    Host,
    /// Any target: a fact about it is neither true nor false.
    Any,
    /// A target with the facts chosen here.
    Assumed(&'t AssumedTarget),
}

/// One choice of the target facts a predicate names. A key with one value in a
/// build has its value under the key, and every other fact is a flag under its
/// name, `true` or `false`.
type AssumedTarget = BTreeMap<String, String>;

/// The name of the flag for a fact that is not a single-valued key.
fn flag_name(key: &str, value: &str) -> String {
    format!("{key}={value}")
}

/// Whether the target facts of `assumed` make an atom or a key true. `None`
/// when they do not tell.
fn assumed_fact(assumed: &AssumedTarget, key: &str, value: Option<&str>) -> Option<bool> {
    let system = assumed.get("target_os").map(String::as_str);
    match (key, value) {
        ("windows", None) | ("target_family", Some("windows")) => {
            system.map(|system| system == "windows")
        }
        ("unix", None) | ("target_family", Some("unix")) => match system? {
            "windows" | OTHER_SYSTEM => Some(false),
            OTHER_UNIX => Some(true),
            system => UNIX_SYSTEMS.contains(&system).then_some(true),
        },
        (key, Some(value)) if SINGLE_VALUED_KEYS.contains(&key) => {
            assumed.get(key).map(|known| known == value)
        }
        (key, value) => assumed
            .get(&flag_name(key, value.unwrap_or_default()))
            .map(|flag| flag == "true"),
    }
}

/// Stand for the systems a predicate does not name.
const OTHER_UNIX: &str = "<another unix>";
const OTHER_SYSTEM: &str = "<neither unix nor windows>";
const OTHER_VALUE: &str = "<another value>";

/// Whether an atom is a fact about the target or the profile of the build.
fn is_target_atom(atom: &str) -> bool {
    matches!(atom, "unix" | "windows")
        || atom.starts_with("target_")
        || BUILD_DEPENDENT_ATOMS.contains(&atom)
}

/// A file name a `mod` item can have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PathCandidate {
    /// The value of a `path` attribute, `None` for the name of the module.
    pub(crate) path: Option<String>,
    /// The `path` applies on no target.
    pub(crate) off: bool,
}

/// Evaluates `CfgExpr` against a resolved environment.
///
/// `test_enabled` mirrors `--include-tests`: with tests excluded, `cfg(test)`
/// is definitively false, which is what removes inline `#[cfg(test)] mod tests`
/// blocks from the evidence.
#[derive(Debug, Clone)]
pub(crate) struct CfgEvaluator {
    options: CfgOptions,
    test_enabled: bool,
}

impl CfgEvaluator {
    pub(crate) fn new(options: CfgOptions, test_enabled: bool) -> Self {
        Self {
            options,
            test_enabled,
        }
    }

    /// Whether `cfg(test)` evaluates true, as `--include-tests` set it.
    pub(crate) fn test_included(&self) -> bool {
        self.test_enabled
    }

    /// The complete resolved cfg set, as the dependency cache key hashes it.
    pub(crate) fn cfg_facts(&self) -> CfgFacts {
        let mut key_values: Vec<(String, String)> =
            self.options.key_values.iter().cloned().collect();
        key_values.sort();
        CfgFacts {
            atoms: self.options.atoms.iter().cloned().collect(),
            key_values,
            build_script_atoms: self.options.build_script_atoms.iter().cloned().collect(),
            build_script_dynamic: self.options.build_script_dynamic,
        }
    }

    /// An evaluator that keeps everything, for callers that opt out of cfg
    /// filtering.
    #[cfg(test)]
    pub(crate) fn permissive() -> Self {
        Self {
            options: CfgOptions::default(),
            test_enabled: true,
        }
    }

    /// The `#[path = "..."]` an item carries, whether written directly or
    /// through `#[cfg_attr(predicate, path = "...")]` with a predicate that is
    /// not definitively false.
    pub(crate) fn path_attr(&self, attrs: &[Attribute]) -> Option<String> {
        let mut effective = Vec::new();
        for attr in attrs {
            self.expand_cfg_attr(attr.meta.clone(), &mut effective);
        }
        effective.into_iter().find_map(|meta| match meta {
            Meta::NameValue(name_value) if name_value.path.is_ident("path") => {
                match name_value.value {
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(value),
                        ..
                    }) => Some(value.value()),
                    _ => None,
                }
            }
            _ => None,
        })
    }

    /// The `path = "..."` targets of `#[cfg_attr(predicate, path = ...)]`
    /// attributes whose predicate is definitively false on this host: files
    /// the crate never compiles here, however the item around them is gated.
    ///
    /// Only direct `path` attributes under a rejected predicate are
    /// reported; a `cfg_attr` nested under another rejected predicate is
    /// unreachable and says nothing about this host, and a predicate that is
    /// merely unknown may hold somewhere else.
    pub(crate) fn rejected_cfg_attr_paths(&self, attrs: &[Attribute]) -> Vec<String> {
        let mut rejected = Vec::new();
        for attr in attrs {
            let Meta::List(list) = &attr.meta else {
                continue;
            };
            if !list.path.is_ident("cfg_attr") {
                continue;
            }
            let Ok(nested) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                continue;
            };
            let mut nested = nested.into_iter();
            let Some(predicate) = nested.next() else {
                continue;
            };
            if self.evaluate(&CfgPredicate::from_meta(&predicate), Target::Host)
                != CfgOutcome::False
            {
                continue;
            }
            for applied in nested {
                if let Meta::NameValue(name_value) = &applied
                    && name_value.path.is_ident("path")
                    && let syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(value),
                        ..
                    }) = &name_value.value
                {
                    rejected.push(value.value());
                }
            }
        }
        rejected
    }

    /// Every file name a `mod` item can have on some target. The result does
    /// not depend on the host, unlike that of [`Self::path_attr`].
    pub(crate) fn path_candidates(&self, attrs: &[Attribute]) -> Vec<PathCandidate> {
        let mut candidates = Vec::new();
        // Whether an earlier `path` applies on every target.
        let mut decided = false;
        for attr in attrs {
            self.push_path_candidates(
                attr.meta.clone(),
                CfgOutcome::True,
                &mut decided,
                &mut candidates,
            );
        }
        if !decided {
            candidates.push(PathCandidate {
                path: None,
                off: false,
            });
        }
        candidates
    }

    fn push_path_candidates(
        &self,
        meta: Meta,
        applies: CfgOutcome,
        decided: &mut bool,
        candidates: &mut Vec<PathCandidate>,
    ) {
        match &meta {
            Meta::NameValue(name_value) if name_value.path.is_ident("path") => {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(value),
                    ..
                }) = &name_value.value
                {
                    candidates.push(PathCandidate {
                        path: Some(value.value()),
                        off: *decided || applies == CfgOutcome::False,
                    });
                    *decided |= applies == CfgOutcome::True;
                }
            }
            Meta::List(list) if list.path.is_ident("cfg_attr") => {
                let Ok(nested) =
                    list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                else {
                    return;
                };
                let mut nested = nested.into_iter();
                let Some(predicate) = nested.next() else {
                    return;
                };
                let applies = match (
                    applies,
                    self.evaluate(&CfgPredicate::from_meta(&predicate), Target::Any),
                ) {
                    (CfgOutcome::False, _) | (_, CfgOutcome::False) => CfgOutcome::False,
                    (CfgOutcome::True, CfgOutcome::True) => CfgOutcome::True,
                    _ => CfgOutcome::Unknown,
                };
                for applied in nested {
                    self.push_path_candidates(applied, applies, decided, candidates);
                }
            }
            _ => {}
        }
    }

    /// Replaces a `cfg_attr(predicate, a, b)` by the attributes it applies
    /// when the predicate holds, recursively; any other attribute is kept.
    fn expand_cfg_attr(&self, meta: Meta, out: &mut Vec<Meta>) {
        let Meta::List(list) = &meta else {
            out.push(meta);
            return;
        };
        if !list.path.is_ident("cfg_attr") {
            out.push(meta);
            return;
        }
        let Ok(nested) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
        else {
            return;
        };
        let mut nested = nested.into_iter();
        let Some(predicate) = nested.next() else {
            return;
        };
        if self.evaluate(&CfgPredicate::from_meta(&predicate), Target::Host) == CfgOutcome::False {
            return;
        }
        for applied in nested {
            self.expand_cfg_attr(applied, out);
        }
    }

    /// The attributes that apply, with every `cfg_attr` replaced by what it
    /// adds.
    pub(crate) fn applied_attrs(&self, attrs: &[Attribute]) -> Vec<Meta> {
        let mut applied = Vec::new();
        for attr in attrs {
            self.expand_cfg_attr(attr.meta.clone(), &mut applied);
        }
        applied
    }

    pub(crate) fn attrs_enabled(&self, attrs: &[Attribute]) -> bool {
        self.is_enabled(&CfgExpr::from_attrs(attrs))
    }

    pub(crate) fn is_enabled(&self, expr: &CfgExpr) -> bool {
        expr.predicates
            .iter()
            .all(|predicate| self.evaluate(predicate, Target::Host) != CfgOutcome::False)
    }

    /// Whether the attributes turn an item off for every target, not only the
    /// host: with the target atoms, the `target_*` keys and what depends on the
    /// build profile left undecided, the predicate is still false. A feature or
    /// a custom cfg that is not set is off wherever the crate is built;
    /// `#[cfg(windows)]` is off on a Linux host only. Facts that exclude each
    /// other, as in `all(unix, windows)`, are off everywhere too. The answer is
    /// the same on every host.
    pub(crate) fn attrs_disabled_on_every_target(&self, attrs: &[Attribute]) -> bool {
        let predicate = CfgPredicate::All(CfgExpr::from_attrs(attrs).predicates);
        self.evaluate(&predicate, Target::Any) == CfgOutcome::False
            || self.contradicts_itself(&predicate)
    }

    /// The same evaluation of a build with, or without, `cfg(test)`.
    pub(crate) fn with_test(&self, test_enabled: bool) -> Self {
        Self {
            options: self.options.clone(),
            test_enabled,
        }
    }

    /// Whether the predicate is false for every choice of the target facts it
    /// names. One that names too many is not decided.
    fn contradicts_itself(&self, predicate: &CfgPredicate) -> bool {
        let mut choices: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        self.collect_target_facts(predicate, &mut choices);
        let combinations = choices
            .values()
            .try_fold(1usize, |total, values| total.checked_mul(values.len()));
        // Without a target fact there is nothing to try.
        if choices.is_empty() || combinations.is_none_or(|total| total > MAX_TARGETS_TRIED) {
            return false;
        }
        let mut targets = vec![AssumedTarget::new()];
        for (key, values) in &choices {
            targets = targets
                .iter()
                .flat_map(|target| {
                    values.iter().map(|value| {
                        let mut target = target.clone();
                        target.insert(key.clone(), value.clone());
                        target
                    })
                })
                .collect();
        }
        targets
            .iter()
            .all(|target| self.evaluate(predicate, Target::Assumed(target)) == CfgOutcome::False)
    }

    /// Collects the target facts a predicate names, each with the values to
    /// try for it.
    fn collect_target_facts(
        &self,
        predicate: &CfgPredicate,
        choices: &mut BTreeMap<String, BTreeSet<String>>,
    ) {
        let (key, value) = match predicate {
            CfgPredicate::Atom(atom) if is_target_atom(atom) => (atom.as_str(), None),
            CfgPredicate::KeyValue { key, value }
                if key != "feature" && self.is_target_key(key) =>
            {
                (key.as_str(), Some(value.as_str()))
            }
            CfgPredicate::All(nested) | CfgPredicate::Any(nested) => {
                for inner in nested {
                    self.collect_target_facts(inner, choices);
                }
                return;
            }
            CfgPredicate::Not(inner) => return self.collect_target_facts(inner, choices),
            _ => return,
        };
        let is_system = matches!(
            (key, value),
            ("unix" | "windows", None)
                | ("target_os", Some(_))
                | ("target_family", Some("unix" | "windows"))
        );
        let (key, values) = if is_system {
            let named = value.filter(|_| key == "target_os");
            let values = ["windows", OTHER_UNIX, OTHER_SYSTEM];
            (
                "target_os".to_string(),
                values.into_iter().chain(named).collect::<Vec<_>>(),
            )
        } else if SINGLE_VALUED_KEYS.contains(&key) {
            let values = [OTHER_VALUE];
            (key.to_string(), values.into_iter().chain(value).collect())
        } else {
            (
                flag_name(key, value.unwrap_or_default()),
                vec!["true", "false"],
            )
        };
        choices
            .entry(key)
            .or_default()
            .extend(values.into_iter().map(str::to_string));
    }

    fn is_target_key(&self, key: &str) -> bool {
        key.starts_with("target_") || self.options.knows_key(key)
    }

    fn evaluate(&self, predicate: &CfgPredicate, target: Target<'_>) -> CfgOutcome {
        let on_target = |key: &str, value: Option<&str>| match target {
            Target::Assumed(assumed) => match assumed_fact(assumed, key, value) {
                Some(true) => CfgOutcome::True,
                Some(false) => CfgOutcome::False,
                None => CfgOutcome::Unknown,
            },
            _ => CfgOutcome::Unknown,
        };
        let any_target = !matches!(target, Target::Host);
        match predicate {
            CfgPredicate::Atom(atom) if any_target && is_target_atom(atom) => on_target(atom, None),
            CfgPredicate::KeyValue { key, value } if any_target && key == "feature" => {
                if self.options.other_platform_features.contains(value) {
                    CfgOutcome::Unknown
                } else if self.options.contains_key_value(key, value) {
                    CfgOutcome::True
                } else {
                    CfgOutcome::False
                }
            }
            CfgPredicate::KeyValue { key, value } if any_target && self.is_target_key(key) => {
                on_target(key, Some(value))
            }
            CfgPredicate::Atom(atom) => match atom.as_str() {
                "test" | "doctest" => {
                    if self.test_enabled {
                        CfgOutcome::True
                    } else {
                        CfgOutcome::False
                    }
                }
                // `unix`/`windows` and the other target atoms are fully
                // enumerated by `rustc --print cfg`, so absence means false.
                "unix" | "windows" => {
                    if self.options.contains_atom(atom) {
                        CfgOutcome::True
                    } else {
                        CfgOutcome::False
                    }
                }
                _ => {
                    if self.options.contains_atom(atom) {
                        CfgOutcome::True
                    } else if self.options.atom_may_be_set(atom) {
                        // A build script prints this name, or builds names at
                        // run time, so the build may set it.
                        CfgOutcome::Unknown
                    } else {
                        // Nothing set this custom cfg, so it is false, as it
                        // is for `rustc`.
                        CfgOutcome::False
                    }
                }
            },
            CfgPredicate::KeyValue { key, value } => {
                if self.options.contains_key_value(key, value) {
                    CfgOutcome::True
                } else if key == "feature" || self.options.knows_key(key) {
                    // Features come from the resolved graph and target keys from
                    // rustc, so both value sets are complete.
                    CfgOutcome::False
                } else {
                    CfgOutcome::Unknown
                }
            }
            CfgPredicate::All(nested) => {
                let mut outcome = CfgOutcome::True;
                for inner in nested {
                    match self.evaluate(inner, target) {
                        CfgOutcome::False => return CfgOutcome::False,
                        CfgOutcome::Unknown => outcome = CfgOutcome::Unknown,
                        CfgOutcome::True => {}
                    }
                }
                outcome
            }
            CfgPredicate::Any(nested) => {
                let mut outcome = CfgOutcome::False;
                for inner in nested {
                    match self.evaluate(inner, target) {
                        CfgOutcome::True => return CfgOutcome::True,
                        CfgOutcome::Unknown => outcome = CfgOutcome::Unknown,
                        CfgOutcome::False => {}
                    }
                }
                outcome
            }
            CfgPredicate::Not(inner) => self.evaluate(inner, target).negate(),
            CfgPredicate::Unknown => CfgOutcome::Unknown,
        }
    }
}

/// The text of every single- or double-quoted literal in `text`, in order.
fn quoted_literals(text: &str) -> Vec<String> {
    let mut literals = Vec::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '"' && ch != '\'' {
            continue;
        }
        let mut literal = String::new();
        for inner in chars.by_ref() {
            if inner == ch {
                break;
            }
            literal.push(inner);
        }
        literals.push(literal);
    }
    literals
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evaluator(test_enabled: bool) -> CfgEvaluator {
        let mut options = CfgOptions::default();
        options.insert_atom("unix");
        options.insert_key_value("target_os", "linux");
        options.insert_key_value("target_family", "unix");
        options.insert_key_value("feature", "tls");
        CfgEvaluator::new(options, test_enabled)
    }

    fn enabled(source: &str, test_enabled: bool) -> bool {
        let item: syn::ItemFn = syn::parse_str(source).expect("fixture parses");
        evaluator(test_enabled).attrs_enabled(&item.attrs)
    }

    #[test]
    fn unconditional_items_stay_enabled() {
        assert!(enabled("fn plain() {}", false));
    }

    #[test]
    fn test_gate_follows_include_tests() {
        assert!(!enabled("#[cfg(test)] fn gated() {}", false));
        assert!(enabled("#[cfg(test)] fn gated() {}", true));
    }

    #[test]
    fn active_and_inactive_targets_are_distinguished() {
        assert!(enabled("#[cfg(unix)] fn gated() {}", false));
        assert!(!enabled("#[cfg(windows)] fn gated() {}", false));
        assert!(enabled(
            r#"#[cfg(target_os = "linux")] fn gated() {}"#,
            false
        ));
        assert!(!enabled(
            r#"#[cfg(target_os = "macos")] fn gated() {}"#,
            false
        ));
    }

    #[test]
    fn features_resolve_against_the_active_set() {
        assert!(enabled(r#"#[cfg(feature = "tls")] fn gated() {}"#, false));
        assert!(!enabled(r#"#[cfg(feature = "ldap")] fn gated() {}"#, false));
    }

    #[test]
    fn combinators_compose() {
        assert!(enabled(
            r#"#[cfg(all(unix, feature = "tls"))] fn gated() {}"#,
            false
        ));
        assert!(!enabled(
            r#"#[cfg(all(unix, feature = "ldap"))] fn gated() {}"#,
            false
        ));
        assert!(enabled(
            r#"#[cfg(any(windows, feature = "tls"))] fn gated() {}"#,
            false
        ));
        assert!(!enabled("#[cfg(any(windows, test))] fn gated() {}", false));
        assert!(enabled("#[cfg(not(windows))] fn gated() {}", false));
        assert!(!enabled("#[cfg(not(unix))] fn gated() {}", false));
    }

    #[test]
    fn stacked_cfg_attrs_are_conjunctive() {
        assert!(!enabled(
            r#"#[cfg(unix)] #[cfg(feature = "ldap")] fn gated() {}"#,
            false
        ));
    }

    #[test]
    fn unset_custom_cfgs_are_false() {
        // Nothing set `loom` or `tokio_unstable`, so they are false, and a
        // negation is true, as for `rustc`.
        assert!(!enabled("#[cfg(loom)] fn gated() {}", false));
        assert!(!enabled("#[cfg(all(test, loom))] fn gated() {}", true));
        assert!(!enabled("#[cfg(tokio_unstable)] fn gated() {}", false));
        assert!(enabled("#[cfg(not(tokio_unstable))] fn gated() {}", false));
    }

    #[test]
    fn a_custom_cfg_set_by_a_flag_is_true() {
        let mut options = CfgOptions::default();
        options.insert_cfg_flag("loom");
        options.insert_cfg_flag("backend=\"fast\"");
        let evaluator = CfgEvaluator::new(options, false);
        let item: syn::ItemFn = syn::parse_str("#[cfg(loom)] fn gated() {}").unwrap();
        assert!(evaluator.attrs_enabled(&item.attrs));
        let item: syn::ItemFn = syn::parse_str("#[cfg(not(loom))] fn gated() {}").unwrap();
        assert!(!evaluator.attrs_enabled(&item.attrs));
        let item: syn::ItemFn = syn::parse_str("#[cfg(backend = \"fast\")] fn gated() {}").unwrap();
        assert!(evaluator.attrs_enabled(&item.attrs));
    }

    #[test]
    fn rustflags_in_a_config_file_set_custom_cfgs() {
        let dir = std::env::temp_dir().join(format!("rusi-cfg-flags-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".cargo")).unwrap();
        std::fs::write(
            dir.join(".cargo/config.toml"),
            "[build]\nrustflags = [\"--cfg\", \"tokio_unstable\", \"--cfg=loom\"]\n",
        )
        .unwrap();
        let mut options = CfgOptions::default();
        options.insert_rustflags_cfgs(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(options.contains_atom("tokio_unstable"));
        assert!(options.contains_atom("loom"));
    }

    #[test]
    fn a_package_with_build_dependencies_may_set_any_cfg() {
        let dir = std::env::temp_dir().join(format!("rusi-cfg-build-deps-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("build.rs");
        std::fs::write(
            &script,
            "fn main() { autocfg::new().emit_has_type(\"i128\"); }",
        )
        .unwrap();
        let package: Package = serde_json::from_value(serde_json::json!({
            "name": "uses-autocfg",
            "version": "0.1.0",
            "id": "uses-autocfg 0.1.0",
            "dependencies": [{
                "name": "autocfg",
                "req": "^1",
                "kind": "build",
                "optional": false,
                "uses_default_features": true,
                "features": [],
                "rename": null,
                "target": null,
                "source": null,
                "registry": null,
                "path": null
            }],
            "targets": [{
                "name": "build-script-build",
                "kind": ["custom-build"],
                "crate_types": ["bin"],
                "src_path": script.to_str().unwrap(),
                "edition": "2021",
                "doctest": false,
                "test": false,
                "doc": false
            }],
            "features": {},
            "manifest_path": dir.join("Cargo.toml").to_str().unwrap(),
            "edition": "2021",
            "metadata": null,
            "publish": null,
            "authors": [],
            "categories": [],
            "keywords": [],
            "source": null,
            "license": null,
            "license_file": null,
            "description": null,
            "readme": null,
            "repository": null,
            "homepage": null,
            "documentation": null,
            "links": null,
            "default_run": null,
            "rust_version": null
        }))
        .unwrap();
        let mut options = CfgOptions::default();
        options.insert_build_script_cfgs(&package);
        let evaluator = CfgEvaluator::new(options, false);
        let item: syn::ItemFn = syn::parse_str("#[cfg(has_i128)] fn gated() {}").unwrap();
        assert!(evaluator.attrs_enabled(&item.attrs));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_build_script_can_set_the_cfgs_it_names() {
        let mut options = CfgOptions::default();
        options.scan_build_script("println!(\"cargo:rustc-cfg=has_thing\");");
        let evaluator = CfgEvaluator::new(options.clone(), false);
        let named: syn::ItemFn = syn::parse_str("#[cfg(has_thing)] fn gated() {}").unwrap();
        let other: syn::ItemFn = syn::parse_str("#[cfg(loom)] fn gated() {}").unwrap();
        assert!(evaluator.attrs_enabled(&named.attrs));
        assert!(!evaluator.attrs_enabled(&other.attrs));

        // A name assembled at run time could be anything.
        options.scan_build_script("println!(\"cargo:rustc-cfg={}\", name);");
        let evaluator = CfgEvaluator::new(options, false);
        assert!(evaluator.attrs_enabled(&other.attrs));
    }

    #[test]
    fn build_dependent_atoms_stay_unknown() {
        assert!(enabled("#[cfg(debug_assertions)] fn gated() {}", false));
        assert!(enabled(
            "#[cfg(not(debug_assertions))] fn gated() {}",
            false
        ));
    }

    #[test]
    fn unknown_key_values_keep_the_item() {
        assert!(enabled(r#"#[cfg(nightly = "yes")] fn gated() {}"#, false));
    }

    #[test]
    fn unknown_does_not_mask_a_definite_false() {
        assert!(!enabled(
            "#[cfg(all(debug_assertions, windows))] fn gated() {}",
            false
        ));
        assert!(enabled(
            "#[cfg(any(debug_assertions, windows))] fn gated() {}",
            false
        ));
    }

    #[test]
    fn only_target_independent_gates_disable_an_item_everywhere() {
        let disabled = |source: &str| {
            let item: syn::ItemFn = syn::parse_str(source).expect("fixture parses");
            evaluator(false).attrs_disabled_on_every_target(&item.attrs)
        };
        assert!(disabled(r#"#[cfg(feature = "ldap")] fn gated() {}"#));
        assert!(disabled("#[cfg(loom)] fn gated() {}"));
        assert!(disabled("#[cfg(test)] fn gated() {}"));
        assert!(disabled("#[cfg(all(windows, loom))] fn gated() {}"));
        assert!(!disabled("#[cfg(windows)] fn gated() {}"));
        assert!(!disabled(r#"#[cfg(target_os = "macos")] fn gated() {}"#));
        assert!(!disabled("#[cfg(any(windows, loom))] fn gated() {}"));
        assert!(!disabled("fn gated() {}"));
        assert!(disabled("#[cfg(any())] fn gated() {}"));
        assert!(disabled(
            r#"#[cfg(all(windows, feature = "ldap"))] fn gated() {}"#
        ));
        assert!(!disabled("#[cfg(not(debug_assertions))] fn gated() {}"));
        assert!(!disabled("#[cfg(target_thread_local)] fn gated() {}"));
    }

    #[test]
    fn a_gate_off_on_every_target_is_the_same_on_every_host() {
        let hosts = [
            "debug_assertions\npanic=\"unwind\"\ntarget_family=\"unix\"\ntarget_os=\"linux\"\nunix",
            "debug_assertions\ntarget_family=\"unix\"\ntarget_os=\"macos\"\ntarget_vendor=\"apple\"\nunix",
            "target_env=\"msvc\"\ntarget_family=\"windows\"\ntarget_os=\"windows\"\nwindows",
            // The constants that stand in for a missing rustc.
            "target_os=\"linux\"",
        ];
        for (gate, off) in [
            ("unix", false),
            ("windows", false),
            ("not(unix)", false),
            (r#"target_os = "linux""#, false),
            (r#"not(target_os = "linux")"#, false),
            (r#"target_vendor = "apple""#, false),
            ("not(debug_assertions)", false),
            (r#"any(windows, feature = "off")"#, false),
            (r#"feature = "off""#, true),
            ("test", true),
            ("any()", true),
            (r#"all(windows, feature = "off")"#, true),
            (r#"all(unix, feature = "off")"#, true),
        ] {
            let module: syn::ItemMod = syn::parse_str(&format!(
                "#[cfg({gate})] #[cfg_attr({gate}, path = \"gated.rs\")] mod gated;"
            ))
            .expect("fixture parses");
            for host in hosts {
                let evaluator = CfgEvaluator::new(CfgOptions::from_rustc_cfg_output(host), false);
                assert_eq!(
                    evaluator.attrs_disabled_on_every_target(&module.attrs),
                    off,
                    "{gate} on {host}"
                );
                assert_eq!(
                    evaluator.path_candidates(&module.attrs),
                    [
                        PathCandidate {
                            path: Some("gated.rs".to_string()),
                            off,
                        },
                        PathCandidate {
                            path: None,
                            off: false,
                        },
                    ],
                    "{gate} on {host}"
                );
            }
        }
    }

    #[test]
    fn target_facts_that_exclude_each_other_are_off_everywhere() {
        for (gate, off) in [
            ("all(unix, windows)", true),
            (r#"all(windows, target_os = "linux")"#, true),
            (r#"all(target_os = "linux", target_os = "macos")"#, true),
            (r#"all(target_os = "macos", not(unix))"#, true),
            (r#"all(target_arch = "x86", target_arch = "arm")"#, true),
            (r#"all(target_family = "unix", windows)"#, true),
            ("all(debug_assertions, not(debug_assertions))", true),
            ("not(any(unix, not(unix)))", true),
            // A browser build is neither, and WASI has its own system.
            ("not(any(unix, windows))", false),
            (r#"all(unix, target_os = "linux")"#, false),
            (r#"all(unix, not(target_os = "linux"))"#, false),
            (r#"any(target_os = "linux", target_os = "macos")"#, false),
            // Whether an unknown system is a Unix is not known.
            (r#"all(unix, target_os = "new_system")"#, false),
            (r#"all(target_os = "linux", target_arch = "arm")"#, false),
            // One target can have several of these.
            (
                r#"all(target_feature = "sse", target_feature = "avx")"#,
                false,
            ),
            // Not a fact this evaluation knows.
            ("all(unix, some_flag, not(windows))", true),
            (r#"all(unix, custom = "a", custom = "b")"#, false),
        ] {
            for host in [
                "target_os=\"linux\"\nunix",
                "target_os=\"windows\"\nwindows",
            ] {
                let evaluator = CfgEvaluator::new(CfgOptions::from_rustc_cfg_output(host), false);
                let item: syn::ItemFn = syn::parse_str(&format!("#[cfg({gate})] fn gated() {{}}"))
                    .expect("fixture parses");
                assert_eq!(
                    evaluator.attrs_disabled_on_every_target(&item.attrs),
                    off,
                    "{gate}"
                );
            }
        }
        let item: syn::ItemFn =
            syn::parse_str("#[cfg(unix)] #[cfg(windows)] fn gated() {}").expect("fixture parses");
        assert!(evaluator(false).attrs_disabled_on_every_target(&item.attrs));
    }

    #[test]
    fn a_path_that_always_applies_leaves_no_other_candidate() {
        let module: syn::ItemMod =
            syn::parse_str(r#"#[path = "a.rs"] #[cfg_attr(unix, path = "b.rs")] mod sys;"#)
                .unwrap();
        assert_eq!(
            evaluator(false).path_candidates(&module.attrs),
            [("a.rs", false), ("b.rs", true)].map(|(path, off)| PathCandidate {
                path: Some(path.to_string()),
                off,
            })
        );
    }

    #[test]
    fn cfg_attr_path_follows_an_active_predicate() {
        let module: syn::ItemMod = syn::parse_str(
            r#"#[cfg_attr(unix, path = "unix.rs")] #[cfg_attr(windows, path = "windows.rs")] mod sys;"#,
        )
        .unwrap();
        assert_eq!(
            evaluator(false).path_attr(&module.attrs).as_deref(),
            Some("unix.rs")
        );
        let plain: syn::ItemMod = syn::parse_str(r#"#[path = "plain.rs"] mod sys;"#).unwrap();
        assert_eq!(
            evaluator(false).path_attr(&plain.attrs).as_deref(),
            Some("plain.rs")
        );
        let none: syn::ItemMod = syn::parse_str("mod sys;").unwrap();
        assert_eq!(evaluator(false).path_attr(&none.attrs), None);
        let nested: syn::ItemMod = syn::parse_str(
            r#"#[cfg_attr(unix, cfg_attr(feature = "tls", path = "tls.rs"))] mod sys;"#,
        )
        .unwrap();
        assert_eq!(
            evaluator(false).path_attr(&nested.attrs).as_deref(),
            Some("tls.rs")
        );
    }

    #[test]
    fn rejected_cfg_attr_paths_name_only_the_definitively_rejected_targets() {
        // `unix` holds, so its target is the active path; `windows` and the
        // never-set custom cfg are definitively false, and an unknown
        // predicate may hold somewhere else.
        let module: syn::ItemMod = syn::parse_str(
            r#"#[cfg_attr(unix, path = "unix.rs")]
               #[cfg_attr(windows, path = "windows.rs")]
               #[cfg_attr(loom, path = "loom.rs")]
               #[cfg_attr(nightly = "yes", path = "nightly.rs")]
               mod sys;"#,
        )
        .unwrap();
        assert_eq!(
            evaluator(false).rejected_cfg_attr_paths(&module.attrs),
            vec!["windows.rs".to_string(), "loom.rs".to_string()]
        );
        // A plain `#[path]` is not a cfg_attr, and an item without
        // attributes rejects nothing.
        let plain: syn::ItemMod = syn::parse_str(r#"#[path = "plain.rs"] mod sys;"#).unwrap();
        assert!(
            evaluator(false)
                .rejected_cfg_attr_paths(&plain.attrs)
                .is_empty()
        );
        let none: syn::ItemMod = syn::parse_str("mod sys;").unwrap();
        assert!(
            evaluator(false)
                .rejected_cfg_attr_paths(&none.attrs)
                .is_empty()
        );
    }

    #[test]
    fn rustc_cfg_output_is_parsed() {
        let options = CfgOptions::from_rustc_cfg_output(
            "unix\ntarget_os=\"linux\"\ntarget_pointer_width=\"64\"\n",
        );
        assert!(options.contains_atom("unix"));
        assert!(options.contains_key_value("target_os", "linux"));
        assert!(options.contains_key_value("target_pointer_width", "64"));
    }

    #[test]
    fn gate_display_round_trips() {
        let item: syn::ItemFn =
            syn::parse_str(r#"#[cfg(all(unix, not(feature = "ldap")))] fn gated() {}"#)
                .expect("fixture parses");
        assert_eq!(
            CfgExpr::from_attrs(&item.attrs).display().as_deref(),
            Some("all(unix, not(feature = \"ldap\"))")
        );
    }
}
