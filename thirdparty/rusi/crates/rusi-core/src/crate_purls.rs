//! Which crate a name in the analyzed code stands for.
//!
//! The same name means different crates in different packages: a dependency can
//! be renamed in the manifest, a library can have another name than its
//! package, and two versions of one crate can be used side by side. The
//! resolve graph of `cargo metadata` answers all three, so a name is always
//! looked up for the package whose code uses it.
//!
//! A name the graph does not list is not a crate. It is usually a type whose
//! path lost its root (`Time::At` of a local `enum Time`), so it gets no purl.

use std::collections::{BTreeMap, BTreeSet};

use cargo_metadata::{DependencyKind, Metadata, NodeDep, Package, PackageId};

use crate::cfg::CfgEvaluator;
use crate::{HashMap, HashSet, PackageContext, build_cargo_purl, resolve_package_purl};

/// The backend a call graph comes from, which decides how its names are
/// spelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameStyle {
    /// Paths as the source writes them: the first segment is the name the
    /// manifest gives the dependency.
    Source,
    /// Paths as rustc prints them: the first segment is the name of the
    /// library, whichever package of the graph brought it in.
    Compiler,
}

/// The packages a name may stand for, by package name and version.
type Candidates<'m> = BTreeSet<(&'m str, String)>;

/// The purl the candidates agree on: exact for a single package, without a
/// version for several versions of one package, and empty otherwise.
fn agreed_purl(candidates: &Candidates<'_>) -> String {
    let mut packages = candidates.iter();
    let Some((name, version)) = packages.next() else {
        return String::new();
    };
    if candidates.len() == 1 {
        return build_cargo_purl(name, Some(version));
    }
    if packages.all(|(other, _)| other == name) {
        return build_cargo_purl(name, None);
    }
    String::new()
}

/// What one dependency name of a package stands for.
#[derive(Debug, Clone)]
struct Dependency {
    purl: String,
    /// The package, when the name stands for exactly one.
    package: Option<PackageId>,
}

/// The names one package's code can use for a crate.
#[derive(Debug, Default)]
struct PackageNames {
    purl: String,
    /// The crate names of the package's own Cargo targets.
    targets: HashSet<String>,
    /// The dependencies by the name the code uses. `None` without a resolve
    /// graph.
    dependencies: Option<BTreeMap<String, Dependency>>,
    /// The dependencies by package name, for a path that spells it although
    /// the manifest renames the dependency.
    package_names: BTreeMap<String, String>,
    /// `extern crate name as alias`, by alias.
    aliases: HashMap<String, String>,
    /// The crates that the code uses through another one, by library name.
    reached: BTreeMap<String, BTreeSet<PackageId>>,
    /// The libraries the package can reach, by library name. Filled for a
    /// compiler call graph only.
    reachable: BTreeMap<String, String>,
}

/// The crate names of every analyzed package.
#[derive(Debug, Default)]
pub(crate) struct CratePurls {
    packages: Vec<PackageNames>,
    by_file: HashMap<String, usize>,
    /// Every package of the graph by its library and target names.
    libraries: BTreeMap<String, String>,
    /// The purls of the analyzed packages by crate name, which answer when
    /// there is no resolve graph.
    analyzed: HashMap<String, String>,
    has_graph: bool,
    /// Every package of the graph.
    purls: HashMap<PackageId, String>,
}

impl CratePurls {
    /// `files` holds the report paths of each package's files and
    /// `evaluators` its cfg environment, both in the order of `contexts`.
    pub(crate) fn build(
        metadata: &Metadata,
        contexts: &[PackageContext],
        evaluators: &[&CfgEvaluator],
        files: &[&[String]],
        style: NameStyle,
    ) -> Self {
        let packages: HashMap<&PackageId, &Package> = metadata
            .packages
            .iter()
            .map(|package| (&package.id, package))
            .collect();
        let nodes: HashMap<&PackageId, &cargo_metadata::Node> = metadata
            .resolve
            .iter()
            .flat_map(|resolve| &resolve.nodes)
            .map(|node| (&node.id, node))
            .collect();
        let mut purls = Self {
            has_graph: metadata.resolve.is_some(),
            libraries: library_purls(metadata.packages.iter(), true),
            purls: metadata
                .packages
                .iter()
                .map(|package| {
                    let version = package.version.to_string();
                    let purl = build_cargo_purl(&package.name, Some(&version));
                    (package.id.clone(), purl)
                })
                .collect(),
            ..Self::default()
        };
        for (index, context) in contexts.iter().enumerate() {
            let purl = build_cargo_purl(&context.package_name, Some(&context.module_ref.version));
            for name in [&context.crate_name, &context.package_name] {
                purls
                    .analyzed
                    .entry(name.clone())
                    .or_insert_with(|| purl.clone());
            }
            for file in files.get(index).copied().unwrap_or_default() {
                purls.by_file.entry(file.clone()).or_insert(index);
            }
            let mut names = PackageNames {
                purl,
                targets: HashSet::from_iter([context.crate_name.clone()]),
                ..PackageNames::default()
            };
            if let Some(package) = packages.get(&context.package_id) {
                names.targets.extend(target_names(package));
                if let Some(node) = nodes.get(&context.package_id) {
                    names.read_dependencies(
                        package,
                        &node.deps,
                        &packages,
                        evaluators.get(index).copied(),
                    );
                    if style == NameStyle::Compiler {
                        names.reachable = library_purls(
                            closure(&context.package_id, &nodes)
                                .into_iter()
                                .filter_map(|id| packages.get(id).copied()),
                            false,
                        );
                    }
                }
            }
            purls.packages.push(names);
        }
        purls
    }

    /// Records an `extern crate name as alias` item of the package that owns
    /// `file`.
    pub(crate) fn add_extern_crate(&mut self, file: &str, alias: &str, name: &str) {
        if alias == name {
            return;
        }
        if let Some(&index) = self.by_file.get(file) {
            self.packages[index]
                .aliases
                .insert(alias.to_string(), name.to_string());
        }
    }

    /// Records that the code of `file` uses a type of `package`, which is
    /// named `name` and may be no dependency of its own.
    pub(crate) fn add_reached(&mut self, file: &str, name: &str, package: &PackageId) {
        if let Some(&index) = self.by_file.get(file) {
            self.packages[index]
                .reached
                .entry(name.to_string())
                .or_default()
                .insert(package.clone());
        }
    }

    /// The analyzed package that owns `file`.
    pub(crate) fn package_of(&self, file: &str) -> Option<usize> {
        self.by_file.get(file).copied()
    }

    /// The purl of the package that owns an item of the report.
    pub(crate) fn owner(&self, package_path: &str, file: &str) -> String {
        if let Some(&index) = self.by_file.get(file) {
            return self.packages[index].purl.clone();
        }
        let name = package_path.split("::").next().unwrap_or_default().trim();
        if self.has_graph
            && let Some(purl) = self.libraries.get(name)
        {
            return purl.clone();
        }
        resolve_package_purl(package_path, &self.analyzed)
    }

    /// The package a dependency name used in `file` stands for, when it is
    /// exactly one.
    pub(crate) fn dependency(&self, file: &str, name: &str) -> Option<&PackageId> {
        let names = &self.packages[*self.by_file.get(file)?];
        let name = names.aliases.get(name).map_or(name, String::as_str);
        names
            .dependencies
            .as_ref()?
            .get(name)
            .and_then(|dependency| dependency.package.as_ref())
    }

    /// The packages the owner of `file` depends on, as far as each name stands
    /// for one.
    pub(crate) fn dependencies(&self, file: &str) -> impl Iterator<Item = &PackageId> {
        self.by_file
            .get(file)
            .and_then(|&index| self.packages[index].dependencies.as_ref())
            .into_iter()
            .flat_map(BTreeMap::values)
            .filter_map(|dependency| dependency.package.as_ref())
    }

    /// The purl of the crate that `path`, used in the code of `file`, starts
    /// with. Empty when the path starts with no crate, or with one of the
    /// standard library. `declares` tells whether the package that owns `file`
    /// declares an item at a path.
    pub(crate) fn external(
        &self,
        path: &str,
        file: &str,
        style: NameStyle,
        declares: &dyn Fn(usize, &str) -> bool,
    ) -> String {
        let Some((head, rest)) = path.trim_start_matches("::").split_once("::") else {
            return String::new();
        };
        let head = head.trim();
        let head = head.strip_prefix("r#").unwrap_or(head);
        if head.starts_with('<') {
            return String::new();
        }
        if !self.has_graph {
            return resolve_package_purl(head, &self.analyzed);
        }
        let Some(&index) = self.by_file.get(file) else {
            return self.libraries.get(head).cloned().unwrap_or_default();
        };
        let names = &self.packages[index];
        let Some(dependencies) = &names.dependencies else {
            return resolve_package_purl(head, &self.analyzed);
        };
        let head = names.aliases.get(head).map_or(head, String::as_str);
        if matches!(head, "crate" | "self" | "super") {
            return names.purl.clone();
        }
        if style == NameStyle::Compiler
            && let Some(purl) = names.reachable.get(head)
        {
            return purl.clone();
        }
        let own = names.targets.contains(head);
        if let Some(dependency) = dependencies.get(head) {
            // A binary named like a dependency roots its own items at the
            // same name, and the package's declarations tell them apart.
            let item = rest.split("::").next().unwrap_or(rest);
            if own && declares(index, &format!("{head}::{item}")) {
                return names.purl.clone();
            }
            return dependency.purl.clone();
        }
        if own {
            return names.purl.clone();
        }
        if let Some(purl) = names.package_names.get(head) {
            return purl.clone();
        }
        let mut reached = names.reached.get(head).into_iter().flatten();
        match (reached.next(), reached.next()) {
            (Some(package), None) => self.purls.get(package).cloned().unwrap_or_default(),
            _ => String::new(),
        }
    }
}

impl PackageNames {
    fn read_dependencies(
        &mut self,
        package: &Package,
        resolved: &[NodeDep],
        packages: &HashMap<&PackageId, &Package>,
        evaluator: Option<&CfgEvaluator>,
    ) {
        let mut by_name: BTreeMap<&str, Vec<&NodeDep>> = BTreeMap::new();
        for dependency in resolved {
            by_name
                .entry(dependency.name.as_str())
                .or_default()
                .push(dependency);
        }
        let mut dependencies = BTreeMap::new();
        for (name, mut named) in by_name {
            // One name can stand for several packages: the build script has
            // dependencies of its own, and each target platform can too.
            if named.len() > 1 && named.iter().any(|dependency| !is_build_only(dependency)) {
                named.retain(|dependency| !is_build_only(dependency));
            }
            if named.len() > 1
                && named
                    .iter()
                    .any(|dependency| on_host(dependency, evaluator))
            {
                named.retain(|dependency| on_host(dependency, evaluator));
            }
            let mut candidates = Candidates::new();
            let mut ids = BTreeSet::new();
            for dependency in named {
                if let Some(target) = packages.get(&dependency.pkg) {
                    candidates.insert((target.name.as_str(), target.version.to_string()));
                    ids.insert(&dependency.pkg);
                }
            }
            let purl = agreed_purl(&candidates);
            for (package_name, _) in &candidates {
                self.package_names
                    .entry(package_name.replace('-', "_"))
                    .or_insert_with(|| purl.clone());
            }
            dependencies.insert(
                name.to_string(),
                Dependency {
                    purl,
                    package: ids
                        .into_iter()
                        .next()
                        .filter(|_| candidates.len() == 1)
                        .cloned(),
                },
            );
        }
        // An optional dependency whose feature is off, or one of another
        // platform, is declared but not resolved, so its version is unknown.
        for declared in &package.dependencies {
            let name = declared.rename.as_ref().unwrap_or(&declared.name);
            dependencies
                .entry(name.replace('-', "_"))
                .or_insert_with(|| Dependency {
                    purl: build_cargo_purl(&declared.name, None),
                    package: None,
                });
        }
        self.dependencies = Some(dependencies);
    }
}

fn is_build_only(dependency: &NodeDep) -> bool {
    !dependency.dep_kinds.is_empty()
        && dependency
            .dep_kinds
            .iter()
            .all(|kind| kind.kind == DependencyKind::Build)
}

/// Whether the dependency applies to the platform the analysis runs for. A
/// target triple is not compared, so it counts as another platform.
fn on_host(dependency: &NodeDep, evaluator: Option<&CfgEvaluator>) -> bool {
    dependency.dep_kinds.iter().any(|kind| {
        let Some(platform) = &kind.target else {
            return true;
        };
        let Ok(item) = syn::parse_str::<syn::ItemMod>(&format!("#[{platform}] mod gated;")) else {
            return false;
        };
        matches!(platform, cargo_metadata::cargo_platform::Platform::Cfg(_))
            && evaluator.is_some_and(|evaluator| evaluator.attrs_enabled(&item.attrs))
    })
}

fn target_names(package: &Package) -> impl Iterator<Item = String> + '_ {
    package
        .targets
        .iter()
        .filter(|target| {
            !target
                .kind
                .iter()
                .any(|kind| kind.to_string() == "custom-build")
        })
        .map(|target| target.name.replace('-', "_"))
}

/// The purls of `packages` by library name. With `own_names`, a package also
/// answers for its package name and for its other targets.
fn library_purls<'m>(
    packages: impl Iterator<Item = &'m Package>,
    own_names: bool,
) -> BTreeMap<String, String> {
    const LIBRARY_KINDS: &[&str] = &["lib", "rlib", "dylib", "staticlib", "cdylib", "proc-macro"];
    let mut candidates: BTreeMap<String, Candidates<'m>> = BTreeMap::new();
    for package in packages {
        let mut names: BTreeSet<String> = package
            .targets
            .iter()
            .filter(|target| {
                target
                    .kind
                    .iter()
                    .any(|kind| LIBRARY_KINDS.contains(&kind.to_string().as_str()))
            })
            .map(|target| target.name.replace('-', "_"))
            .collect();
        if own_names {
            names.insert(package.name.replace('-', "_"));
            names.insert(package.name.to_string());
            // The targets of a registry package other than its library are
            // never built here.
            if package.source.is_none() {
                names.extend(target_names(package));
            }
        }
        for name in names {
            candidates
                .entry(name)
                .or_default()
                .insert((package.name.as_str(), package.version.to_string()));
        }
    }
    candidates
        .into_iter()
        .map(|(name, candidates)| (name, agreed_purl(&candidates)))
        .collect()
}

/// The package and everything it depends on, directly or not.
fn closure<'m>(
    package: &'m PackageId,
    nodes: &HashMap<&'m PackageId, &'m cargo_metadata::Node>,
) -> BTreeSet<&'m PackageId> {
    let mut reached = BTreeSet::from([package]);
    let mut queue = vec![package];
    while let Some(package) = queue.pop() {
        for dependency in nodes.get(package).into_iter().flat_map(|node| &node.deps) {
            if reached.insert(&dependency.pkg) {
                queue.push(&dependency.pkg);
            }
        }
    }
    reached
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(resolve: serde_json::Value) -> Metadata {
        serde_json::from_value(serde_json::json!({
            "packages": [], "workspace_members": [], "resolve": resolve,
            "workspace_root": "/w", "target_directory": "/w/target", "version": 1,
        }))
        .expect("metadata")
    }

    fn purl(metadata: &Metadata, path: &str) -> String {
        CratePurls::build(metadata, &[], &[], &[], NameStyle::Source).external(
            path,
            "src/lib.rs",
            NameStyle::Source,
            &|_, _| false,
        )
    }

    #[test]
    fn without_a_resolve_graph_a_name_is_a_purl_without_a_version() {
        let metadata = metadata(serde_json::Value::Null);
        assert_eq!(purl(&metadata, "rand::random"), "pkg:cargo/rand");
        assert_eq!(purl(&metadata, "std::fs::read"), "");
    }

    #[test]
    fn with_a_resolve_graph_a_name_it_does_not_list_has_no_purl() {
        let metadata = metadata(serde_json::json!({ "nodes": [], "root": null }));
        assert_eq!(purl(&metadata, "rand::random"), "");
    }

    #[test]
    fn several_versions_agree_on_a_purl_without_a_version() {
        let of = |packages: &[(&'static str, &str)]| {
            agreed_purl(
                &packages
                    .iter()
                    .map(|(name, version)| (*name, version.to_string()))
                    .collect(),
            )
        };
        assert_eq!(of(&[("a", "1.0.0")]), "pkg:cargo/a@1.0.0");
        assert_eq!(of(&[("a", "1.0.0"), ("a", "2.0.0")]), "pkg:cargo/a");
        assert_eq!(of(&[("a", "1.0.0"), ("b", "1.0.0")]), "");
    }

    fn package(version: &str) -> Package {
        serde_json::from_value(serde_json::json!({
            "name": "store", "version": version, "id": format!("store@{version}"),
            "dependencies": [], "targets": [], "features": {},
            "manifest_path": "/store/Cargo.toml",
        }))
        .expect("a package")
    }

    fn dependency(version: &str, kinds: serde_json::Value) -> NodeDep {
        serde_json::from_value(serde_json::json!({
            "name": "store", "pkg": format!("store@{version}"), "dep_kinds": kinds,
        }))
        .expect("a dependency")
    }

    #[test]
    fn a_name_with_several_packages_is_the_one_the_code_uses_on_this_host() {
        let (one, two) = (package("1.0.0"), package("2.0.0"));
        let packages: HashMap<&PackageId, &Package> =
            [(&one.id, &one), (&two.id, &two)].into_iter().collect();
        let mut options = crate::cfg::CfgOptions::default();
        options.insert_atom("unix");
        let evaluator = CfgEvaluator::new(options, false);
        let normal = |target: Option<&str>| serde_json::json!([{ "kind": null, "target": target }]);
        for (other, expected) in [
            (
                serde_json::json!([{ "kind": "build", "target": null }]),
                "pkg:cargo/store@1.0.0",
            ),
            (normal(Some("cfg(windows)")), "pkg:cargo/store@1.0.0"),
            (normal(Some("cfg(unix)")), "pkg:cargo/store"),
        ] {
            let mut names = PackageNames::default();
            names.read_dependencies(
                &one,
                &[
                    dependency("1.0.0", normal(None)),
                    dependency("2.0.0", other),
                ],
                &packages,
                Some(&evaluator),
            );
            let dependencies = names.dependencies.expect("the dependencies");
            assert_eq!(dependencies["store"].purl, expected);
            assert_eq!(
                dependencies["store"].package.is_some(),
                expected.contains('@')
            );
        }
    }
}
