//! The cache key of one dependency package.
//!
//! A key pins everything that produced the package's analysis value: the
//! files discovery chose and their contents, the package identity, the
//! resolved cfg environment the analysis evaluated against (host atoms,
//! features, rustflags cfgs, build-script cfgs), the edition the package's
//! macro patterns are read under, the analysis tier, whether tests were
//! included, and (through the Merkle step) the keys of the packages it
//! depends on, so a change in a dependency's exported macros changes every
//! package that may expand them. Two runs whose keys match analyzed the
//! same bytes against the same environment, which is what lets a cache
//! treat a match as "reuse the stored value".
//!
//! Nothing machine-local may reach the key: the same package version keys
//! the same from two checkout directories and two registry caches, so file
//! paths are hashed relative to the package root and no absolute path,
//! analysis root, or thread count takes part. The host cfg atoms do take
//! part: they stand in for the target triple (rusi has no triple; the
//! `target_*` keys and atoms of `rustc --print cfg` are the target facts it
//! reads), and a stored value analyzed against another host's cfg set would
//! not describe what the loading run would have analyzed.
//!
//! Section 3.7 of `docs/ANALYSIS_ARCHITECTURE.md` holds the reference list
//! of these inputs; a change that adds an input to per-package analysis
//! adds it here in the same change.
//!
//! ## Framing
//!
//! Every field is hashed behind a tag and a length, so two different input
//! sets can never feed the same byte sequence to the hasher (no
//! `"ab" + "c"` against `"a" + "bc"`). The layout, in hash order:
//!
//! 1. a domain tag (`rusi-package-key-v2`) and the key format version;
//! 2. the rusi version, so a packaged binary never reuses another's values;
//! 3. package name, version and cargo source string (empty for a path
//!    package), never the manifest path;
//! 4. the analysis tier (`workspace_member`), the edition string, and
//!    `include_tests`;
//! 5. the cfg facts: sorted atoms, sorted `key = value` pairs, sorted
//!    build-script cfg names, and whether build scripts may set arbitrary
//!    cfgs: the complete set the evaluator resolved for the package;
//! 6. the crate names of the package's direct dependencies, sorted: the
//!    scope table answers bare and imported macro paths by crate name, and a
//!    crate can name only its direct extern dependencies;
//! 7. the package's Cargo targets: name, kinds, and root-relative source
//!    path, which is the list `crate_roots` reads when it decides what
//!    discovery walks;
//! 8. every file under the package root that any module path or `#[path]`
//!    could name, sorted by package-root-relative path, each as its
//!    relative path and the hash of its content. The set is a superset of
//!    what discovery reads, so the key exists before the module tree walk
//!    and a cache hit skips the walk; the directories the sweep skips
//!    (`target` and `.git` at the package root) are skipped here too;
//! 9. the build script's content hash, when the package has one;
//! 10. the keys of the planned packages the cargo resolve graph links this
//!     one to over normal and build dependencies, sorted by package id.
//!
//! ## Cycles
//!
//! Dev-dependency edges can close a cycle inside the resolve graph of a
//! workspace, and a Merkle walk over a cycle would not terminate. The walk
//! cuts a back-edge: a package already being computed higher in the walk
//! contributes a placeholder there instead of its own key. Dependencies
//! are visited in sorted package-id order, so the cut lands on the same
//! edge whatever entered the cycle first, and the keys stay stable.

use crate::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use cargo_metadata::{Metadata, Package, PackageId};
use sha2::{Digest, Sha256};

use crate::PackageAnalysisPlan;

/// Version of the key layout this module computes. Any change to what the
/// key covers bumps this, which invalidates every stored key at once.
/// Version 2 hashes the package's targets and an enumeration of its root
/// directory instead of the files discovery chose, so the key exists before
/// the module tree walk and a cache hit can skip the walk.
///
/// Version 3 turns every entry stored before the expansion budgets (issue
/// #255) and host-only planning into a miss: a stored value carries the
/// per-file expansion work the budgets now derive their cuts from, and a
/// package's analyzed files are no longer those of every platform, so an
/// entry written by a build without these changes must not load.
///
/// Version 4 narrows the crate-name input to the package's direct
/// dependencies and changes the key to use cached content hashes for
/// read-only registry and git sources. Version 5 also covers the
/// endpoint-discovery fact mode, because a stored dependency's `api_facts`
/// are collected only for runs that can need them.
pub(crate) const KEY_FORMAT_VERSION: u64 = 5;

/// The domain the hashed bytes start with, so keys of other producers can
/// never collide with these by accident.
const DOMAIN: &str = "rusi-package-key-v2";

/// One field of the hashed input: a tag, a length, and the payload.
struct KeyHasher(Sha256);

impl KeyHasher {
    fn new() -> Self {
        let mut hasher = Sha256::new();
        hasher.update(DOMAIN.as_bytes());
        hasher.update([0]);
        hasher.update(KEY_FORMAT_VERSION.to_le_bytes());
        Self(hasher)
    }

    fn field(&mut self, tag: &str, payload: &[u8]) {
        self.0.update(tag.as_bytes());
        self.0.update([0]);
        self.0.update(payload.len().to_le_bytes());
        self.0.update(payload);
    }

    fn finish(mut self) -> [u8; 32] {
        self.0.update(b"end");
        <[u8; 32]>::from(self.0.finalize())
    }
}

/// The keys a run computed, and the packages that got none.
pub(crate) struct PackageKeys {
    /// The key of every keyed package, by package id.
    pub(crate) keys: HashMap<PackageId, String>,
    /// Why a planned package got no key, one line per package, for the
    /// debug log. A package without a key is analyzed from source and never
    /// stored; that is the whole cost of any failure here.
    pub(crate) unkeyed: Vec<String>,
}

/// Which planned packages may be keyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyScope {
    /// Dependency packages only. A run never stores or loads a workspace
    /// member, and keying one would read and hash every file under its root
    /// (for a member at the repository root, the whole checkout). A
    /// dependency whose closure reaches a workspace member through a path
    /// dependency gets no key either: its value depends on workspace code.
    Dependencies,
    /// Every planned package, workspace members included. The key tests use
    /// it to show what moves a member's key.
    #[cfg(test)]
    All,
}

/// Computes the key of every planned package in `scope` and returns it by
/// package id.
///
/// Nothing here fails the run. A package whose files cannot be enumerated or
/// read, that the metadata does not list, or whose closure reaches a package
/// outside the scope, gets no key, and neither does any package whose
/// closure reaches it, since its key would not cover everything its
/// analysis read.
///
/// `rusi_version` is a parameter rather than a constant so a test can pin
/// it and show that a version change moves every key.
pub(crate) fn compute_keys(
    metadata: &Metadata,
    plans: &[PackageAnalysisPlan],
    rusi_version: &str,
    scope: KeyScope,
    api_facts_enabled: bool,
) -> PackageKeys {
    let packages_by_manifest = packages_by_manifest(metadata);
    let packages_by_id: HashMap<PackageId, &Package> = metadata
        .packages
        .iter()
        .map(|package| (package.id.clone(), package))
        .collect();
    let resolve_nodes: HashMap<PackageId, &cargo_metadata::Node> = metadata
        .resolve
        .as_ref()
        .map(|resolve| {
            resolve
                .nodes
                .iter()
                .map(|node| (node.id.clone(), node))
                .collect()
        })
        .unwrap_or_default();
    let plans_by_manifest: HashMap<PathBuf, &PackageAnalysisPlan> = plans
        .iter()
        .map(|plan| (plan.package_ctx.manifest_path.clone(), plan))
        .collect();
    let hash_cache = FileHashCache::open();
    let mut state = KeyState {
        packages_by_manifest,
        packages_by_id,
        resolve_nodes,
        plans_by_manifest,
        hash_cache,
        rusi_version,
        scope,
        api_facts_enabled,
        computed: HashMap::with_hasher(Default::default()),
        visiting: HashSet::with_hasher(Default::default()),
        unkeyed: Vec::new(),
    };
    for plan in plans {
        if scope == KeyScope::Dependencies && plan.package_ctx.workspace_member {
            continue;
        }
        let Some(package) = state
            .packages_by_manifest
            .get(&plan.package_ctx.manifest_path)
            .copied()
        else {
            state.unkeyed.push(format!(
                "package={}@{} reason=not among the metadata's packages",
                plan.package_ctx.package_name, plan.package_ctx.module_ref.version
            ));
            continue;
        };
        compute_one(metadata, package, plan, &mut state);
    }
    let keys = state
        .computed
        .into_iter()
        .filter_map(|(id, key)| key.map(|key| (id, key)))
        .collect();
    PackageKeys {
        keys,
        unkeyed: state.unkeyed,
    }
}

struct KeyState<'a> {
    packages_by_manifest: HashMap<PathBuf, &'a Package>,
    packages_by_id: HashMap<PackageId, &'a Package>,
    resolve_nodes: HashMap<PackageId, &'a cargo_metadata::Node>,
    plans_by_manifest: HashMap<PathBuf, &'a PackageAnalysisPlan>,
    hash_cache: Option<FileHashCache>,
    rusi_version: &'a str,
    scope: KeyScope,
    api_facts_enabled: bool,
    /// Every package the walk finished, with its key or `None` when it has
    /// none.
    computed: HashMap<PackageId, Option<String>>,
    visiting: HashSet<PackageId>,
    unkeyed: Vec<String>,
}

/// The key of one package, or `None` when it cannot have one.
fn compute_one(
    metadata: &Metadata,
    package: &Package,
    plan: &PackageAnalysisPlan,
    state: &mut KeyState<'_>,
) -> Option<String> {
    if let Some(existing) = state.computed.get(&package.id) {
        return existing.clone();
    }
    if !state.visiting.insert(package.id.clone()) {
        // A back-edge: this package is already being computed higher in the
        // walk. Sorted dependency iteration makes the cut deterministic.
        return Some(String::new());
    }
    let key = if state.scope == KeyScope::Dependencies && plan.package_ctx.workspace_member {
        state.unkeyed.push(format!(
            "package={}@{} reason=workspace member in a dependency closure",
            package.name, package.version
        ));
        None
    } else {
        match build_key(metadata, package, plan, state) {
            Ok(key) => key,
            Err(error) => {
                state.unkeyed.push(format!(
                    "package={}@{} reason={error:#}",
                    package.name, package.version
                ));
                None
            }
        }
    };
    state.visiting.remove(&package.id);
    state.computed.insert(package.id.clone(), key.clone());
    key
}

fn build_key(
    metadata: &Metadata,
    package: &Package,
    plan: &PackageAnalysisPlan,
    state: &mut KeyState<'_>,
) -> Result<Option<String>> {
    let mut hasher = KeyHasher::new();
    hasher.0.update(state.rusi_version.as_bytes());
    hasher.0.update([0]);
    hasher.0.update(package.name.as_bytes());
    hasher.0.update([0]);
    hasher.0.update(package.version.to_string().as_bytes());
    hasher.0.update([0]);
    hasher.0.update(
        package
            .source
            .as_ref()
            .map(|source| source.to_string())
            .unwrap_or_default()
            .as_bytes(),
    );
    hasher.0.update([0]);
    hasher
        .0
        .update([u8::from(plan.package_ctx.workspace_member)]);
    hasher.0.update([u8::from(plan.evaluator.test_included())]);
    hasher.0.update(package.edition.to_string().as_bytes());
    hasher.0.update([0]);

    let facts = plan.evaluator.cfg_facts();
    for atom in &facts.atoms {
        hasher.field("cfg-atom", atom.as_bytes());
    }
    for (key, value) in &facts.key_values {
        hasher.field("cfg-key-value", format!("{key}\u{0}{value}").as_bytes());
    }
    for atom in &facts.build_script_atoms {
        hasher.field("cfg-build-script-atom", atom.as_bytes());
    }
    hasher.field(
        "cfg-build-script-dynamic",
        &[u8::from(facts.build_script_dynamic)],
    );

    for name in visible_crate_names(package, state) {
        hasher.field("resolved-crate-name", name.as_bytes());
    }
    hasher.field("api-facts-enabled", &[u8::from(state.api_facts_enabled)]);

    write_target_hashes(&mut hasher, package, &plan.package_ctx.root_dir);
    write_enumerated_file_hashes(&mut hasher, package, plan, state)?;
    write_build_script_hash(&mut hasher, package)?;

    let Some(mut dependency_keys) = dependency_keys(metadata, package, state) else {
        return Ok(None);
    };
    dependency_keys.sort();
    for dependency_key in dependency_keys {
        hasher.field("dependency-key", dependency_key.as_bytes());
    }
    Ok(Some(hex(&hasher.finish())))
}

/// The package's Cargo targets, the list [`crate::module_tree::crate_roots`]
/// reads when it decides which crate roots discovery walks: name, kinds and
/// the source path relative to the package root. Hashing the list keeps a
/// manifest-only change (a new target, a moved `[lib] path`) moving the key
/// even when the directory contents do not change.
fn write_target_hashes(hasher: &mut KeyHasher, package: &Package, root: &Path) {
    let mut targets: Vec<(&str, Vec<String>, String)> = package
        .targets
        .iter()
        .map(|target| {
            let mut kinds: Vec<String> = target.kind.iter().map(|kind| kind.to_string()).collect();
            kinds.sort();
            let source = target.src_path.as_std_path();
            let relative = source
                .strip_prefix(root)
                .map(|relative| relative.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "(outside the package root)".to_string());
            (target.name.as_str(), kinds, relative)
        })
        .collect();
    targets.sort();
    for (name, kinds, source) in targets {
        hasher.field("target-name", name.as_bytes());
        hasher.field("target-kinds", kinds.join(",").as_bytes());
        hasher.field("target-source", source.as_bytes());
    }
}

/// The crate names a package's files can name in `use`, `extern crate` or a
/// macro path: its direct dependencies in the resolve graph, or its manifest
/// dependencies when no resolved graph is present, sorted and deduplicated.
/// A renamed dependency contributes both its visible extern alias and the
/// package name the macro scope table knows.
fn visible_crate_names(package: &Package, state: &KeyState<'_>) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(node) = state.resolve_nodes.get(&package.id) {
        for dep in &node.deps {
            names.push(dep.name.replace('-', "_"));
            if let Some(dependency) = state.packages_by_id.get(&dep.pkg) {
                names.push(dependency.name.replace('-', "_"));
            }
        }
    } else {
        for dependency in &package.dependencies {
            let local = dependency.rename.as_deref().unwrap_or(&dependency.name);
            names.push(local.replace('-', "_"));
            names.push(dependency.name.replace('-', "_"));
        }
    }
    names.sort_unstable();
    names.dedup();
    names
}

#[derive(Default)]
struct FileHashCache {
    dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct FileHashRecord {
    size: u64,
    modified_nanos: u128,
    digest: String,
}

impl FileHashCache {
    fn open() -> Option<Self> {
        let base = crate::cache_dir::rusi_cache_base().ok()?;
        crate::cache_dir::ensure_owner_only_cache_dir(&base).ok()?;
        let dir = base.join("file-hashes");
        crate::cache_dir::ensure_owner_only_cache_dir(&dir).ok()?;
        Some(Self { dir: Some(dir) })
    }

    fn cache_path(&self, root: &Path) -> Option<PathBuf> {
        let dir = self.dir.as_ref()?;
        let mut hasher = Sha256::new();
        hasher.update(root.to_string_lossy().as_bytes());
        let digest = hasher.finalize();
        let mut key = String::with_capacity(digest.len() * 2);
        for byte in digest {
            key.push_str(&format!("{byte:02x}"));
        }
        Some(dir.join(key))
    }

    fn load(&self, root: &Path) -> HashMap<String, FileHashRecord> {
        let Some(path) = self.cache_path(root) else {
            return HashMap::with_hasher(Default::default());
        };
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            return HashMap::with_hasher(Default::default());
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > 64 * 1024 * 1024
        {
            return HashMap::with_hasher(Default::default());
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            return HashMap::with_hasher(Default::default());
        };
        let mut lines = text.lines();
        if lines.next() != Some("rusi-file-hashes-v1") {
            return HashMap::with_hasher(Default::default());
        }
        let mut records = HashMap::with_hasher(Default::default());
        for line in lines {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() != 4 || !is_hex_digest(parts[3]) {
                continue;
            }
            let (Ok(size), Ok(modified_nanos)) = (parts[1].parse(), parts[2].parse()) else {
                continue;
            };
            records.insert(
                parts[0].to_string(),
                FileHashRecord {
                    size,
                    modified_nanos,
                    digest: parts[3].to_string(),
                },
            );
        }
        records
    }

    fn store(&self, root: &Path, records: &HashMap<String, FileHashRecord>) {
        let Some(path) = self.cache_path(root) else {
            return;
        };
        let mut text = String::from("rusi-file-hashes-v1\n");
        let mut keys: Vec<&String> = records.keys().collect();
        keys.sort();
        for key in keys {
            let record = &records[key];
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                key, record.size, record.modified_nanos, record.digest
            ));
        }
        let temp = crate::cache_dir::temporary_path(
            path.parent().unwrap_or_else(|| Path::new(".")),
            ".tmp-",
        );
        let write = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temp)?;
            file.write_all(text.as_bytes())?;
            file.flush()?;
            crate::cache_dir::replace_cache_file(&temp, &path)
        })();
        if write.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
    }
}

/// Every file under the package root that a module path, a `#[path]`
/// attribute or an `include!` could name, in package-root-relative path
/// order, each hashed with its content.
fn write_enumerated_file_hashes(
    hasher: &mut KeyHasher,
    package: &Package,
    plan: &PackageAnalysisPlan,
    state: &KeyState<'_>,
) -> Result<()> {
    let root = &plan.package_ctx.root_dir;
    let mut files = Vec::new();
    enumerate_files(root, root, &mut files)?;
    files.sort();
    let read_only_source = package.source.is_some();
    let force_full = std::env::var("RUSI_FULL_FILE_HASH")
        .ok()
        .is_some_and(|value| !value.is_empty() && value != "0");
    let cache = state.hash_cache.as_ref();
    let mut cached = if read_only_source && !force_full {
        cache.map(|cache| cache.load(root)).unwrap_or_default()
    } else {
        HashMap::with_hasher(Default::default())
    };
    let mut updated: HashMap<String, FileHashRecord> = HashMap::with_hasher(Default::default());
    for relative in files {
        let path = root.join(&relative);
        let relative_key = relative.to_string_lossy().into_owned();
        let cache_safe_key = !relative_key.contains(['\t', '\n', '\r']);
        hasher.field("file-path", relative.to_string_lossy().as_bytes());
        let metadata = std::fs::metadata(&path)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        let size = metadata.len();
        let modified_nanos = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let reusable = read_only_source
            && !force_full
            && cache_safe_key
            && cached.get(&relative_key).is_some_and(|record| {
                record.size == size && record.modified_nanos == modified_nanos
            });
        let digest = if reusable {
            cached
                .remove(&relative_key)
                .expect("record checked just above")
                .digest
        } else {
            let bytes = std::fs::read(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            hex(&Sha256::digest(&bytes))
        };
        if read_only_source && cache_safe_key {
            updated.insert(
                relative_key,
                FileHashRecord {
                    size,
                    modified_nanos,
                    digest: digest.clone(),
                },
            );
        }
        let digest_bytes = decode_hex_digest(&digest)
            .with_context(|| format!("invalid digest for {}", path.display()))?;
        hasher.field("file-content", &digest_bytes);
    }
    if read_only_source
        && !force_full
        && !updated.is_empty()
        && let Some(cache) = cache
    {
        cache.store(root, &updated);
    }
    Ok(())
}

/// Collects the root-relative paths of every regular, non-symlink file under
/// `dir`, skipping `target` and `.git` directories at the package root.
fn enumerate_files(root: &Path, dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    for entry in
        std::fs::read_dir(dir).with_context(|| format!("failed to read {}", dir.display()))?
    {
        let entry =
            entry.with_context(|| format!("failed to read an entry of {}", dir.display()))?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if metadata.is_dir() {
            // Only the two directories a build tree grows at the package
            // root are skipped; deeper `target` directories are part of the
            // source a package could name, however unlikely.
            if (dir == root) && (name == "target" || name == ".git") {
                continue;
            }
            enumerate_files(root, &path, files)?;
        } else if metadata.is_file() {
            files.push(path.strip_prefix(root).unwrap_or(&path).to_path_buf());
        }
    }
    Ok(())
}

/// The build script's content, when the package has one: the cfg resolution
/// reads it for the `rustc-cfg` names it prints, so its bytes are an input
/// even though it is never a crate root.
fn write_build_script_hash(hasher: &mut KeyHasher, package: &Package) -> Result<()> {
    let Some(script) = package.targets.iter().find(|target| {
        target
            .kind
            .iter()
            .any(|kind| kind.to_string() == "custom-build")
    }) else {
        return Ok(());
    };
    let path = script.src_path.as_std_path();
    if !path.is_file() {
        return Ok(());
    }
    let bytes = std::fs::read(path)
        .with_context(|| format!("failed to read the build script {}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    hasher.field("build-script-content", &digest);
    Ok(())
}

/// The keys of the planned packages the resolve graph links `package` to
/// over normal and build dependencies, sorted. Only those reach a package's
/// analysis: its files can expand the macros of the crates it links
/// against, and an unplanned dependency contributes no analysis at all;
/// its crate name is already covered by the resolved-crate-name field.
/// `None` when any of them has no key.
fn dependency_keys(
    metadata: &Metadata,
    package: &Package,
    state: &mut KeyState<'_>,
) -> Option<Vec<String>> {
    let Some(node) = state.resolve_nodes.get(&package.id).copied() else {
        // No resolve graph: the run has no dependencies planned, so the
        // closure is empty.
        return Some(Vec::new());
    };
    let mut ids: Vec<PackageId> = node
        .deps
        .iter()
        .filter(|dep| {
            dep.dep_kinds.iter().any(|kind| {
                matches!(
                    kind.kind,
                    cargo_metadata::DependencyKind::Normal | cargo_metadata::DependencyKind::Build
                )
            })
        })
        .map(|dep| dep.pkg.clone())
        .collect();
    ids.sort_by(|left, right| left.repr.cmp(&right.repr));
    ids.dedup();
    let mut keys = Vec::new();
    for id in ids {
        // A planned dependency computes fully here, recursing into its own
        // closure; an unplanned one contributes no analysis (its crate name
        // is already hashed into every key above), so it adds nothing.
        let Some(dependency) = state.packages_by_id.get(&id).copied() else {
            continue;
        };
        let manifest = std::fs::canonicalize(dependency.manifest_path.as_std_path())
            .unwrap_or_else(|_| dependency.manifest_path.as_std_path().to_path_buf());
        if let Some(plan) = state.plans_by_manifest.get(&manifest) {
            keys.push(compute_one(metadata, dependency, plan, state)?);
        }
    }
    Some(keys)
}

/// Maps each metadata package to its canonicalized manifest path, the way
/// the plans name their packages.
fn packages_by_manifest(metadata: &Metadata) -> HashMap<PathBuf, &Package> {
    metadata
        .packages
        .iter()
        .map(|package| {
            let manifest = package.manifest_path.as_std_path();
            let canonical =
                std::fs::canonicalize(manifest).unwrap_or_else(|_| manifest.to_path_buf());
            (canonical, package)
        })
        .collect()
}

/// Whether `RUSI_DEBUG_PACKAGE_KEYS` asks for the dependency package keys.
/// Read once per run, like [`crate::debug_roundtrip_enabled`].
pub(crate) fn debug_keys_enabled() -> bool {
    std::env::var("RUSI_DEBUG_PACKAGE_KEYS")
        .ok()
        .is_some_and(|value| matches!(value.trim(), "1" | "true"))
}

/// Whether a string is a lowercase SHA-256 hex digest.
fn is_hex_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_hex_digest(text: &str) -> Result<Vec<u8>> {
    if !is_hex_digest(text) {
        anyhow::bail!("digest must be 64 lowercase hex characters");
    }
    let mut bytes = Vec::with_capacity(32);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let pair = std::str::from_utf8(pair).expect("ASCII hex digest");
        bytes.push(u8::from_str_radix(pair, 16).expect("validated hex digits"));
    }
    Ok(bytes)
}

/// Hex-encodes a digest, lowercase, the form the debug log prints.
fn hex(digest: &[u8]) -> String {
    let mut text = String::with_capacity(digest.len() * 2);
    for byte in digest {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, MutexGuard};

    use cargo_metadata::PackageId;

    use super::{KeyScope, compute_keys};
    use crate::{HashMap, load_metadata, plan_packages};

    /// Every test here plans fixture workspaces and reads `RUSTFLAGS`, and
    /// cargo metadata and the environment are process-global, so the module
    /// runs its tests one at a time.
    fn serial() -> MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Writes one fixture workspace: an `app` member that depends on two
    /// path packages, one of which exports a macro the app expands.
    fn write_workspace(root: &Path) {
        let ws_toml = r#"[workspace]
members = ["app", "dep-lib", "other-lib"]
resolver = "2"
"#;
        std::fs::create_dir_all(root.join("app/src")).unwrap();
        std::fs::write(root.join("Cargo.toml"), ws_toml).unwrap();
        std::fs::write(
            root.join("app/Cargo.toml"),
            r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
dep-lib = { path = "../dep-lib", features = ["extra"] }
other-lib = { path = "../other-lib" }
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("app/src/lib.rs"),
            r#"dep_lib::dep_macro!();
pub fn run() -> u32 { dep_lib::plain() }
"#,
        )
        .unwrap();

        std::fs::create_dir_all(root.join("dep-lib/src")).unwrap();
        std::fs::write(
            root.join("dep-lib/Cargo.toml"),
            r#"[package]
name = "dep-lib"
version = "1.2.3"
edition = "2018"

[features]
extra = []
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("dep-lib/src/lib.rs"),
            r#"#[macro_export]
macro_rules! dep_macro {
    () => { pub fn from_macro() {} };
}
pub fn plain() -> u32 { 7 }
"#,
        )
        .unwrap();

        std::fs::create_dir_all(root.join("other-lib/src")).unwrap();
        std::fs::write(
            root.join("other-lib/Cargo.toml"),
            r#"[package]
name = "other-lib"
version = "0.4.0"
edition = "2021"
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("other-lib/src/lib.rs"),
            r#"pub fn helper() -> u32 { 3 }
"#,
        )
        .unwrap();
    }

    fn temp_workspace(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rusi-package-key-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        write_workspace(&dir);
        dir
    }

    /// Plans the workspace and computes every key, mirroring the run.
    fn keys_for(root: &Path, rusi_version: &str) -> HashMap<PackageId, String> {
        let metadata = load_metadata(root, None).expect("cargo metadata succeeds");
        let analysis_root = std::fs::canonicalize(root).unwrap();
        let plans = {
            let pool = crate::module_tree::DiscoveryPool::spawn(1);
            plan_packages(
                &metadata,
                &analysis_root,
                false,
                true,
                None,
                false,
                false,
                &pool,
            )
        }
        .expect("planning succeeds")
        .plans;
        compute_keys(&metadata, &plans, rusi_version, KeyScope::All, false).keys
    }

    /// The key of the metadata package whose name is exactly `name`; the
    /// ids carry absolute paths, so a substring match would lie.
    fn key_of(root: &Path, name: &str) -> String {
        let metadata = load_metadata(root, None).expect("cargo metadata succeeds");
        let keys = keys_for(root, env!("CARGO_PKG_VERSION"));
        let package = metadata
            .packages
            .iter()
            .find(|package| package.name == name)
            .unwrap_or_else(|| panic!("{name} is in the metadata"));
        keys.get(&package.id)
            .unwrap_or_else(|| panic!("{name} was planned"))
            .clone()
    }

    fn dependency_key(root: &Path, name: &str) -> String {
        key_of(root, name)
    }

    fn member_key(root: &Path, name: &str) -> String {
        key_of(root, name)
    }

    #[test]
    fn one_changed_byte_of_one_source_file_moves_the_key() {
        let _guard = serial();
        let ws = temp_workspace("byte");
        let before = dependency_key(&ws, "dep-lib");
        let path = ws.join("dep-lib/src/lib.rs");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            text.replace("pub fn plain() -> u32 { 7 }", "pub fn plain() -> u32 { 8 }"),
        )
        .unwrap();
        let after = dependency_key(&ws, "dep-lib");
        assert_ne!(before, after, "a source byte changes the key");
        // The dependent moves with it: the app may expand the dependency's
        // macros, so its key is a Merkle step over the dependency's key.
        let app_before = member_key(&ws, "app");
        let path = ws.join("dep-lib/src/lib.rs");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            text.replace("pub fn from_macro() {}", "pub fn from_macro_v2() {}"),
        )
        .unwrap();
        let app_after = member_key(&ws, "app");
        assert_ne!(
            app_before, app_after,
            "a dependency's macro change moves the dependent's key"
        );
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn a_feature_change_moves_the_key() {
        let _guard = serial();
        let ws = temp_workspace("feature");
        let before = dependency_key(&ws, "dep-lib");
        let manifest = ws.join("app/Cargo.toml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        std::fs::write(
            &manifest,
            text.replace("features = [\"extra\"]", "features = []"),
        )
        .unwrap();
        let after = dependency_key(&ws, "dep-lib");
        assert_ne!(
            before, after,
            "a disabled feature changes the resolved cfg set"
        );
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn the_tier_is_part_of_the_key() {
        let _guard = serial();
        // The same package content, planned once as a dependency of app and
        // once as a workspace member of its own workspace.
        let ws = temp_workspace("tier");
        let as_dependency = dependency_key(&ws, "dep-lib");

        let member_ws = std::env::temp_dir().join(format!(
            "rusi-package-key-tier-member-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&member_ws);
        std::fs::create_dir_all(&member_ws).unwrap();
        std::fs::write(
            member_ws.join("Cargo.toml"),
            r#"[workspace]
members = ["dep-lib"]
resolver = "2"
"#,
        )
        .unwrap();
        std::fs::create_dir_all(member_ws.join("dep-lib")).unwrap();
        std::fs::copy(
            ws.join("dep-lib/Cargo.toml"),
            member_ws.join("dep-lib/Cargo.toml"),
        )
        .unwrap();
        std::fs::create_dir_all(member_ws.join("dep-lib/src")).unwrap();
        std::fs::copy(
            ws.join("dep-lib/src/lib.rs"),
            member_ws.join("dep-lib/src/lib.rs"),
        )
        .unwrap();

        let as_member = member_key(&member_ws, "dep-lib");
        assert_ne!(
            as_dependency, as_member,
            "the analysis tier changes the key"
        );
        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&member_ws);
    }

    #[test]
    fn a_different_cfg_atom_set_moves_the_key() {
        let _guard = serial();
        let ws = temp_workspace("cfg");
        let before = dependency_key(&ws, "dep-lib");
        // The same wrapper `insert_rustflags_cfgs` reads during planning.
        // Env calls are unsafe under edition 2024; the serial lock keeps
        // no other test reading the variable concurrently.
        unsafe {
            std::env::set_var("RUSTFLAGS", "--cfg=rusi_package_key_test");
        }
        let after = dependency_key(&ws, "dep-lib");
        unsafe {
            std::env::remove_var("RUSTFLAGS");
        }
        assert_ne!(before, after, "a cfg atom from rustflags changes the key");
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn the_rusi_version_moves_every_key() {
        let _guard = serial();
        let ws = temp_workspace("version");
        let metadata = load_metadata(&ws, None).unwrap();
        let analysis_root = std::fs::canonicalize(&ws).unwrap();
        let plans = {
            let pool = crate::module_tree::DiscoveryPool::spawn(1);
            plan_packages(
                &metadata,
                &analysis_root,
                false,
                true,
                None,
                false,
                false,
                &pool,
            )
        }
        .unwrap()
        .plans;
        let one = compute_keys(&metadata, &plans, "4.5.0", KeyScope::All, false).keys;
        let other = compute_keys(&metadata, &plans, "9.9.9", KeyScope::All, false).keys;
        for (id, key_a) in &one {
            let key_b = other.get(id).expect("the other run keyed the same set");
            assert_ne!(key_a, key_b, "the version changes the key of {}", id.repr);
        }
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn a_dependency_macro_change_does_not_move_an_unrelated_dependency() {
        let _guard = serial();
        let ws = temp_workspace("closure");
        let other_before = dependency_key(&ws, "other-lib");
        let path = ws.join("dep-lib/src/lib.rs");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            text.replace("pub fn plain() -> u32 { 7 }", "pub fn plain() -> u32 { 9 }"),
        )
        .unwrap();
        let other_after = dependency_key(&ws, "other-lib");
        assert_eq!(
            other_before, other_after,
            "a sibling dependency's change does not cross closures"
        );
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn a_workspace_code_change_does_not_move_its_dependency() {
        let _guard = serial();
        let ws = temp_workspace("member-change");
        let before = dependency_key(&ws, "dep-lib");
        let path = ws.join("app/src/lib.rs");
        std::fs::write(
            &path,
            "dep_lib::dep_macro!();\npub fn run2() -> u32 { 1 }\n",
        )
        .unwrap();
        let after = dependency_key(&ws, "dep-lib");
        assert_eq!(
            before, after,
            "the dependency's key does not follow the workspace's code"
        );
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn the_checkout_directory_does_not_move_a_key() {
        let _guard = serial();
        let ws = temp_workspace("relocate");
        // Two locations, same content: registry path, checkout path and
        // analysis root stay out of the hashed bytes.
        let copy = std::env::temp_dir().join(format!(
            "rusi-package-key-relocate-copy-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&copy);
        copy_dir(&ws, &copy);
        let original = keys_for(&ws, env!("CARGO_PKG_VERSION"));
        let relocated = keys_for(&copy, env!("CARGO_PKG_VERSION"));
        assert_eq!(original.len(), relocated.len());
        let mut original_keys: Vec<&String> = original.values().collect();
        let mut relocated_keys: Vec<&String> = relocated.values().collect();
        original_keys.sort();
        relocated_keys.sort();
        assert_eq!(original_keys, relocated_keys, "keys survive a relocation");
        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&copy);
    }

    #[test]
    fn a_non_source_file_moves_the_key() {
        let _guard = serial();
        // The key hashes a superset of what discovery reads, so a data file
        // no module tree reaches still moves the key: it may be one an
        // `include_str!` or a `#[path]` names, and hashing more than needed
        // only costs a miss.
        let ws = temp_workspace("data-file");
        let before = dependency_key(&ws, "dep-lib");
        std::fs::write(ws.join("dep-lib/data.txt"), "1").unwrap();
        let after = dependency_key(&ws, "dep-lib");
        assert_ne!(before, after, "a non-source file changes the key");
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn a_file_under_the_root_level_target_directory_does_not_move_the_key() {
        let _guard = serial();
        // A build tree inside a path package changes on every rebuild; the
        // sweep skips it and so does the key.
        let ws = temp_workspace("target-dir");
        let before = dependency_key(&ws, "dep-lib");
        let target = ws.join("dep-lib/target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("artifact.o"), "1").unwrap();
        let after = dependency_key(&ws, "dep-lib");
        assert_eq!(
            before, after,
            "a file under a root-level target/ does not change the key"
        );
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn a_new_target_moves_the_key() {
        let _guard = serial();
        // Target selection is hashed as the list crate_roots reads, so a
        // manifest that gains a target moves the key even when the files on
        // disk do not change.
        let ws = temp_workspace("new-target");
        let before = member_key(&ws, "app");
        std::fs::create_dir_all(ws.join("app/src/bin")).unwrap();
        std::fs::write(ws.join("app/src/bin/tool.rs"), "fn main() {}").unwrap();
        let manifest = ws.join("app/Cargo.toml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        std::fs::write(&manifest, format!("{text}[[bin]]\nname = \"tool\"\n")).unwrap();
        let after = member_key(&ws, "app");
        assert_ne!(before, after, "a new target changes the key");
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn the_input_order_and_the_thread_count_do_not_move_a_key() {
        let _guard = serial();
        let ws = temp_workspace("order");
        let metadata = load_metadata(&ws, None).unwrap();
        let analysis_root = std::fs::canonicalize(&ws).unwrap();
        let plans = {
            let pool = crate::module_tree::DiscoveryPool::spawn(1);
            plan_packages(
                &metadata,
                &analysis_root,
                false,
                true,
                None,
                false,
                false,
                &pool,
            )
        }
        .unwrap()
        .plans;

        let first = compute_keys(
            &metadata,
            &plans,
            env!("CARGO_PKG_VERSION"),
            KeyScope::All,
            false,
        )
        .keys;
        let mut reversed = plans;
        reversed.reverse();
        let second = compute_keys(
            &metadata,
            &reversed,
            env!("CARGO_PKG_VERSION"),
            KeyScope::All,
            false,
        )
        .keys;
        assert_eq!(first, second, "plan order does not reach the keys");
        unsafe {
            std::env::set_var("RUSI_THREADS", "1");
        }
        let plans_single = {
            let pool = crate::module_tree::DiscoveryPool::spawn(1);
            plan_packages(
                &metadata,
                &analysis_root,
                false,
                true,
                None,
                false,
                false,
                &pool,
            )
        }
        .unwrap()
        .plans;
        unsafe {
            std::env::set_var("RUSI_THREADS", "17");
        }
        let plans_many = {
            let pool = crate::module_tree::DiscoveryPool::spawn(1);
            plan_packages(
                &metadata,
                &analysis_root,
                false,
                true,
                None,
                false,
                false,
                &pool,
            )
        }
        .unwrap()
        .plans;
        unsafe {
            std::env::remove_var("RUSI_THREADS");
        }
        let one_thread = compute_keys(
            &metadata,
            &plans_single,
            env!("CARGO_PKG_VERSION"),
            KeyScope::All,
            false,
        )
        .keys;
        let many_threads = compute_keys(
            &metadata,
            &plans_many,
            env!("CARGO_PKG_VERSION"),
            KeyScope::All,
            false,
        )
        .keys;
        assert_eq!(
            one_thread, many_threads,
            "the thread count does not reach the keys"
        );
        let _ = std::fs::remove_dir_all(&ws);
    }

    /// Copies a directory tree without following symlinks.
    fn copy_dir(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    #[test]
    fn an_unrelated_lockfile_change_does_not_move_a_package_key() {
        let _guard = serial();
        let ws = temp_workspace("unrelated-lock");
        let before = dependency_key(&ws, "dep-lib");
        std::fs::create_dir_all(ws.join("extra-lib/src")).unwrap();
        std::fs::write(
            ws.join("extra-lib/Cargo.toml"),
            "[package]\nname = \"extra-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("extra-lib/src/lib.rs"), "pub fn extra() {}\n").unwrap();
        let root_manifest = ws.join("Cargo.toml");
        let text = std::fs::read_to_string(&root_manifest).unwrap();
        std::fs::write(
            &root_manifest,
            text.replace(
                "members = [\"app\", \"dep-lib\", \"other-lib\"]",
                "members = [\"app\", \"dep-lib\", \"other-lib\", \"extra-lib\"]",
            ),
        )
        .unwrap();
        let after = dependency_key(&ws, "dep-lib");
        assert_eq!(
            before, after,
            "adding an unrelated crate to the lockfile leaves dep-lib's key valid"
        );
        // A relevant dependency change does move the key.
        let manifest = ws.join("dep-lib/Cargo.toml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        std::fs::write(
            &manifest,
            text.replace(
                "[features]",
                "[dependencies]\nother-lib = { path = \"../other-lib\" }\n\n[features]",
            ),
        )
        .unwrap();
        let relevant = dependency_key(&ws, "dep-lib");
        assert_ne!(before, relevant, "a new dependency moves the key");
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn a_renamed_dependency_moves_the_package_key() {
        let _guard = serial();
        let ws = temp_workspace("rename");
        let before = member_key(&ws, "app");
        let manifest = ws.join("app/Cargo.toml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        std::fs::write(
            &manifest,
            text.replace(
                "dep-lib = { path = \"../dep-lib\", features = [\"extra\"] }",
                "alias-lib = { package = \"dep-lib\", path = \"../dep-lib\", features = [\"extra\"] }",
            ),
        )
        .unwrap();
        let after = member_key(&ws, "app");
        assert_ne!(
            before, after,
            "renaming a dependency changes the crate name its source can spell"
        );
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn invalid_cached_file_hash_records_are_ignored() {
        let root =
            std::env::temp_dir().join(format!("rusi-file-hash-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cache_dir = root.join("cache");
        let package_root = root.join("package");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&package_root).unwrap();
        let cache = super::FileHashCache {
            dir: Some(cache_dir.clone()),
        };
        let path = cache.cache_path(&package_root).expect("cache path");
        std::fs::write(
            &path,
            "rusi-file-hashes-v1\nsrc/lib.rs\t1\t2\tnot-a-digest\n",
        )
        .unwrap();
        assert!(cache.load(&package_root).is_empty());
        let digest = "a".repeat(64);
        std::fs::write(
            &path,
            format!("rusi-file-hashes-v1\nsrc/lib.rs\t1\t2\t{digest}\n"),
        )
        .unwrap();
        let records = cache.load(&package_root);
        assert_eq!(records.len(), 1);
        assert_eq!(records["src/lib.rs"].digest, digest);
        let _ = std::fs::remove_dir_all(&root);
    }
}
