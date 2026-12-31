//! Crate-root-driven module discovery for the stable backend.
//!
//! The original discovery walked `src/**` and derived each module path from the
//! file path. That is wrong in three ways: files unreachable from any crate root
//! are analyzed anyway, `#[path = "..."]` modules get a bogus path, and targets
//! that are genuinely separate crates (`lib.rs`, `main.rs`, `bin/*.rs`) are
//! conflated into one module namespace.
//!
//! This module instead starts from the Cargo targets of a package and follows
//! `mod` declarations outward, exactly as `rustc` does: inline modules recurse
//! in place, out-of-line modules resolve to `dir/name.rs` or `dir/name/mod.rs`,
//! and `#[path]` overrides both. cfg-disabled `mod` declarations are not
//! followed at all.
//!
//! Files that no root reaches are still reported, flagged as orphans with the
//! old path-derived module path, so switching to this discovery cannot silently
//! lose evidence. A file whose cfg gate is false whatever the target is gets a
//! mark, because no build with these features holds its code. The mark is the
//! same on every host, so a file for another platform does not have it.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use cargo_metadata::Package;
use serde::{Deserialize, Serialize};

use crate::PackageContext;
use crate::cfg::CfgEvaluator;
use crate::macro_expand::{self, MacroFilePrepass};
use crate::{HashMap, HashSet};

/// A crate root belonging to one Cargo target.
#[derive(Debug, Clone)]
pub(crate) struct CrateRoot {
    /// Target name as Cargo reports it (`my-lib`, `my-bin`, ...).
    pub(crate) target_name: String,
    /// Primary target kind (`lib`, `bin`, `test`, ...).
    pub(crate) target_kind: String,
    pub(crate) path: PathBuf,
}

/// One Rust file to analyze, with the module path it actually occupies.
///
/// Part of a package's serialized analysis values (`package_cache`); `path`
/// is absolute, as discovery found it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DiscoveredFile {
    pub(crate) path: PathBuf,
    /// Module path relative to the crate root, empty for the root itself.
    pub(crate) module_path: Vec<String>,
    /// Cargo target that reached this file; with `target_kind`, it decides the
    /// crate that roots the file's qualified names (see [`crate_path`]).
    pub(crate) target_name: String,
    pub(crate) target_kind: String,
    /// True when no crate root reached this file and the module path was
    /// derived from the file path as a fallback.
    #[allow(dead_code)]
    pub(crate) orphan: bool,
    /// True when a `#[cfg]` leaves the file out of the build on every target:
    /// the gate of the `mod` item that names it, its own `#![cfg]`, or a gate
    /// above one of these is false whatever the target is (see
    /// [`FileReach`]).
    pub(crate) cfg_disabled: bool,
    /// The kind of code the file holds: that of the first Cargo target whose
    /// crate root reaches it on any platform, or `test` when only a build with
    /// `cfg(test)` can hold it. `None` when no target reaches it. Unlike
    /// `target_kind`, it does not depend on the host.
    pub(crate) reached_kind: Option<String>,
}

/// The outcome of discovery for one package.
///
/// Discovery reads each file once and parses it once: the parse that walks
/// the `mod` tree also feeds the macro pre-pass, and the text is kept for
/// the analysis pass so no file is read from disk twice. `prepasses` and
/// `sources` line up with `files` by index.
#[derive(Debug, Clone, Default)]
pub(crate) struct ModuleTree {
    pub(crate) files: Vec<DiscoveredFile>,
    /// The macro pre-pass result of each file, extracted from the one parse
    /// discovery made. Every position carries a value; a file that could not
    /// be read or parsed carries an empty pre-pass.
    pub(crate) prepasses: Vec<MacroFilePrepass>,
    /// Each file's text, taken by the analysis pass so the file is not read
    /// again. `None` where the file could not be read here, which sends the
    /// analysis pass back to disk so the failure is reported there as before.
    pub(crate) sources: Vec<Option<String>>,
    /// The worker-local parsed syntax id of each file, when the file was parsed
    /// in this run. A package loaded from the dependency cache has no id.
    pub(crate) parse_ids: Vec<Option<u64>>,
    /// Human-readable notes (unresolved `mod` declarations, orphan files) for
    /// the caller to turn into report diagnostics.
    pub(crate) notes: Vec<ModuleTreeNote>,
    /// The files no crate root reaches on any target, sorted. Another file may
    /// still name one in a way that is not a `mod` item, as `include!` does.
    pub(crate) unrooted: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ModuleTreeNote {
    pub(crate) message: String,
    /// Path of the file the note is about, as discovery found it, when known.
    pub(crate) file_path: Option<PathBuf>,
}

/// Selects the Cargo targets that act as crate roots for analysis.
///
/// Test, bench, and example targets are only included with `include_tests`,
/// matching how the previous discovery treated the `tests/` directory.
pub(crate) fn crate_roots(
    package: &Package,
    include_tests: bool,
    library_only: bool,
) -> Vec<CrateRoot> {
    let mut roots = Vec::new();
    for target in &package.targets {
        let kind = target
            .kind
            .first()
            .map(|kind| kind.to_string())
            .unwrap_or_default();
        let selected = match kind.as_str() {
            "lib" | "rlib" | "dylib" | "staticlib" | "cdylib" | "proc-macro" => true,
            "bin" => !library_only,
            "test" | "bench" | "example" => include_tests && !library_only,
            // `custom-build` is build.rs: it never ships in the artifact under
            // analysis, so it is not a crate root here.
            _ => false,
        };
        if !selected {
            continue;
        }
        roots.push(CrateRoot {
            target_name: target.name.clone(),
            target_kind: kind,
            path: target.src_path.as_std_path().to_path_buf(),
        });
    }
    // The program's own targets come first, so a file that a test target also
    // names belongs to them.
    roots.sort_by(|left, right| {
        let key = |root: &CrateRoot| {
            let is_test = matches!(root.target_kind.as_str(), "test" | "bench" | "example");
            (is_test, root.path.clone(), root.target_name.clone())
        };
        key(left).cmp(&key(right))
    });
    roots
}

/// [`discover_with_pool`] on a pool of its own, for tests.
#[cfg(test)]
pub(crate) fn discover(
    package_ctx: &PackageContext,
    roots: &[CrateRoot],
    evaluator: &CfgEvaluator,
    include_tests: bool,
    analysis_root: &Path,
    edition_2021: bool,
) -> Result<ModuleTree> {
    let pool = DiscoveryPool::spawn(crate::analysis_worker_count());
    let tree = discover_with_pool(
        package_ctx,
        roots,
        evaluator,
        include_tests,
        analysis_root,
        edition_2021,
        &pool,
    );
    drop(pool);
    tree
}

/// Walks every crate root of the package, then sweeps for orphan files.
///
/// Every `.rs` file under the package's source tree (and its test tree when
/// tests are included) is parsed as soon as the package is planned, on the
/// package's shared workers. The module walk resolves `mod` declarations from
/// the retained syntax trees, then the macro pre-pass runs over the trees in
/// parallel once each file's module path is known. A file the tree reaches
/// outside the walked set is parsed on demand.
pub(crate) fn discover_with_pool(
    package_ctx: &PackageContext,
    roots: &[CrateRoot],
    evaluator: &CfgEvaluator,
    include_tests: bool,
    analysis_root: &Path,
    edition_2021: bool,
    pool: &DiscoveryPool,
) -> Result<ModuleTree> {
    let allowed_root = crate::canonical_path(&package_ctx.root_dir);
    let package_files =
        walk_package_rust_files(&package_ctx.root_dir, &allowed_root, include_tests);
    let root_kinds: Vec<(PathBuf, String)> = roots
        .iter()
        .filter_map(|root| {
            let path = contained_file(&root.path, &allowed_root)?;
            Some((path, root.target_kind.clone()))
        })
        .collect();
    let root_paths: HashSet<PathBuf> = root_kinds.iter().map(|(path, _)| path.clone()).collect();
    let parsed = pool.parse_files(
        &package_files,
        &root_paths,
        evaluator,
        &allowed_root,
        &package_ctx.root_dir,
        analysis_root,
        edition_2021,
    );
    let parse_map: HashMap<PathBuf, ParsedFileMeta> = parsed.into_iter().collect();
    let mut claimed: HashSet<PathBuf> = HashSet::with_hasher(Default::default());
    let mut walked: HashMap<PathBuf, WalkedFile> = HashMap::with_hasher(Default::default());
    let mut disabled: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut root_notes: Vec<Vec<ModuleTreeNote>> = Vec::new();

    for root in roots {
        if !root.path.is_file() {
            root_notes.push(vec![ModuleTreeNote {
                message: format!(
                    "crate root for target `{}` does not exist: {}",
                    root.target_name,
                    root.path.display()
                ),
                file_path: None,
            }]);
            continue;
        }
        let Some(root_path) = contained_file(&root.path, &allowed_root) else {
            root_notes.push(vec![ModuleTreeNote {
                message: format!(
                    "crate root for target `{}` resolves outside the package directory and was \
                     skipped: {}",
                    root.target_name,
                    root.path.display()
                ),
                file_path: None,
            }]);
            continue;
        };
        let mut notes = Vec::new();
        visit_reached_file(
            pool,
            &root_path,
            Vec::new(),
            root,
            evaluator,
            edition_2021,
            &allowed_root,
            &package_ctx.root_dir,
            analysis_root,
            &parse_map,
            &mut claimed,
            &mut walked,
            &mut disabled,
            &mut notes,
        );
        root_notes.push(notes);
    }

    let mut orphans = collect_orphans(package_ctx, &claimed, include_tests)?;
    if !package_ctx.workspace_member {
        orphans.retain(|path| {
            !disabled
                .iter()
                .any(|(file, dir)| path == file || path.starts_with(dir))
        });
    }
    let mut swept = Vec::with_capacity(orphans.len());
    for path in &orphans {
        if !claimed.insert(path.clone()) {
            continue;
        }
        swept.push(path);
        let meta = parse_map.get(path).cloned().unwrap_or_else(|| {
            pool.parse_one(
                path,
                false,
                evaluator,
                &allowed_root,
                &package_ctx.root_dir,
                analysis_root,
                edition_2021,
            )
        });
        let module_path = crate::module_path_for_file(package_ctx, path);
        walked.insert(
            path.clone(),
            WalkedFile {
                path: path.clone(),
                module_path,
                target_name: package_ctx.package_name.clone(),
                target_kind: "unknown".to_string(),
                orphan: true,
                gates: meta.gates,
                source: meta.source,
                parse_id: meta.parse_id,
                prepass: meta.prepass,
                prepass_ready: true,
            },
        );
    }
    let reach = FileReach::of(&walked, &parse_map, &root_kinds, include_tests, |path| {
        pool.parse_one(
            path,
            false,
            evaluator,
            &allowed_root,
            &package_ctx.root_dir,
            analysis_root,
            edition_2021,
        )
        .gates
    });
    root_notes.push(
        swept
            .into_iter()
            .map(|path| ModuleTreeNote {
                message: format!(
                    "{}; module path derived from the file path",
                    if reach.off.contains(path) {
                        "file is left out of the build by a `#[cfg]` on every target"
                    } else if reach.rooted.contains_key(path) {
                        "file is left out of the build by a `#[cfg]` on this target"
                    } else {
                        "file is not reachable from any crate root"
                    }
                ),
                file_path: Some(path.clone()),
            })
            .collect(),
    );
    let mut tree = ModuleTree::default();
    let mut files: Vec<WalkedFile> = walked.into_values().collect();
    files.sort_by(|left, right| left.path.cmp(&right.path));
    tree.unrooted = files
        .iter()
        .filter(|file| !reach.off.contains(&file.path) && !reach.rooted.contains_key(&file.path))
        .map(|file| file.path.clone())
        .collect();
    let prepass_requests: Vec<(usize, u64, Vec<String>, String)> = files
        .iter()
        .enumerate()
        .filter(|(_, file)| !file.prepass_ready)
        .map(|(index, file)| {
            (
                index,
                file.parse_id,
                file.module_path.clone(),
                crate::relative_display_path(analysis_root, &file.path),
            )
        })
        .collect();
    let prepasses = pool.prepasse_files(prepass_requests, evaluator, edition_2021);
    let mut prepasses_by_index: HashMap<usize, MacroFilePrepass> = prepasses.into_iter().collect();
    for (index, file) in files.into_iter().enumerate() {
        let prepass = if file.prepass_ready {
            file.prepass
        } else {
            prepasses_by_index.remove(&index).unwrap_or_default()
        };
        tree.files.push(DiscoveredFile {
            cfg_disabled: reach.off.contains(&file.path),
            reached_kind: if reach.test_only.contains(&file.path) {
                Some("test".to_string())
            } else {
                reach.rooted.get(&file.path).cloned()
            },
            path: file.path,
            module_path: file.module_path,
            target_name: file.target_name,
            target_kind: file.target_kind,
            orphan: file.orphan,
        });
        tree.sources.push(file.source);
        tree.prepasses.push(prepass);
        tree.parse_ids.push(Some(file.parse_id));
    }
    for notes in root_notes {
        tree.notes.extend(notes);
    }
    Ok(tree)
}

struct WalkedFile {
    path: PathBuf,
    module_path: Vec<String>,
    target_name: String,
    target_kind: String,
    orphan: bool,
    gates: FileGates,
    source: Option<String>,
    parse_id: u64,
    prepass: MacroFilePrepass,
    prepass_ready: bool,
}

#[derive(Clone)]
struct ParsedFileMeta {
    parse_id: u64,
    source: Option<String>,
    read_error: Option<String>,
    children: Vec<WalkedChild>,
    gates: FileGates,
    prepass: MacroFilePrepass,
    guessed_module_path: Vec<String>,
}

#[derive(Clone)]
enum WalkedChild {
    Inline {
        name: String,
        nested: Vec<WalkedChild>,
    },
    File {
        name: String,
        path: PathBuf,
    },
    Disabled {
        file: PathBuf,
        dir: PathBuf,
    },
    Unresolved {
        name: String,
        declared_in: Vec<String>,
    },
}

/// The cfg gates of a file, as far as they hold on every target.
///
/// `WalkedChild` says what the host's build does with each `mod` item. This
/// says what every build does, so it names the files for all targets.
#[derive(Debug, Clone, Default)]
struct FileGates {
    /// The file's own `#![cfg]`.
    own: Gate,
    /// The files its `mod` items name on any target.
    names: Vec<NamedFile>,
}

#[derive(Debug, Clone)]
struct NamedFile {
    path: PathBuf,
    /// The gate of the `mod` item and of the inline modules around it.
    gate: Gate,
}

/// The files of the workspace that belong to no crate: no crate root reaches
/// them on any target, and no code that a build can hold mentions their name.
///
/// A file can be compiled without a `mod` item that shows it, through
/// `include!` or a macro that writes the `mod`. So the name of the module or
/// of its directory anywhere in the text of another file is enough to leave
/// the file out of the result.
pub(crate) fn files_no_code_names<'t>(
    trees: impl Iterator<Item = &'t ModuleTree> + Clone,
) -> Vec<PathBuf> {
    let mut unnamed: Vec<&PathBuf> = trees.clone().flat_map(|tree| &tree.unrooted).collect();
    unnamed.sort();
    unnamed.dedup();
    if unnamed.is_empty() {
        return Vec::new();
    }
    let is_unnamed: HashSet<&PathBuf> = unnamed.iter().copied().collect();
    let mut readers: Vec<&PathBuf> = trees
        .flat_map(|tree| &tree.files)
        .filter(|file| !file.cfg_disabled && !is_unnamed.contains(&file.path))
        .map(|file| &file.path)
        .collect();
    while let Some(reader) = readers.pop() {
        if unnamed.is_empty() {
            break;
        }
        let Ok(text) = std::fs::read_to_string(reader) else {
            return Vec::new();
        };
        let words: HashSet<&str> = text
            .split(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '-')
            .collect();
        unnamed.retain(|path| {
            let named = module_names(path).any(|name| words.contains(name));
            if named {
                readers.push(path);
            }
            !named
        });
    }
    unnamed.into_iter().cloned().collect()
}

/// The words that can name a file: its stem, and its directory for `mod.rs`.
fn module_names(path: &Path) -> impl Iterator<Item = &str> {
    let stem = path.file_stem().and_then(|stem| stem.to_str());
    let directory = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str());
    match stem {
        Some("mod") => directory,
        stem => stem,
    }
    .into_iter()
}

/// Which builds a gate keeps its code out of, whatever the target is.
#[derive(Debug, Clone, Copy, Default)]
struct Gate {
    /// The builds without `cfg(test)`.
    off: bool,
    /// The builds with it.
    off_in_tests: bool,
}

impl Gate {
    fn within(self, inner: Self) -> Self {
        Self {
            off: self.off || inner.off,
            off_in_tests: self.off_in_tests || inner.off_in_tests,
        }
    }

    fn is_off(self, tests: bool) -> bool {
        if tests { self.off_in_tests } else { self.off }
    }
}

/// Evaluates gates for the builds with and without `cfg(test)`.
struct GateReader {
    plain: CfgEvaluator,
    tests: CfgEvaluator,
}

impl GateReader {
    fn new(evaluator: &CfgEvaluator) -> Self {
        Self {
            plain: evaluator.with_test(false),
            tests: evaluator.with_test(true),
        }
    }

    fn gate(&self, attrs: &[syn::Attribute]) -> Gate {
        // Most items have no gate.
        if !attrs.iter().any(|attr| attr.path().is_ident("cfg")) {
            return Gate::default();
        }
        Gate {
            off: self.plain.attrs_disabled_on_every_target(attrs),
            off_in_tests: self.tests.attrs_disabled_on_every_target(attrs),
        }
    }
}

/// Which files of a package a build can hold, whatever its target.
///
/// A file is off when a gate that is false on every target stands before it,
/// at the file itself or at any file on the way to it, and no other way leads
/// to it from a crate root. A file that no `mod` item names is not off, since
/// a gate says nothing about it; it is not `rooted` either.
struct FileReach {
    /// The files that are off in the analyzed build, which has `cfg(test)` when
    /// tests are included.
    off: HashSet<PathBuf>,
    /// The files that are off in every build without `cfg(test)`, and not in
    /// one with it.
    test_only: HashSet<PathBuf>,
    /// The files a crate root reaches on some target, with the kind of the first
    /// Cargo target that does.
    rooted: HashMap<PathBuf, String>,
}

impl FileReach {
    /// `parse` reads the gates of a file that only another target's build
    /// reaches.
    fn of(
        walked: &HashMap<PathBuf, WalkedFile>,
        parse_map: &HashMap<PathBuf, ParsedFileMeta>,
        roots: &[(PathBuf, String)],
        include_tests: bool,
        parse: impl Fn(&Path) -> FileGates,
    ) -> Self {
        let mut files: HashMap<PathBuf, FileGates> = HashMap::with_hasher(Default::default());
        let mut named: HashSet<PathBuf> = HashSet::with_hasher(Default::default());
        let mut queue: Vec<PathBuf> = walked.keys().cloned().collect();
        while let Some(path) = queue.pop() {
            if files.contains_key(&path) {
                continue;
            }
            let gates = match (walked.get(&path), parse_map.get(&path)) {
                (Some(file), _) => file.gates.clone(),
                (None, Some(meta)) => meta.gates.clone(),
                (None, None) => parse(&path),
            };
            for file in &gates.names {
                named.insert(file.path.clone());
                queue.push(file.path.clone());
            }
            files.insert(path, gates);
        }

        let plain = off_files(&files, &named, roots, false);
        let tests = off_files(&files, &named, roots, true);
        let test_only = plain.difference(&tests).cloned().collect();
        let mut rooted: HashMap<PathBuf, String> = HashMap::with_hasher(Default::default());
        for (root, kind) in roots {
            if !files.contains_key(root) {
                continue;
            }
            for path in let_through(&files, include_tests, [root.as_path()]) {
                rooted
                    .entry(path.to_path_buf())
                    .or_insert_with(|| kind.clone());
            }
        }
        Self {
            off: if include_tests { tests } else { plain },
            test_only,
            rooted,
        }
    }
}

/// The files the gates let through on some target, on the way from `starts`.
fn let_through<'f>(
    files: &'f HashMap<PathBuf, FileGates>,
    tests: bool,
    starts: impl IntoIterator<Item = &'f Path>,
) -> HashSet<&'f Path> {
    let mut reached: HashSet<&Path> = HashSet::with_hasher(Default::default());
    let mut queue: Vec<&Path> = starts.into_iter().collect();
    while let Some(path) = queue.pop() {
        let gates = &files[path];
        if !gates.own.is_off(tests) && reached.insert(path) {
            queue.extend(
                gates
                    .names
                    .iter()
                    .filter(|file| !file.gate.is_off(tests))
                    .map(|file| file.path.as_path()),
            );
        }
    }
    reached
}

/// The files behind a gate that is false on every target. `tests` tells
/// whether the build has `cfg(test)`.
fn off_files(
    files: &HashMap<PathBuf, FileGates>,
    named: &HashSet<PathBuf>,
    roots: &[(PathBuf, String)],
    tests: bool,
) -> HashSet<PathBuf> {
    let starts = files
        .keys()
        .filter(|path| !named.contains(*path) || roots.iter().any(|(root, _)| root == *path))
        .map(PathBuf::as_path);
    let reached = let_through(files, tests, starts);
    let mut off: HashSet<PathBuf> = HashSet::with_hasher(Default::default());
    let mut queue: Vec<&Path> = Vec::new();
    for (path, gates) in files {
        if gates.own.is_off(tests) {
            queue.push(path);
        }
        queue.extend(
            gates
                .names
                .iter()
                .filter(|file| file.gate.is_off(tests))
                .map(|file| file.path.as_path()),
        );
    }
    while let Some(path) = queue.pop() {
        if !reached.contains(path) && off.insert(path.to_path_buf()) {
            queue.extend(files[path].names.iter().map(|file| file.path.as_path()));
        }
    }
    off
}

#[allow(clippy::too_many_arguments)]
fn visit_reached_file(
    pool: &DiscoveryPool,
    path: &Path,
    module_path: Vec<String>,
    root: &CrateRoot,
    evaluator: &CfgEvaluator,
    edition_2021: bool,
    allowed_root: &Path,
    package_root: &Path,
    analysis_root: &Path,
    parse_map: &HashMap<PathBuf, ParsedFileMeta>,
    claimed: &mut HashSet<PathBuf>,
    walked: &mut HashMap<PathBuf, WalkedFile>,
    disabled: &mut Vec<(PathBuf, PathBuf)>,
    notes: &mut Vec<ModuleTreeNote>,
) {
    if !claimed.insert(path.to_path_buf()) {
        return;
    }
    let meta = parse_map.get(path).cloned().unwrap_or_else(|| {
        pool.parse_one(
            path,
            module_path.is_empty(),
            evaluator,
            allowed_root,
            package_root,
            analysis_root,
            edition_2021,
        )
    });
    if let Some(error) = &meta.read_error {
        notes.push(ModuleTreeNote {
            message: format!("could not read module file: {error}"),
            file_path: Some(path.to_path_buf()),
        });
    }
    let children = shift_children(meta.children, &module_path);
    let prepass_ready = meta.guessed_module_path == module_path;
    walked.insert(
        path.to_path_buf(),
        WalkedFile {
            path: path.to_path_buf(),
            module_path: module_path.clone(),
            target_name: root.target_name.clone(),
            target_kind: root.target_kind.clone(),
            orphan: false,
            gates: meta.gates,
            source: meta.source,
            parse_id: meta.parse_id,
            prepass: meta.prepass,
            prepass_ready,
        },
    );
    visit_children(
        pool,
        path,
        &children,
        &module_path,
        root,
        evaluator,
        edition_2021,
        allowed_root,
        package_root,
        analysis_root,
        parse_map,
        claimed,
        walked,
        disabled,
        notes,
    );
}

#[allow(clippy::too_many_arguments)]
fn visit_children(
    pool: &DiscoveryPool,
    owner: &Path,
    children: &[WalkedChild],
    module_path: &[String],
    root: &CrateRoot,
    evaluator: &CfgEvaluator,
    edition_2021: bool,
    allowed_root: &Path,
    package_root: &Path,
    analysis_root: &Path,
    parse_map: &HashMap<PathBuf, ParsedFileMeta>,
    claimed: &mut HashSet<PathBuf>,
    walked: &mut HashMap<PathBuf, WalkedFile>,
    disabled: &mut Vec<(PathBuf, PathBuf)>,
    notes: &mut Vec<ModuleTreeNote>,
) {
    for child in children {
        match child {
            WalkedChild::Inline { name, nested } => {
                let mut nested_path = module_path.to_vec();
                nested_path.push(name.clone());
                visit_children(
                    pool,
                    owner,
                    nested,
                    &nested_path,
                    root,
                    evaluator,
                    edition_2021,
                    allowed_root,
                    package_root,
                    analysis_root,
                    parse_map,
                    claimed,
                    walked,
                    disabled,
                    notes,
                );
            }
            WalkedChild::Disabled { file, dir } => {
                disabled.push((file.clone(), dir.clone()));
            }
            WalkedChild::Unresolved { name, declared_in } => notes.push(ModuleTreeNote {
                message: format!(
                    "could not resolve `mod {name};` declared in module path `{}`",
                    if declared_in.is_empty() {
                        "<crate root>".to_string()
                    } else {
                        declared_in.join("::")
                    }
                ),
                file_path: Some(owner.to_path_buf()),
            }),
            WalkedChild::File { name, path } => {
                let mut child_path = module_path.to_vec();
                child_path.push(name.clone());
                visit_reached_file(
                    pool,
                    path,
                    child_path,
                    root,
                    evaluator,
                    edition_2021,
                    allowed_root,
                    package_root,
                    analysis_root,
                    parse_map,
                    claimed,
                    walked,
                    disabled,
                    notes,
                );
            }
        }
    }
}

fn shift_children(children: Vec<WalkedChild>, prefix: &[String]) -> Vec<WalkedChild> {
    children
        .into_iter()
        .map(|child| match child {
            WalkedChild::Inline { name, nested } => WalkedChild::Inline {
                name,
                nested: shift_children(nested, prefix),
            },
            WalkedChild::Unresolved { name, declared_in } => {
                let mut full = prefix.to_vec();
                full.extend(declared_in);
                WalkedChild::Unresolved {
                    name,
                    declared_in: full,
                }
            }
            other => other,
        })
        .collect()
}

fn walk_package_rust_files(
    root_dir: &Path,
    allowed_root: &Path,
    include_tests: bool,
) -> Vec<PathBuf> {
    fn visit(dir: &Path, allowed_root: &Path, files: &mut Vec<PathBuf>) {
        let Ok(metadata) = fs::symlink_metadata(dir) else {
            return;
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return;
        }
        let Ok(canonical_dir) = fs::canonicalize(dir) else {
            return;
        };
        if !canonical_dir.starts_with(allowed_root) {
            return;
        }
        let Ok(entries) = fs::read_dir(&canonical_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("");
                if name == "target" || name == ".git" {
                    continue;
                }
                visit(&path, allowed_root, files);
            } else if metadata.is_file()
                && path.extension().is_some_and(|ext| ext == "rs")
                && let Ok(canonical) = fs::canonicalize(&path)
                && canonical.starts_with(allowed_root)
            {
                files.push(canonical);
            }
        }
    }
    let mut files = Vec::new();
    visit(&root_dir.join("src"), allowed_root, &mut files);
    if include_tests {
        visit(&root_dir.join("tests"), allowed_root, &mut files);
    }
    files.sort();
    files
}

struct ParsedEntry {
    syntax: Option<syn::File>,
    analysis_error: Option<String>,
}

struct ParseJob {
    parse_id: u64,
    path: PathBuf,
    is_crate_root: bool,
    evaluator: std::sync::Arc<CfgEvaluator>,
    allowed_root: std::sync::Arc<PathBuf>,
    package_root: std::sync::Arc<PathBuf>,
    analysis_root: std::sync::Arc<PathBuf>,
    edition_2021: bool,
    reply: std::sync::mpsc::Sender<(u64, usize, ParseOutcome)>,
}

enum ParseOutcome {
    Done(Box<ParsedFileMeta>),
    Panicked(Box<dyn std::any::Any + Send>),
}

struct PrepassJob {
    parse_id: u64,
    slot: usize,
    module_path: Vec<String>,
    relative_path: String,
    evaluator: std::sync::Arc<CfgEvaluator>,
    edition_2021: bool,
    reply: std::sync::mpsc::Sender<(usize, PrepassOutcome)>,
}

enum PrepassOutcome {
    Done(Option<MacroFilePrepass>),
    Panicked(Box<dyn std::any::Any + Send>),
}

struct AnalyzeJob {
    slot: usize,
    parse_id: u64,
    task: crate::planning::FileAnalysisTask,
    analysis_root: std::sync::Arc<PathBuf>,
    macro_table: std::sync::Arc<macro_expand::MacroScopeTable>,
    reply: std::sync::mpsc::Sender<(usize, AnalyzeOutcome)>,
}

pub(crate) enum AnalyzeOutcome {
    Done(Box<Result<crate::AnalyzedFile, String>>),
    Panicked(Box<dyn std::any::Any + Send>),
}

struct ApiJob {
    slot: usize,
    parse_id: u64,
    request: crate::api_discovery::ApiCollectRequest,
    reply: std::sync::mpsc::Sender<(usize, ApiOutcome)>,
}

enum ApiOutcome {
    Done(crate::api_discovery::ApiDiscoveryFacts),
    Panicked(Box<dyn std::any::Any + Send>),
}

/// Reads the syntax tree of a file on the worker that holds it.
struct ReadJob {
    parse_id: u64,
    read: Box<dyn FnOnce(&syn::File) + Send>,
}

enum PoolJob {
    Parse(Box<ParseJob>),
    Prepass(Box<PrepassJob>),
    Analyze(Box<AnalyzeJob>),
    Api(Box<ApiJob>),
    Read(Box<ReadJob>),
    Clear(std::sync::mpsc::Sender<()>),
}

enum WorkerJob {
    Pool(PoolJob),
    Task(crate::runtime::ErasedTask, TaskDone),
}

impl ParseJob {
    fn run(self, worker: usize, parsed_store: &mut HashMap<u64, ParsedEntry>) {
        let ParseJob {
            parse_id,
            path,
            is_crate_root,
            evaluator,
            allowed_root,
            package_root,
            analysis_root,
            edition_2021,
            reply,
        } = self;
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let source = match fs::read_to_string(&path) {
                Ok(source) => {
                    crate::stats::FileWorkPhase::Discovery.count_read();
                    source
                }
                Err(error) => {
                    parsed_store.insert(
                        parse_id,
                        ParsedEntry {
                            syntax: None,
                            analysis_error: Some(format!("failed to read {}", path.display())),
                        },
                    );
                    return ParsedFileMeta {
                        parse_id,
                        source: None,
                        read_error: Some(error.to_string()),
                        children: Vec::new(),
                        gates: FileGates::default(),
                        prepass: MacroFilePrepass::default(),
                        guessed_module_path: Vec::new(),
                    };
                }
            };
            let syntax = match crate::nesting::parse_file(&source) {
                Ok(syntax) => {
                    crate::stats::FileWorkPhase::Discovery.count_parsed();
                    syntax
                }
                Err(reason) => {
                    let message = format!("failed to parse {}: {reason}", path.display());
                    parsed_store.insert(
                        parse_id,
                        ParsedEntry {
                            syntax: None,
                            analysis_error: Some(message),
                        },
                    );
                    return ParsedFileMeta {
                        parse_id,
                        source: Some(source),
                        read_error: None,
                        children: Vec::new(),
                        gates: FileGates::default(),
                        prepass: MacroFilePrepass::default(),
                        guessed_module_path: Vec::new(),
                    };
                }
            };
            let child_dir = child_module_dir(&path, is_crate_root);
            let attr_dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
            let children = collect_children(
                &syntax.items,
                &child_dir,
                &attr_dir,
                &[],
                &allowed_root,
                &evaluator,
            );
            let gate_reader = GateReader::new(&evaluator);
            let mut gates = FileGates {
                own: gate_reader.gate(&syntax.attrs),
                names: Vec::new(),
            };
            collect_named_files(
                &syntax.items,
                &child_dir,
                &attr_dir,
                Gate::default(),
                &allowed_root,
                &evaluator,
                &gate_reader,
                &mut gates.names,
            );
            let guessed_module_path: Vec<String> =
                crate::module_path_for_file_under(&package_root, &path);
            let relative_path = crate::relative_display_path(&analysis_root, &path);
            let prepass = macro_expand::prepass_from_parsed(
                &syntax,
                &guessed_module_path,
                &relative_path,
                &evaluator,
                edition_2021,
            );
            parsed_store.insert(
                parse_id,
                ParsedEntry {
                    syntax: Some(syntax),
                    analysis_error: None,
                },
            );
            ParsedFileMeta {
                parse_id,
                source: Some(source),
                read_error: None,
                children,
                gates,
                prepass,
                guessed_module_path,
            }
        }));
        let result = match outcome {
            Ok(meta) => ParseOutcome::Done(Box::new(meta)),
            Err(panic) => ParseOutcome::Panicked(panic),
        };
        let _ = reply.send((parse_id, worker, result));
    }
}

impl PrepassJob {
    fn run(self, parsed_store: &HashMap<u64, ParsedEntry>) {
        let PrepassJob {
            parse_id,
            slot,
            module_path,
            relative_path,
            evaluator,
            edition_2021,
            reply,
        } = self;
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            parsed_store
                .get(&parse_id)
                .and_then(|entry| entry.syntax.as_ref())
                .map(|syntax| {
                    macro_expand::prepass_from_parsed(
                        syntax,
                        &module_path,
                        &relative_path,
                        &evaluator,
                        edition_2021,
                    )
                })
        }));
        let result = match outcome {
            Ok(prepass) => PrepassOutcome::Done(prepass),
            Err(panic) => PrepassOutcome::Panicked(panic),
        };
        let _ = reply.send((slot, result));
    }
}

impl AnalyzeJob {
    fn run(self, parsed_store: &HashMap<u64, ParsedEntry>) {
        let AnalyzeJob {
            slot,
            parse_id,
            task,
            analysis_root,
            macro_table,
            reply,
        } = self;
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Some(entry) = parsed_store.get(&parse_id) else {
                return Err("the parsed syntax tree for this file is not available".to_string());
            };
            let Some(syntax) = entry.syntax.as_ref() else {
                return Err(entry
                    .analysis_error
                    .clone()
                    .unwrap_or_else(|| "failed to parse source".to_string()));
            };
            crate::pipeline::analyze_parsed(&task, &analysis_root, syntax, &macro_table)
                .map_err(|error| error.to_string())
        }));
        let result = match outcome {
            Ok(result) => AnalyzeOutcome::Done(Box::new(result)),
            Err(panic) => AnalyzeOutcome::Panicked(panic),
        };
        let _ = reply.send((slot, result));
    }
}

impl ApiJob {
    fn run(self, parsed_store: &HashMap<u64, ParsedEntry>) {
        let ApiJob {
            slot,
            parse_id,
            request,
            reply,
        } = self;
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Some(syntax) = parsed_store
                .get(&parse_id)
                .and_then(|entry| entry.syntax.as_ref())
            else {
                return crate::api_discovery::ApiDiscoveryFacts::default();
            };
            crate::api_discovery::collect_facts_from_parsed(request, syntax)
        }));
        let result = match outcome {
            Ok(facts) => ApiOutcome::Done(facts),
            Err(panic) => ApiOutcome::Panicked(panic),
        };
        let _ = reply.send((slot, result));
    }
}

type TaskDone = std::sync::mpsc::Sender<Result<(), Box<dyn std::any::Any + Send>>>;

struct PoolState {
    parse_queue: VecDeque<PoolJob>,
    task_queue: VecDeque<(crate::runtime::ErasedTask, TaskDone)>,
    worker_queues: Vec<VecDeque<PoolJob>>,
    owners: HashMap<u64, usize>,
    shutdown: bool,
}

pub(crate) struct DiscoveryPool {
    state: std::sync::Arc<(std::sync::Mutex<PoolState>, std::sync::Condvar)>,
    handles: Vec<std::thread::JoinHandle<()>>,
    next_id: std::sync::atomic::AtomicU64,
}

impl DiscoveryPool {
    pub(crate) fn spawn(workers: usize) -> Self {
        let workers = workers.max(1);
        let state = std::sync::Arc::new((
            std::sync::Mutex::new(PoolState {
                parse_queue: VecDeque::new(),
                task_queue: VecDeque::new(),
                worker_queues: (0..workers).map(|_| VecDeque::new()).collect(),
                owners: HashMap::with_hasher(Default::default()),
                shutdown: false,
            }),
            std::sync::Condvar::new(),
        ));
        let mut handles = Vec::with_capacity(workers);
        for worker in 0..workers {
            let state = std::sync::Arc::clone(&state);
            let handle = std::thread::Builder::new()
                .name("rusi-discovery".to_string())
                .stack_size(crate::analysis_stack_size())
                .spawn(move || {
                    let mut parsed_store: HashMap<u64, ParsedEntry> =
                        HashMap::with_hasher(Default::default());
                    let (lock, condvar) = &*state;
                    loop {
                        let job = {
                            let mut guard = match lock.lock() {
                                Ok(guard) => guard,
                                Err(_) => return,
                            };
                            loop {
                                if let Some(job) = guard.worker_queues[worker].pop_front() {
                                    break Some(WorkerJob::Pool(job));
                                }
                                if let Some(job) = guard.parse_queue.pop_front() {
                                    break Some(WorkerJob::Pool(job));
                                }
                                if let Some((task, done)) = guard.task_queue.pop_front() {
                                    break Some(WorkerJob::Task(task, done));
                                }
                                if guard.shutdown {
                                    break None;
                                }
                                guard = match condvar.wait(guard) {
                                    Ok(guard) => guard,
                                    Err(_) => return,
                                };
                            }
                        };
                        let Some(job) = job else {
                            return;
                        };
                        match job {
                            WorkerJob::Pool(PoolJob::Parse(job)) => {
                                job.run(worker, &mut parsed_store)
                            }
                            WorkerJob::Pool(PoolJob::Prepass(job)) => job.run(&parsed_store),
                            WorkerJob::Pool(PoolJob::Analyze(job)) => job.run(&parsed_store),
                            WorkerJob::Pool(PoolJob::Api(job)) => job.run(&parsed_store),
                            WorkerJob::Pool(PoolJob::Read(job)) => {
                                let entry = parsed_store.get(&job.parse_id);
                                if let Some(syntax) = entry.and_then(|entry| entry.syntax.as_ref())
                                {
                                    (job.read)(syntax);
                                }
                            }
                            WorkerJob::Pool(PoolJob::Clear(reply)) => {
                                parsed_store.clear();
                                let _ = reply.send(());
                            }
                            WorkerJob::Task(task, done) => {
                                let outcome = std::panic::catch_unwind(
                                    std::panic::AssertUnwindSafe(|| unsafe { task.execute() }),
                                );
                                let _ = done.send(outcome);
                            }
                        }
                    }
                })
                .expect("failed to spawn a discovery worker");
            handles.push(handle);
        }
        Self {
            state,
            handles,
            next_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    fn next_id(&self) -> u64 {
        self.next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    fn enqueue_parses(&self, jobs: Vec<ParseJob>) {
        let (lock, condvar) = &*self.state;
        if let Ok(mut guard) = lock.lock() {
            for job in jobs {
                guard.parse_queue.push_back(PoolJob::Parse(Box::new(job)));
            }
            condvar.notify_all();
        }
    }

    fn send_batch(&self, jobs: Vec<PoolJob>) {
        let (lock, condvar) = &*self.state;
        let mut unowned = Vec::new();
        let guard = lock.lock();
        match guard {
            Ok(mut guard) => {
                let mut pushed = false;
                for job in jobs {
                    let parse_id = match &job {
                        PoolJob::Prepass(job) => Some(job.parse_id),
                        PoolJob::Analyze(job) => Some(job.parse_id),
                        PoolJob::Api(job) => Some(job.parse_id),
                        PoolJob::Read(job) => Some(job.parse_id),
                        PoolJob::Parse(_) | PoolJob::Clear(_) => None,
                    };
                    match parse_id.and_then(|id| guard.owners.get(&id).copied()) {
                        Some(worker) => {
                            guard.worker_queues[worker].push_back(job);
                            pushed = true;
                        }
                        None => unowned.push(job),
                    }
                }
                if pushed {
                    condvar.notify_all();
                }
            }
            Err(_) => {
                unowned = jobs;
            }
        }
        for job in unowned {
            match job {
                PoolJob::Prepass(job) => {
                    let _ = job.reply.send((
                        job.slot,
                        PrepassOutcome::Panicked(Box::new(
                            "the parsed syntax tree for this file is not available".to_string(),
                        )),
                    ));
                }
                PoolJob::Analyze(job) => {
                    let _ = job.reply.send((
                        job.slot,
                        AnalyzeOutcome::Done(Box::new(Err(
                            "the parsed syntax tree for this file is not available".to_string(),
                        ))),
                    ));
                }
                PoolJob::Api(job) => {
                    let _ = job.reply.send((
                        job.slot,
                        ApiOutcome::Panicked(Box::new(
                            "the parsed syntax tree for this file is not available".to_string(),
                        )),
                    ));
                }
                PoolJob::Read(_) | PoolJob::Parse(_) | PoolJob::Clear(_) => {}
            }
        }
    }

    fn record_owner(&self, parse_id: u64, worker: usize) {
        let (lock, _) = &*self.state;
        if let Ok(mut guard) = lock.lock() {
            guard.owners.insert(parse_id, worker);
        }
    }

    fn send_to_owner(&self, parse_id: u64, job: PoolJob) -> bool {
        let (lock, condvar) = &*self.state;
        let Ok(mut guard) = lock.lock() else {
            return false;
        };
        let Some(worker) = guard.owners.get(&parse_id).copied() else {
            return false;
        };
        guard.worker_queues[worker].push_back(job);
        condvar.notify_all();
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_files(
        &self,
        paths: &[PathBuf],
        root_paths: &HashSet<PathBuf>,
        evaluator: &CfgEvaluator,
        allowed_root: &Path,
        package_root: &Path,
        analysis_root: &Path,
        edition_2021: bool,
    ) -> Vec<(PathBuf, ParsedFileMeta)> {
        let (reply, replies) = std::sync::mpsc::channel();
        let evaluator = std::sync::Arc::new(evaluator.clone());
        let allowed_root = std::sync::Arc::new(allowed_root.to_path_buf());
        let package_root = std::sync::Arc::new(package_root.to_path_buf());
        let analysis_root = std::sync::Arc::new(analysis_root.to_path_buf());
        let sizes: Vec<u64> = paths
            .iter()
            .map(|path| fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
            .collect();
        let mut order: Vec<usize> = (0..paths.len()).collect();
        order.sort_by(|&left, &right| {
            sizes[right]
                .cmp(&sizes[left])
                .then_with(|| paths[left].cmp(&paths[right]))
        });
        let mut pending = Vec::with_capacity(paths.len());
        let mut jobs = Vec::with_capacity(paths.len());
        for index in order {
            let path = &paths[index];
            let id = self.next_id();
            let job = ParseJob {
                parse_id: id,
                path: path.clone(),
                is_crate_root: root_paths.contains(path),
                evaluator: std::sync::Arc::clone(&evaluator),
                allowed_root: std::sync::Arc::clone(&allowed_root),
                package_root: std::sync::Arc::clone(&package_root),
                analysis_root: std::sync::Arc::clone(&analysis_root),
                edition_2021,
                reply: reply.clone(),
            };
            jobs.push(job);
            pending.push((path.clone(), id));
        }
        self.enqueue_parses(jobs);
        drop(reply);
        let expected = pending.len();
        let mut by_id: HashMap<u64, PathBuf> = pending.into_iter().map(|(p, id)| (id, p)).collect();
        let mut parsed = Vec::with_capacity(expected);
        for _ in 0..expected {
            match replies.recv() {
                Ok((id, worker, ParseOutcome::Done(meta))) => {
                    self.record_owner(id, worker);
                    if let Some(path) = by_id.remove(&id) {
                        parsed.push((path, *meta));
                    }
                }
                Ok((_, _, ParseOutcome::Panicked(panic))) => std::panic::resume_unwind(panic),
                Err(_) => break,
            }
        }
        for (id, path) in by_id {
            parsed.push((
                path,
                ParsedFileMeta {
                    parse_id: id,
                    source: None,
                    read_error: Some("discovery worker stopped".to_string()),
                    children: Vec::new(),
                    gates: FileGates::default(),
                    prepass: MacroFilePrepass::default(),
                    guessed_module_path: Vec::new(),
                },
            ));
        }
        parsed
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_one(
        &self,
        path: &Path,
        is_crate_root: bool,
        evaluator: &CfgEvaluator,
        allowed_root: &Path,
        package_root: &Path,
        analysis_root: &Path,
        edition_2021: bool,
    ) -> ParsedFileMeta {
        let id = self.next_id();
        let (reply, replies) = std::sync::mpsc::channel();
        let job = ParseJob {
            parse_id: id,
            path: path.to_path_buf(),
            is_crate_root,
            evaluator: std::sync::Arc::new(evaluator.clone()),
            allowed_root: std::sync::Arc::new(allowed_root.to_path_buf()),
            package_root: std::sync::Arc::new(package_root.to_path_buf()),
            analysis_root: std::sync::Arc::new(analysis_root.to_path_buf()),
            edition_2021,
            reply,
        };
        self.enqueue_parses(vec![job]);
        match replies.recv() {
            Ok((_, worker, ParseOutcome::Done(meta))) => {
                self.record_owner(id, worker);
                *meta
            }
            Ok((_, _, ParseOutcome::Panicked(panic))) => std::panic::resume_unwind(panic),
            Err(_) => ParsedFileMeta {
                parse_id: id,
                source: None,
                read_error: Some("discovery worker stopped".to_string()),
                children: Vec::new(),
                gates: FileGates::default(),
                prepass: MacroFilePrepass::default(),
                guessed_module_path: Vec::new(),
            },
        }
    }

    fn prepasse_files(
        &self,
        requests: Vec<(usize, u64, Vec<String>, String)>,
        evaluator: &CfgEvaluator,
        edition_2021: bool,
    ) -> Vec<(usize, MacroFilePrepass)> {
        let (reply, replies) = std::sync::mpsc::channel();
        let expected = requests.len();
        let shared_evaluator = std::sync::Arc::new(evaluator.clone());
        let mut jobs = Vec::with_capacity(requests.len());
        for (slot, parse_id, module_path, relative_path) in requests {
            let job = PrepassJob {
                parse_id,
                slot,
                module_path,
                relative_path,
                evaluator: std::sync::Arc::clone(&shared_evaluator),
                edition_2021,
                reply: reply.clone(),
            };
            jobs.push(PoolJob::Prepass(Box::new(job)));
        }
        self.send_batch(jobs);
        drop(reply);
        let mut results = Vec::with_capacity(expected);
        let mut panic = None;
        for _ in 0..expected {
            match replies.recv() {
                Ok((slot, PrepassOutcome::Done(Some(prepass)))) => results.push((slot, prepass)),
                Ok((_, PrepassOutcome::Done(None))) => {}
                Ok((_, PrepassOutcome::Panicked(payload))) => {
                    if panic.is_none() {
                        panic = Some(payload);
                    }
                }
                Err(_) => break,
            }
        }
        if let Some(panic) = panic {
            std::panic::resume_unwind(panic);
        }
        results
    }

    pub(crate) fn analyze_batch(
        &self,
        requests: Vec<(
            usize,
            u64,
            crate::planning::FileAnalysisTask,
            std::sync::Arc<macro_expand::MacroScopeTable>,
        )>,
        analysis_root: &Path,
    ) -> Vec<(usize, Result<crate::AnalyzedFile, String>)> {
        let (reply, replies) = std::sync::mpsc::channel();
        let shared_root = std::sync::Arc::new(analysis_root.to_path_buf());
        let mut expected = 0usize;
        let mut jobs = Vec::with_capacity(requests.len());
        for (slot, parse_id, task, macro_table) in requests {
            let job = AnalyzeJob {
                slot,
                parse_id,
                task,
                analysis_root: std::sync::Arc::clone(&shared_root),
                macro_table,
                reply: reply.clone(),
            };
            jobs.push(PoolJob::Analyze(Box::new(job)));
            expected += 1;
        }
        self.send_batch(jobs);
        drop(reply);
        let mut results = Vec::with_capacity(expected);
        for _ in 0..expected {
            match replies.recv() {
                Ok((slot, AnalyzeOutcome::Done(result))) => results.push((slot, *result)),
                Ok((_, AnalyzeOutcome::Panicked(panic))) => std::panic::resume_unwind(panic),
                Err(_) => break,
            }
        }
        results
    }

    pub(crate) fn analyze_one(
        &self,
        parse_id: u64,
        task: crate::planning::FileAnalysisTask,
        analysis_root: &Path,
        macro_table: &std::sync::Arc<macro_expand::MacroScopeTable>,
    ) -> Result<crate::AnalyzedFile, String> {
        let (reply, replies) = std::sync::mpsc::channel();
        let job = AnalyzeJob {
            slot: 0,
            parse_id,
            task,
            analysis_root: std::sync::Arc::new(analysis_root.to_path_buf()),
            macro_table: std::sync::Arc::clone(macro_table),
            reply,
        };
        if !self.send_to_owner(parse_id, PoolJob::Analyze(Box::new(job))) {
            return Err("the parsed syntax tree for this file is not available".to_string());
        }
        match replies.recv() {
            Ok((_, AnalyzeOutcome::Done(result))) => *result,
            Ok((_, AnalyzeOutcome::Panicked(panic))) => std::panic::resume_unwind(panic),
            Err(_) => Err("the analysis worker stopped before this file".to_string()),
        }
    }

    pub(crate) fn fill_api_facts(
        &self,
        analyzed_files: &mut [crate::AnalyzedFile],
        tasks: &[crate::planning::FileAnalysisTask],
        analysis_root: &Path,
        collect: bool,
    ) {
        if !collect {
            return;
        }
        let frameworks = std::sync::Arc::new(crate::api_discovery::all_frameworks());
        let tasks_by_path: HashMap<String, &crate::planning::FileAnalysisTask> = tasks
            .iter()
            .map(|task| {
                (
                    crate::relative_display_path(analysis_root, &task.path),
                    task,
                )
            })
            .collect();
        let mut pending: Vec<std::sync::mpsc::Receiver<(usize, ApiOutcome)>> = Vec::new();
        let mut jobs = Vec::new();
        for (index, analyzed) in analyzed_files.iter().enumerate() {
            let Some(task) = tasks_by_path.get(&analyzed.file.path) else {
                continue;
            };
            let Some(parse_id) = task.parse_id else {
                continue;
            };
            let (slot_reply, slot_replies) = std::sync::mpsc::channel();
            let request = crate::api_discovery::ApiCollectRequest {
                package_path: task.package_ctx.crate_name.clone(),
                module_segments: crate::module_path_for_file(&task.package_ctx, &task.path),
                file_path: analyzed.file.path.clone(),
                frameworks: std::sync::Arc::clone(&frameworks),
            };
            let job = ApiJob {
                slot: index,
                parse_id,
                request,
                reply: slot_reply,
            };
            jobs.push(PoolJob::Api(Box::new(job)));
            pending.push(slot_replies);
        }
        self.send_batch(jobs);
        for slot_replies in pending {
            match slot_replies.recv() {
                Ok((slot, ApiOutcome::Done(facts))) => {
                    if let Some(file) = analyzed_files.get_mut(slot) {
                        file.api_facts = facts;
                    }
                }
                Ok((_, ApiOutcome::Panicked(panic))) => std::panic::resume_unwind(panic),
                Err(_) => {}
            }
        }
    }

    /// Runs a batch of pool tasks on the run's workers and waits for all of
    /// them, re-raising a worker panic. Tasks are claimed from one queue, so
    /// fast workers take more items than slow ones.
    pub(crate) fn run_tasks(&self, tasks: Vec<crate::runtime::ErasedTask>) {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let count = tasks.len();
        let (lock, condvar) = &*self.state;
        {
            let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            for task in tasks {
                guard.task_queue.push_back((task, done_tx.clone()));
            }
            condvar.notify_all();
        }
        drop(done_tx);
        let mut first_panic = None;
        let mut completed = 0usize;
        for _ in 0..count {
            match done_rx.recv() {
                Ok(Ok(())) => completed += 1,
                Ok(Err(payload)) => {
                    completed += 1;
                    if first_panic.is_none() {
                        first_panic = Some(payload);
                    }
                }
                Err(_) => break,
            }
        }
        if let Some(panic) = first_panic {
            std::panic::resume_unwind(panic);
        }
        assert_eq!(
            completed, count,
            "the worker pool stopped after {completed} of {count} tasks"
        );
    }

    /// Has `read` run on the syntax tree of a parsed file, on the worker that
    /// holds it. It does not run when no worker does.
    pub(crate) fn with_syntax(
        &self,
        parse_id: u64,
        read: impl FnOnce(&syn::File) + Send + 'static,
    ) {
        let read = Box::new(read);
        self.send_to_owner(
            parse_id,
            PoolJob::Read(Box::new(ReadJob { parse_id, read })),
        );
    }

    pub(crate) fn release_parsed(&self) {
        let (reply, replies) = std::sync::mpsc::channel();
        let (lock, condvar) = &*self.state;
        let workers = if let Ok(mut guard) = lock.lock() {
            for queue in &mut guard.worker_queues {
                queue.push_back(PoolJob::Clear(reply.clone()));
            }
            condvar.notify_all();
            guard.worker_queues.len()
        } else {
            0
        };
        for _ in 0..workers {
            if replies.recv().is_err() {
                break;
            }
        }
    }
}

impl Drop for DiscoveryPool {
    fn drop(&mut self) {
        let (lock, condvar) = &*self.state;
        if let Ok(mut guard) = lock.lock() {
            guard.shutdown = true;
            condvar.notify_all();
        }
        for worker in self.handles.drain(..) {
            if let Err(panic) = worker.join() {
                std::panic::resume_unwind(panic);
            }
        }
    }
}

/// Records what the walk would do about each `mod` item, in declaration
/// order, resolving out-of-line modules the way the walk resolves them.
fn collect_children(
    items: &[syn::Item],
    child_dir: &Path,
    attr_dir: &Path,
    module_path: &[String],
    allowed_root: &Path,
    evaluator: &CfgEvaluator,
) -> Vec<WalkedChild> {
    let mut children = Vec::new();
    for item in items {
        let syn::Item::Mod(item_mod) = item else {
            continue;
        };
        let name = item_mod.ident.to_string();
        // A `#[cfg_attr(predicate, path = "...")]` whose predicate the host
        // rejects names a file this host never compiles, whichever gate the
        // `mod` item itself sits behind. Recording it the way a cfg-disabled
        // `mod` is recorded lets the orphan sweep drop its tree in a
        // dependency (rustix's `backend/linux_raw/` on a libc host, say); a
        // workspace member keeps sweeping everything, as it does for a
        // cfg-disabled `mod`. An inline module ignores `path`, so only an
        // out-of-line one records anything.
        if item_mod.content.is_none() {
            for rejected in evaluator.rejected_cfg_attr_paths(&item_mod.attrs) {
                if let Some(file) = contained_file(&attr_dir.join(&rejected), allowed_root) {
                    let dir = child_module_dir(&file, false);
                    children.push(WalkedChild::Disabled { file, dir });
                }
            }
        }
        if !evaluator.attrs_enabled(&item_mod.attrs) {
            if item_mod.content.is_none()
                && evaluator.attrs_disabled_on_every_target(&item_mod.attrs)
                && let Some(file) = resolve_module_file(
                    item_mod,
                    child_dir,
                    attr_dir,
                    &name,
                    allowed_root,
                    evaluator,
                )
            {
                let dir = child_module_dir(&file, false);
                children.push(WalkedChild::Disabled { file, dir });
            }
            continue;
        }
        let mut nested_path = module_path.to_vec();
        nested_path.push(name.clone());

        match &item_mod.content {
            // An inline module's own out-of-line children live in a
            // directory named after it.
            // Inside an inline block both bases are the same directory: the
            // inline module's name becomes a path component for its
            // out-of-line children and for a `#[path]` alike.
            Some((_, nested_items)) => {
                let nested_dir = child_dir.join(&name);
                children.push(WalkedChild::Inline {
                    name,
                    nested: collect_children(
                        nested_items,
                        &nested_dir,
                        &nested_dir,
                        &nested_path,
                        allowed_root,
                        evaluator,
                    ),
                });
            }
            None => match resolve_module_file(
                item_mod,
                child_dir,
                attr_dir,
                &name,
                allowed_root,
                evaluator,
            ) {
                Some(path) => children.push(WalkedChild::File { name, path }),
                None => children.push(WalkedChild::Unresolved {
                    name,
                    declared_in: module_path.to_vec(),
                }),
            },
        }
    }
    children
}

/// Collects the files the `mod` items name on any target. `gate` is that of the
/// inline modules around `items`.
#[allow(clippy::too_many_arguments)]
fn collect_named_files(
    items: &[syn::Item],
    child_dir: &Path,
    attr_dir: &Path,
    gate: Gate,
    allowed_root: &Path,
    evaluator: &CfgEvaluator,
    gate_reader: &GateReader,
    names: &mut Vec<NamedFile>,
) {
    for item in items {
        let syn::Item::Mod(item_mod) = item else {
            continue;
        };
        let name = item_mod.ident.to_string();
        let gate = gate.within(gate_reader.gate(&item_mod.attrs));
        if let Some((_, nested)) = &item_mod.content {
            let nested_dir = child_dir.join(&name);
            collect_named_files(
                nested,
                &nested_dir,
                &nested_dir,
                gate,
                allowed_root,
                evaluator,
                gate_reader,
                names,
            );
            continue;
        }
        for candidate in evaluator.path_candidates(&item_mod.attrs) {
            let path = match &candidate.path {
                Some(path) => contained_file(&attr_dir.join(path), allowed_root),
                None => default_module_file(child_dir, &name, allowed_root),
            };
            if let Some(path) = path {
                names.push(NamedFile {
                    path,
                    gate: gate.within(Gate {
                        off: candidate.off,
                        off_in_tests: candidate.off,
                    }),
                });
            }
        }
    }
}

/// Canonicalizes a candidate module file and accepts it only when it is a
/// real (non-symlink) file inside the package directory.
fn contained_file(path: &Path, allowed_root: &Path) -> Option<PathBuf> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return None;
    }
    let canonical = fs::canonicalize(path).ok()?;
    canonical.starts_with(allowed_root).then_some(canonical)
}

/// `#[path = "..."]` wins, resolved against `attr_dir`; otherwise
/// `child_dir/name.rs` then `child_dir/name/mod.rs`.
fn resolve_module_file(
    item_mod: &syn::ItemMod,
    child_dir: &Path,
    attr_dir: &Path,
    name: &str,
    allowed_root: &Path,
    evaluator: &CfgEvaluator,
) -> Option<PathBuf> {
    if let Some(path_attr) = evaluator.path_attr(&item_mod.attrs) {
        return contained_file(&attr_dir.join(path_attr), allowed_root);
    }
    default_module_file(child_dir, name, allowed_root)
}

/// The file of a `mod` item without a `path`.
fn default_module_file(child_dir: &Path, name: &str, allowed_root: &Path) -> Option<PathBuf> {
    if let Some(flat) = contained_file(&child_dir.join(format!("{name}.rs")), allowed_root) {
        return Some(flat);
    }
    contained_file(&child_dir.join(name).join("mod.rs"), allowed_root)
}

/// The directory that holds a module file's out-of-line children. A crate root
/// and `mod.rs` own their own directory; `foo.rs` owns `foo/`.
///
/// Crate-root status is positional, not a matter of filename: `src/bin/tool.rs`
/// and a `[lib] path = "src/custom.rs"` are roots that own their directory just
/// as `lib.rs` does, so `mod shared;` in either resolves next to the root.
fn child_module_dir(path: &Path, is_crate_root: bool) -> PathBuf {
    let parent = path.parent().unwrap_or(Path::new("."));
    if is_crate_root {
        return parent.to_path_buf();
    }
    match path.file_name().and_then(|name| name.to_str()) {
        Some("mod.rs") => parent.to_path_buf(),
        _ => match path.file_stem().and_then(|stem| stem.to_str()) {
            Some(stem) => parent.join(stem),
            None => parent.to_path_buf(),
        },
    }
}

/// Sweeps the package for `.rs` files no crate root reached.
fn collect_orphans(
    package_ctx: &PackageContext,
    claimed: &HashSet<PathBuf>,
    include_tests: bool,
) -> Result<Vec<PathBuf>> {
    let mut orphans = Vec::new();
    for path in crate::discover_rust_files(package_ctx, include_tests)? {
        if !claimed.contains(&path) {
            orphans.push(path);
        }
    }
    orphans.sort();
    Ok(orphans)
}

/// The crate name that roots every qualified name in `file`.
///
/// A library target is the package's own crate; every `bin`, `example`, or
/// `test` target is a separate crate that happens to live in the same package,
/// so it must root its qualified names at its own name. Otherwise two
/// `src/bin/*.rs` files both define a crate-root `main` under the package name
/// and collide on declaration ids.
pub(crate) fn crate_path(package_ctx: &PackageContext, file: &DiscoveredFile) -> String {
    match file.target_kind.as_str() {
        "bin" | "example" | "test" | "bench" => file.target_name.replace('-', "_"),
        // Library kinds, and orphan files we could not attribute to a target,
        // belong to the package crate.
        _ => package_ctx.crate_name.clone(),
    }
}

/// The target of a file that is a crate of its own beside the library.
pub(crate) fn own_crate(file: &DiscoveredFile) -> Option<String> {
    let kind = file.target_kind.as_str();
    matches!(kind, "bin" | "example" | "test" | "bench")
        .then(|| format!("{kind} {}", file.target_name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusi_schema::ModuleRef;
    use std::io::Write;

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("rusi-module-tree-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("src")).expect("fixture dirs");
            Self { root }
        }

        fn write(&self, relative: &str, contents: &str) -> PathBuf {
            let path = self.root.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("fixture parent");
            }
            let mut file = fs::File::create(&path).expect("fixture file");
            file.write_all(contents.as_bytes()).expect("fixture write");
            crate::canonical_path(&path)
        }

        fn package_ctx(&self) -> PackageContext {
            let manifest_path = self.root.join("Cargo.toml");
            PackageContext {
                source: String::new(),
                workspace_member: true,
                package_name: "fixture".to_string(),
                crate_name: "fixture".to_string(),
                manifest_path: manifest_path.clone(),
                root_dir: crate::canonical_path(&self.root),
                src_dir: self.root.join("src"),
                module_ref: ModuleRef {
                    name: "fixture".to_string(),
                    version: "0.0.0".to_string(),
                    manifest_path: manifest_path.display().to_string(),
                    workspace_member: true,
                },
                package_id: cargo_metadata::PackageId {
                    repr: "fixture 0.0.0".to_string(),
                },
            }
        }

        fn lib_root(&self) -> CrateRoot {
            CrateRoot {
                target_name: "fixture".to_string(),
                target_kind: "lib".to_string(),
                path: self.root.join("src").join("lib.rs"),
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn module_path_of(tree: &ModuleTree, path: &Path) -> Option<Vec<String>> {
        tree.files
            .iter()
            .find(|file| file.path == path)
            .map(|file| file.module_path.clone())
    }

    #[test]
    fn follows_mod_declarations_and_nested_dirs() {
        let fixture = Fixture::new("nested");
        fixture.write("src/lib.rs", "mod flat;\nmod nested;\n");
        let flat = fixture.write("src/flat.rs", "pub fn flat() {}\n");
        fixture.write("src/nested/mod.rs", "mod leaf;\n");
        let leaf = fixture.write("src/nested/leaf.rs", "pub fn leaf() {}\n");

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        assert_eq!(module_path_of(&tree, &flat), Some(vec!["flat".to_string()]));
        assert_eq!(
            module_path_of(&tree, &leaf),
            Some(vec!["nested".to_string(), "leaf".to_string()])
        );
        assert!(tree.files.iter().all(|file| !file.orphan));
    }

    #[test]
    fn path_attribute_overrides_the_file_layout() {
        let fixture = Fixture::new("path-attr");
        fixture.write(
            "src/lib.rs",
            "#[path = \"generated/impl_v2.rs\"]\nmod api;\n",
        );
        let target = fixture.write("src/generated/impl_v2.rs", "pub fn call() {}\n");

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        // The old path-derived scheme would have called this
        // `generated::impl_v2`.
        assert_eq!(
            module_path_of(&tree, &target),
            Some(vec!["api".to_string()])
        );
    }

    #[test]
    fn inline_modules_own_a_directory_of_children() {
        let fixture = Fixture::new("inline");
        fixture.write("src/lib.rs", "mod outer { mod inner; }\n");
        let inner = fixture.write("src/outer/inner.rs", "pub fn inner() {}\n");

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        assert_eq!(
            module_path_of(&tree, &inner),
            Some(vec!["outer".to_string(), "inner".to_string()])
        );
    }

    #[test]
    fn cfg_disabled_module_declarations_are_not_followed() {
        let fixture = Fixture::new("cfg-mod");
        fixture.write("src/lib.rs", "#[cfg(windows)] mod win;\nmod portable;\n");
        let win = fixture.write("src/win.rs", "pub fn win() {}\n");
        let portable = fixture.write("src/portable.rs", "pub fn portable() {}\n");

        let mut options = crate::cfg::CfgOptions::default();
        options.insert_atom("unix");
        let evaluator = CfgEvaluator::new(options, false);

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &evaluator,
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        assert_eq!(
            module_path_of(&tree, &portable),
            Some(vec!["portable".to_string()])
        );
        // Still reported, but as an orphan, so the platform-specific code is
        // visible without being attributed to an active module path.
        let win_entry = tree
            .files
            .iter()
            .find(|file| file.path == win)
            .expect("disabled module file is still swept up");
        assert!(win_entry.orphan);
        // Another target's build has the file.
        assert!(tree.files.iter().all(|file| !file.cfg_disabled));
    }

    #[test]
    fn a_dependency_does_not_sweep_up_files_a_cfg_turned_off() {
        let fixture = Fixture::new("cfg-mod-dependency");
        fixture.write(
            "src/lib.rs",
            "#[cfg(loom)] mod mocked;\n#[cfg(not(loom))] mod real;\n#[cfg(windows)] mod platform;\n",
        );
        let platform = fixture.write("src/platform.rs", "pub struct Handle;\n");
        let mocked = fixture.write("src/mocked.rs", "pub struct Mutex;\n");
        let nested = fixture.write("src/mocked/inner.rs", "pub struct Inner;\n");
        let real = fixture.write("src/real.rs", "pub struct Mutex;\n");
        let stray = fixture.write("src/stray.rs", "pub fn stray() {}\n");

        let evaluator = CfgEvaluator::new(crate::cfg::CfgOptions::default(), false);
        let mut ctx = fixture.package_ctx();
        ctx.workspace_member = false;
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &evaluator,
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        let has = |path: &Path| tree.files.iter().any(|file| file.path == path);
        assert!(has(&real));
        assert!(!has(&mocked), "the cfg(loom) module is not analyzed");
        assert!(
            has(&platform),
            "a module only the host's target turns off is still reported"
        );
        assert!(!has(&nested), "nor are the files below it");
        assert!(
            has(&stray),
            "a file no `mod` item names is still swept up as an orphan"
        );

        // The same tree for a workspace member keeps the disabled file.
        let tree = discover(
            &fixture.package_ctx(),
            &[fixture.lib_root()],
            &evaluator,
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");
        assert!(
            tree.files
                .iter()
                .any(|file| file.path == mocked && file.orphan)
        );
        // `inner.rs` lies below the disabled module, but nothing names it.
        let marked: Vec<&PathBuf> = tree
            .files
            .iter()
            .filter(|file| file.cfg_disabled)
            .map(|file| &file.path)
            .collect();
        assert_eq!(marked, [&mocked]);
    }

    #[test]
    fn cfg_attr_path_selects_the_module_file() {
        let fixture = Fixture::new("cfg-attr-path");
        fixture.write(
            "src/lib.rs",
            "#[cfg_attr(unix, path = \"unix.rs\")]\n#[cfg_attr(windows, path = \"windows.rs\")]\nmod sys;\n",
        );
        let unix = fixture.write("src/unix.rs", "pub fn open() {}\n");
        let windows = fixture.write("src/windows.rs", "pub fn open() {}\n");

        let mut options = crate::cfg::CfgOptions::default();
        options.insert_atom("unix");
        let evaluator = CfgEvaluator::new(options, false);
        let tree = discover(
            &fixture.package_ctx(),
            &[fixture.lib_root()],
            &evaluator,
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        assert_eq!(module_path_of(&tree, &unix), Some(vec!["sys".to_string()]));
        let windows_entry = tree
            .files
            .iter()
            .find(|file| file.path == windows)
            .expect("the other platform's file is still swept up");
        assert!(windows_entry.orphan);
    }

    #[test]
    fn unreachable_files_are_flagged_as_orphans() {
        let fixture = Fixture::new("orphan");
        fixture.write("src/lib.rs", "mod used;\n");
        fixture.write("src/used.rs", "pub fn used() {}\n");
        let stray = fixture.write("src/stray.rs", "pub fn stray() {}\n");

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        let stray_entry = tree
            .files
            .iter()
            .find(|file| file.path == stray)
            .expect("stray file is reported");
        assert!(stray_entry.orphan);
        assert!(
            tree.notes
                .iter()
                .any(|note| note.file_path.as_deref().is_some_and(|path| path == stray))
        );
    }

    #[test]
    fn unresolved_module_declarations_are_reported() {
        let fixture = Fixture::new("unresolved");
        let lib = fixture.write("src/lib.rs", "mod missing;\n");

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        assert!(tree.notes.iter().any(|note| {
            note.message.contains("mod missing;") && note.file_path.as_deref() == Some(&lib)
        }));
    }

    #[test]
    fn a_bin_crate_root_owns_its_own_directory() {
        let fixture = Fixture::new("bin-root");
        fixture.write("src/bin/tool.rs", "mod shared;\n");
        let shared = fixture.write("src/bin/shared.rs", "pub fn helper() {}\n");

        let ctx = fixture.package_ctx();
        let root = CrateRoot {
            target_name: "tool".to_string(),
            target_kind: "bin".to_string(),
            path: fixture.root.join("src").join("bin").join("tool.rs"),
        };
        let tree = discover(
            &ctx,
            &[root],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        // Crate-root status is positional: `tool.rs` is a root, so its children
        // sit beside it, not in `src/bin/tool/`.
        assert_eq!(
            module_path_of(&tree, &shared),
            Some(vec!["shared".to_string()])
        );
    }

    #[test]
    fn an_unreadable_module_file_is_reported_rather_than_fatal() {
        let fixture = Fixture::new("unreadable");
        fixture.write("src/lib.rs", "mod raw;\nmod good;\n");
        let good = fixture.write("src/good.rs", "pub fn good() {}\n");
        // Invalid UTF-8, so `read_to_string` fails on a file that exists.
        let raw = fixture.root.join("src").join("raw.rs");
        fs::write(&raw, [0x66u8, 0x6e, 0x20, 0xff, 0xfe]).expect("fixture write");
        let raw = crate::canonical_path(&raw);

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds despite the unreadable file");

        assert!(
            tree.notes
                .iter()
                .any(|note| note.file_path.as_deref() == Some(&raw)
                    && note.message.contains("could not read"))
        );
        // The rest of the tree is still discovered.
        assert_eq!(module_path_of(&tree, &good), Some(vec!["good".to_string()]));
    }

    #[test]
    fn path_attribute_in_a_non_root_file_resolves_beside_that_file() {
        let fixture = Fixture::new("path-attr-nested");
        fixture.write("src/lib.rs", "mod foo;\n");
        fixture.write("src/foo.rs", "#[path = \"explicit.rs\"] mod n;\n");
        // Both candidates exist, so this discriminates between the two bases
        // rather than just detecting a miss. rustc resolves a `#[path]` outside
        // an inline block against the declaring file's own directory, so
        // `src/explicit.rs` wins and `src/foo/explicit.rs` is untouched.
        let beside = fixture.write("src/explicit.rs", "pub fn from_top() {}\n");
        let below = fixture.write("src/foo/explicit.rs", "pub fn from_subdir() {}\n");

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        assert_eq!(
            module_path_of(&tree, &beside),
            Some(vec!["foo".to_string(), "n".to_string()])
        );
        // The unreached file is still reported, as an orphan.
        assert!(
            tree.files
                .iter()
                .find(|file| file.path == below)
                .is_some_and(|file| file.orphan)
        );
    }

    #[test]
    fn path_attribute_inside_an_inline_module_resolves_below_it() {
        let fixture = Fixture::new("path-attr-inline");
        fixture.write("src/lib.rs", "mod foo;\n");
        fixture.write(
            "src/foo.rs",
            "pub mod a { #[path = \"b.rs\"] pub mod b; }\n",
        );
        // Inside an inline block the inline module's name is part of the base,
        // so this is `src/foo/a/b.rs` — not `src/b.rs`.
        let nested = fixture.write("src/foo/a/b.rs", "pub fn deep() {}\n");

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        assert_eq!(
            module_path_of(&tree, &nested),
            Some(vec!["foo".to_string(), "a".to_string(), "b".to_string()])
        );
    }

    /// The one parse discovery makes feeds both the `mod` walk and the macro
    /// pre-pass. This pins what the merge promises: every discovered file
    /// carries its pre-pass and its text in the same order, definitions come
    /// out of files reached through `#[path]` modules, a cfg-disabled module
    /// contributes no definitions, and an orphan file still has both, so the
    /// scope table sees exactly what the separate pre-pass used to collect.
    #[test]
    fn prepass_items_and_sources_travel_with_the_discovered_files() {
        let fixture = Fixture::new("prepass-alignment");
        fixture.write(
            "src/lib.rs",
            "#[macro_use]\nmod macros;\n#[path = \"extras/renamed.rs\"]\nmod renamed;\n\
             #[cfg(windows)]\nmod disabled;\n",
        );
        let macros_rs = fixture.write("src/macros.rs", "macro_rules! shout { () => {} }\n");
        let renamed_rs =
            fixture.write("src/extras/renamed.rs", "macro_rules! quiet { () => {} }\n");
        let disabled_rs = fixture.write("src/disabled.rs", "macro_rules! gone { () => {} }\n");
        let stray = fixture.write("src/stray.rs", "macro_rules! stray { () => {} }\n");

        // A gate the evaluator can definitively false, as the cfg test below
        // does, so the disabled module is really skipped.
        let mut options = crate::cfg::CfgOptions::default();
        options.insert_atom("unix");
        let evaluator = CfgEvaluator::new(options, false);

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &evaluator,
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        assert_eq!(
            tree.files.len(),
            tree.prepasses.len(),
            "one pre-pass result per discovered file"
        );
        assert_eq!(
            tree.files.len(),
            tree.sources.len(),
            "one text slot per discovered file"
        );

        let index_of = |path: &Path| -> usize {
            tree.files
                .iter()
                .position(|file| file.path == path)
                .expect("the file was discovered")
        };
        let definitions_of = |path: &Path| -> Vec<String> {
            tree.prepasses[index_of(path)]
                .definitions
                .iter()
                .map(|definition| definition.name.clone())
                .collect()
        };

        assert_eq!(definitions_of(&macros_rs), vec!["shout".to_string()]);
        assert_eq!(
            definitions_of(&renamed_rs),
            vec!["quiet".to_string()],
            "definitions are collected from a file reached through `#[path]`"
        );

        // The cfg-disabled module is not followed, so its file is an orphan;
        // its macro is not in scope anywhere, but the file itself still
        // carries its pre-pass and its text like every other file.
        assert_eq!(definitions_of(&disabled_rs), vec!["gone".to_string()]);
        let disabled_entry = &tree.files[index_of(&disabled_rs)];
        assert!(disabled_entry.orphan);

        let stray_index = index_of(&stray);
        assert_eq!(
            tree.prepasses[stray_index].definitions[0].name, "stray",
            "an orphan's definitions are collected from the same read"
        );
        assert!(tree.sources[stray_index].is_some());

        // Every discovered, readable file left its text for the analysis pass.
        for (file, source) in tree.files.iter().zip(&tree.sources) {
            assert!(source.is_some(), "no text kept for {}", file.path.display());
        }
    }

    /// `#[macro_use]` on a `mod` extends the child's macros past the item, so
    /// the definitions, the declaring `mod` item and its attribute must all
    /// come out of the same merged walk for the scope table to see them.
    #[test]
    fn macro_use_mod_items_reach_the_prepass_from_the_merged_walk() {
        let fixture = Fixture::new("macro-use-prepass");
        let lib_rs = fixture.write(
            "src/lib.rs",
            "#[macro_use]\nmod macros;\nfn run() { shout!(); }\n",
        );
        let macros_rs = fixture.write("src/macros.rs", "macro_rules! shout { () => {} }\n");

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        let lib_index = tree
            .files
            .iter()
            .position(|file| file.path == lib_rs)
            .expect("the crate root was discovered");
        let prepass = &tree.prepasses[lib_index];
        let declaration = prepass
            .mods
            .iter()
            .find(|declaration| declaration.name == "macros")
            .expect("the `mod` declaration was collected");
        assert!(
            declaration.macro_use,
            "the `#[macro_use]` attribute of the `mod` item is kept"
        );
        let macros_index = tree
            .files
            .iter()
            .position(|file| file.path == macros_rs)
            .expect("the child module was discovered");
        assert!(
            tree.prepasses[macros_index]
                .definitions
                .iter()
                .any(|definition| definition.name == "shout"),
            "the child module's definitions were collected in the same walk"
        );
    }

    /// A file reachable along two `mod` paths belongs to the one the
    /// depth-first walk reaches first, whatever order the pool finishes in:
    /// `a` and everything below it come before the root's next item `b`.
    #[test]
    fn a_file_reached_twice_keeps_the_depth_first_module_path() {
        let fixture = Fixture::new("reached-twice");
        fixture.write("src/lib.rs", "mod a;\n#[path = \"shared.rs\"]\nmod b;\n");
        fixture.write("src/a.rs", "#[path = \"shared.rs\"]\nmod inner;\n");
        let shared = fixture.write("src/shared.rs", "mod missing;\n");

        let ctx = fixture.package_ctx();
        let tree = discover(
            &ctx,
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        assert_eq!(
            module_path_of(&tree, &shared),
            Some(vec!["a".to_string(), "inner".to_string()])
        );
        let unresolved: Vec<&ModuleTreeNote> = tree
            .notes
            .iter()
            .filter(|note| note.message.contains("mod missing;"))
            .collect();
        assert_eq!(unresolved.len(), 1, "{unresolved:?}");
        assert!(unresolved[0].message.contains("`a::inner`"));
    }

    /// A module shared by two crate roots is recorded once, under the first
    /// root, and the second root's walk stops at it without repeating its
    /// notes.
    #[test]
    fn a_module_shared_by_two_roots_is_walked_once() {
        let fixture = Fixture::new("shared-by-roots");
        fixture.write("src/lib.rs", "mod common;\n");
        fixture.write("src/main.rs", "mod common;\n");
        let common = fixture.write("src/common.rs", "mod missing;\n");

        let ctx = fixture.package_ctx();
        let bin_root = CrateRoot {
            target_name: "tool".to_string(),
            target_kind: "bin".to_string(),
            path: fixture.root.join("src").join("main.rs"),
        };
        let tree = discover(
            &ctx,
            &[fixture.lib_root(), bin_root],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");

        let entry = tree
            .files
            .iter()
            .find(|file| file.path == common)
            .expect("the shared module was discovered");
        assert_eq!(entry.target_kind, "lib");
        let unresolved = tree
            .notes
            .iter()
            .filter(|note| note.message.contains("mod missing;"))
            .count();
        assert_eq!(unresolved, 1);
    }

    #[test]
    fn a_prewalked_file_reached_through_path_attribute_uses_its_early_parse() {
        let fixture = Fixture::new("prewalk-path");
        fixture.write(
            "src/lib.rs",
            "#[path = \"generated/impl_v2.rs\"]\nmod api;\n",
        );
        let target = fixture.write("src/generated/impl_v2.rs", "pub fn call() {}\n");
        let allowed = crate::canonical_path(&fixture.root);
        assert!(
            walk_package_rust_files(&fixture.root, &allowed, false).contains(&target),
            "the path-attribute target is in the pre-walked set"
        );

        let tree = discover(
            &fixture.package_ctx(),
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");
        let index = tree
            .files
            .iter()
            .position(|file| file.path == target)
            .expect("the pre-walked file was reached");
        assert_eq!(
            tree.files[index].module_path,
            vec!["api".to_string()],
            "the #[path] attribute still decides the module path"
        );
        assert!(tree.parse_ids[index].is_some());
    }

    #[test]
    fn a_prewalked_unreached_file_keeps_the_orphan_diagnostic() {
        let fixture = Fixture::new("prewalk-orphan");
        fixture.write("src/lib.rs", "pub fn root() {}\n");
        let stray = fixture.write("src/stray/nested.rs", "pub fn stray() {}\n");
        let allowed = crate::canonical_path(&fixture.root);
        assert!(
            walk_package_rust_files(&fixture.root, &allowed, false).contains(&stray),
            "the unreached file is in the pre-walked set"
        );

        let tree = discover(
            &fixture.package_ctx(),
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");
        let entry = tree
            .files
            .iter()
            .find(|file| file.path == stray)
            .expect("the unreached file is still analyzed as an orphan");
        assert!(entry.orphan);
        assert_eq!(
            entry.module_path,
            vec!["stray".to_string(), "nested".to_string()]
        );
        let note = tree
            .notes
            .iter()
            .find(|note| note.file_path.as_deref() == Some(stray.as_path()))
            .expect("the orphan note names the file");
        assert_eq!(
            note.message,
            "file is not reachable from any crate root; module path derived from the file path"
        );
        assert!(tree.parse_ids.iter().all(Option::is_some));
    }

    #[test]
    fn a_path_module_outside_src_is_parsed_on_demand_with_package_roots() {
        let fixture = Fixture::new("outside-src");
        fixture.write("src/lib.rs", "#[path = \"../outside.rs\"]\nmod outside;\n");
        let target = fixture.write("outside.rs", "pub fn outside_fn() {}\n");
        let tree = discover(
            &fixture.package_ctx(),
            &[fixture.lib_root()],
            &CfgEvaluator::permissive(),
            false,
            &fixture.root,
            true,
        )
        .expect("discovery succeeds");
        let index = tree
            .files
            .iter()
            .position(|file| file.path == target)
            .expect("the #[path] file outside src is reached");
        assert_eq!(tree.files[index].module_path, vec!["outside".to_string()]);
        assert!(tree.parse_ids[index].is_some());
    }
}
