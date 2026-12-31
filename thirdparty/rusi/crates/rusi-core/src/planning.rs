use super::*;

/// One workspace package plus everything discovery resolved for it: the active
/// cfg environment and the module tree reached from its crate roots.
pub(crate) struct PackageAnalysisPlan {
    pub(crate) package_ctx: PackageContext,
    pub(crate) evaluator: CfgEvaluator,
    pub(crate) module_tree: module_tree::ModuleTree,
}

/// One file to analyze, with its resolved module path and the cfg environment
/// of the package that owns it.
///
/// The package context and the cfg environment are shared through `Arc`
/// rather than cloned per file: a dependency closure analyzes thousands of
/// files of the same packages, and a cloned evaluator carries the whole
/// resolved cfg set (host atoms plus the package's features) on every one
/// of them.
#[derive(Clone)]
pub(crate) struct FileAnalysisTask {
    pub(crate) package_ctx: std::sync::Arc<PackageContext>,
    pub(crate) evaluator: std::sync::Arc<CfgEvaluator>,
    pub(crate) path: PathBuf,
    pub(crate) module_path: Vec<String>,
    pub(crate) crate_path: String,
    /// The program, test or example that the file belongs to, which is a crate of
    /// its own beside the package's library.
    pub(crate) own_crate: Option<String>,
    pub(crate) collect_bodies: bool,
    /// Position of the file's text in [`FileTexts`], where discovery left it.
    pub(crate) source_slot: usize,
    /// The worker-local parsed syntax id of the file, when discovery parsed it
    /// in this run. A package loaded from the dependency cache has none.
    pub(crate) parse_id: Option<u64>,
    /// Whether the file's result may be stored in the package cache, which
    /// is when it keeps [`AnalyzedFile::id_components`]: a dependency file
    /// in a run with the cache on. Every other run skips the copies.
    pub(crate) record_id_components: bool,
    /// Which expansion budget the file charges: the analyzed project's own,
    /// or the one the dependency packages share.
    pub(crate) expansion_scope: macro_expand::ExpansionScope,
    /// The unsafe API inventory the file's call matching runs against: the
    /// compiled-in entries, plus whatever `--memory-api-config` replaced.
    pub(crate) memory_apis: std::sync::Arc<rusi_schema::memsafe::MemoryApiInventory>,
}

/// The text of every file to analyze, in task order, read once by discovery
/// and taken by the analysis pass so no file is read from disk twice.
pub(crate) struct FileTexts {
    pub(crate) texts: std::sync::Mutex<Vec<Option<String>>>,
}

impl FileTexts {
    pub(crate) fn new(texts: Vec<Option<String>>) -> Self {
        Self {
            texts: std::sync::Mutex::new(texts),
        }
    }

    /// The text of the file at `slot`, removing it so the memory goes back
    /// once that file is analyzed. `None` when discovery could not read the
    /// file, which sends the caller back to disk, or when the text was
    /// already taken.
    pub(crate) fn take(&self, slot: usize) -> Option<String> {
        if let Ok(mut texts) = self.texts.lock() {
            return texts.get_mut(slot).and_then(Option::take);
        }
        None
    }
}

/// The package cache as one run uses it: the store, its limits, and the
/// counters the run's debug log reports.
pub(crate) struct PackageCacheRun {
    pub(crate) store: package_store::PackageStore,
    pub(crate) limits: package_store::RetentionLimits,
    pub(crate) debug: bool,
    pub(crate) hits: usize,
    pub(crate) misses: usize,
    pub(crate) unreadable: usize,
    pub(crate) skipped: usize,
    pub(crate) bytes_read: u64,
    pub(crate) bytes_written: u64,
    /// Whether any entry was written, which decides whether the run sweeps.
    pub(crate) wrote: bool,
}

impl PackageCacheRun {
    pub(crate) fn new(
        store: package_store::PackageStore,
        limits: package_store::RetentionLimits,
        debug: bool,
    ) -> Self {
        Self {
            store,
            limits,
            debug,
            hits: 0,
            misses: 0,
            unreadable: 0,
            skipped: 0,
            bytes_read: 0,
            bytes_written: 0,
            wrote: false,
        }
    }
}

/// The per-package outcome of planning, beside the plans themselves.
pub(crate) struct PlanningOutcome {
    pub(crate) plans: Vec<PackageAnalysisPlan>,
    /// The dependency package keys, when they were computed for the cache or
    /// for the `RUSI_DEBUG_PACKAGE_KEYS` aid.
    pub(crate) keys: Option<HashMap<cargo_metadata::PackageId, String>>,
    /// The analyzed files of every package a cache hit substituted, by
    /// package id.
    pub(crate) loaded: HashMap<cargo_metadata::PackageId, Vec<AnalyzedFile>>,
    /// Whether endpoint-discovery facts should be collected and stored. The
    /// value is part of the dependency cache key so an entry
    /// stored without facts can never answer a run that needs them.
    pub(crate) api_facts_enabled: bool,
}

fn rust_source_mentions_framework(path: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if metadata.file_type().is_symlink() {
        return false;
    }
    if metadata.is_dir() {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if name == "target" || name == ".git" {
            return false;
        }
        let Ok(entries) = std::fs::read_dir(path) else {
            return false;
        };
        return entries.flatten().any(|entry| {
            entry.path().extension().is_some_and(|ext| ext == "rs")
                && rust_source_mentions_framework(&entry.path())
                || entry.path().is_dir() && rust_source_mentions_framework(&entry.path())
        });
    }
    if !metadata.is_file() || path.extension().is_none_or(|ext| ext != "rs") {
        return false;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    ["axum", "actix_web", "rocket"]
        .iter()
        .any(|name| text.contains(name))
}

/// A conservative, pre-analysis check for whether any endpoint-discovery
/// facts can matter. The check reads workspace source text only, so a cached
/// dependency package never has to be parsed to decide its cache key.
fn workspace_may_have_api_framework(metadata: &Metadata, include_tests: bool) -> bool {
    if metadata
        .packages
        .iter()
        .any(|package| matches!(package.name.as_str(), "axum" | "actix-web" | "rocket"))
    {
        return true;
    }
    for package in metadata.workspace_packages() {
        if package
            .dependencies
            .iter()
            .any(|dependency| matches!(dependency.name.as_str(), "axum" | "actix-web" | "rocket"))
        {
            return true;
        }
        let Some(root) = package.manifest_path.as_std_path().parent() else {
            continue;
        };
        if rust_source_mentions_framework(&root.join("src")) {
            return true;
        }
        if include_tests && rust_source_mentions_framework(&root.join("tests")) {
            return true;
        }
    }
    false
}

/// Resolves cfg options and the module tree for every package to analyze.
///
/// The target atoms are shared across packages (one host, one `rustc`), while
/// the feature set is per package, taken from the resolved dependency graph.
///
/// With `include_dependencies`, the resolved dependency packages are planned
/// too, but only their library targets: a dependency's binaries, tests, and
/// examples are not part of the artifact being analyzed.
///
/// When `cache` is set, every dependency package's key is computed first,
/// from an enumeration of the package's files that does not need the module
/// tree walk, and a hit substitutes the stored values for the walk; only
/// missed packages walk. Workspace members always walk.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_packages(
    metadata: &Metadata,
    analysis_root: &Path,
    include_tests: bool,
    include_dependencies: bool,
    cache: Option<&mut PackageCacheRun>,
    want_keys: bool,
    debug: bool,
    pool: &module_tree::DiscoveryPool,
) -> Result<PlanningOutcome> {
    let mut host_cfg = CfgOptions::from_host();
    host_cfg.insert_rustflags_cfgs(metadata.workspace_root.as_std_path());
    let workspace_members: HashSet<&cargo_metadata::PackageId> =
        metadata.workspace_members.iter().collect();
    let packages: Vec<(&Package, bool)> = if include_dependencies {
        metadata
            .packages
            .iter()
            .map(|package| (package, workspace_members.contains(&package.id)))
            .collect()
    } else {
        metadata
            .workspace_packages()
            .into_iter()
            .map(|package| (package, true))
            .collect()
    };
    // The edition a package's macro patterns are read under, keyed the same
    // way the analysis looks packages up: by name. `pat` accepts a top-level
    // or-pattern from edition 2021 on.
    let edition_2021: HashMap<&str, bool> = metadata
        .packages
        .iter()
        .map(|package| {
            (
                package.name.as_str(),
                !matches!(package.edition.as_str(), "2015" | "2018"),
            )
        })
        .collect();
    let resolve_nodes: HashMap<&cargo_metadata::PackageId, &cargo_metadata::Node> = metadata
        .resolve
        .as_ref()
        .map(|resolve| resolve.nodes.iter().map(|node| (&node.id, node)).collect())
        .unwrap_or_default();
    // The cheap half of planning: one package context and one resolved cfg
    // environment per package, with no file read yet.
    let mut plans: Vec<PackageAnalysisPlan> = Vec::with_capacity(packages.len());
    for (package, workspace_member) in &packages {
        let package_ctx = package_context(package, *workspace_member)?;
        let mut cfg_options = host_cfg.clone();
        cfg_options
            .insert_package_features_from_node(package, resolve_nodes.get(&package.id).copied());
        cfg_options.insert_build_script_cfgs(package);
        // A `--deps` run reads the graph of the host's platform. The packages
        // of a dependency are cached and stay as that graph has them.
        if *workspace_member {
            cfg_options.insert_other_platform_features(package, &metadata.packages);
        }
        let evaluator = CfgEvaluator::new(cfg_options, include_tests);
        plans.push(PackageAnalysisPlan {
            package_ctx,
            evaluator,
            module_tree: module_tree::ModuleTree::default(),
        });
    }

    // The keys do not need the module tree walk: everything they hash, the
    // targets, the enumerated files of the package root and the resolved cfg
    // set, exists before it. This is what lets a hit skip the walk.
    let api_facts_enabled = workspace_may_have_api_framework(metadata, include_tests);
    let keys = if include_dependencies && (cache.is_some() || want_keys) {
        let started = std::time::Instant::now();
        let package_key::PackageKeys { keys, unkeyed } = package_key::compute_keys(
            metadata,
            &plans,
            env!("CARGO_PKG_VERSION"),
            package_key::KeyScope::Dependencies,
            api_facts_enabled,
        );
        for line in &unkeyed {
            debug_log(debug, format_args!("{line} status=unkeyed"));
        }
        debug_log(
            debug,
            format_args!(
                "pass=package-keys packages={} unkeyed={} ms={}",
                keys.len(),
                unkeyed.len(),
                started.elapsed().as_millis()
            ),
        );
        Some(keys)
    } else {
        None
    };

    let mut loaded: HashMap<cargo_metadata::PackageId, Vec<AnalyzedFile>> =
        HashMap::with_hasher(Default::default());
    let current_roots = cache
        .is_some()
        .then(|| current_path_roots(&plans, analysis_root));
    if let Some(cache) = cache {
        for plan in plans.iter_mut() {
            if plan.package_ctx.workspace_member {
                continue;
            }
            let Some(key) = keys
                .as_ref()
                .and_then(|keys| keys.get(&plan.package_ctx.package_id))
            else {
                continue;
            };
            let package_label = format!(
                "package={}@{}",
                plan.package_ctx.package_name, plan.package_ctx.module_ref.version
            );
            let loaded_entry = match cache.store.get(key, cache.limits.max_entry_bytes) {
                Ok(entry) => entry,
                Err(reason) => {
                    if reason == package_store::EntryMiss::Absent {
                        cache.misses += 1;
                        debug_log(
                            cache.debug,
                            format_args!("{package_label} key={key} status=miss reason=absent"),
                        );
                    } else {
                        cache.unreadable += 1;
                        debug_log(
                            cache.debug,
                            format_args!(
                                "{package_label} key={key} status=unreadable reason={reason}"
                            ),
                        );
                    }
                    continue;
                }
            };
            cache.bytes_read += loaded_entry.payload.len() as u64;
            let stored_roots = match package_cache::decode_roots(&loaded_entry.roots) {
                Ok(roots) => roots,
                Err(error) => {
                    cache.unreadable += 1;
                    debug_log(
                        cache.debug,
                        format_args!("{package_label} key={key} status=unreadable reason={error}"),
                    );
                    continue;
                }
            };
            let decoded = match package_cache::decode_rebased(
                &loaded_entry.payload,
                &stored_roots,
                current_roots
                    .as_ref()
                    .expect("roots were built for the cache"),
            ) {
                Ok(decoded) => {
                    if decoded.analyzed_files.len() != decoded.files.len() {
                        cache.unreadable += 1;
                        debug_log(
                            cache.debug,
                            format_args!(
                                "{package_label} key={key} status=unreadable reason=\
                                 analyzed-file count {} does not match file count {}",
                                decoded.analyzed_files.len(),
                                decoded.files.len()
                            ),
                        );
                        continue;
                    }
                    decoded
                }
                Err(error) => {
                    cache.unreadable += 1;
                    debug_log(
                        cache.debug,
                        format_args!("{package_label} key={key} status=unreadable reason={error}"),
                    );
                    continue;
                }
            };
            let package_ctx = &plan.package_ctx;
            debug_log(
                cache.debug,
                format_args!(
                    "{package_label} key={key} status=hit bytes_read={}",
                    loaded_entry.payload.len()
                ),
            );
            let tree = &mut plan.module_tree;
            tree.files = decoded.files;
            tree.prepasses = decoded.prepasses;
            tree.notes = decoded.notes;
            tree.sources = vec![None; tree.files.len()];
            tree.parse_ids = vec![None; tree.files.len()];
            loaded.insert(package_ctx.package_id.clone(), decoded.analyzed_files);
            cache.hits += 1;
        }
    }

    // Discovery reads and parses every module file once, both to walk the
    // `mod` tree and to collect the macro pre-pass items from the same parse.
    // The per-file work runs on one shared pool so the walk of a package with
    // a single huge crate does not serialize the phase behind it. A package
    // the cache substituted has its tree already and walks not at all.
    let to_walk: Vec<usize> = plans
        .iter()
        .enumerate()
        .filter(|(_, plan)| plan.module_tree.files.is_empty())
        .map(|(index, _)| index)
        .collect();
    let planned = stats::time_phase("module_tree_macro_prepass", || {
        to_walk
            .iter()
            .map(|&index| {
                let plan = &plans[index];
                let (package, workspace_member) = packages[index];
                // A dependency contributes only its library; test targets of a
                // dependency are never built here either.
                let roots = module_tree::crate_roots(
                    package,
                    include_tests && workspace_member,
                    !workspace_member,
                );
                module_tree::discover_with_pool(
                    &plan.package_ctx,
                    &roots,
                    &plan.evaluator,
                    include_tests,
                    analysis_root,
                    edition_2021
                        .get(package.name.as_str())
                        .copied()
                        .unwrap_or(true),
                    pool,
                )
            })
            .collect::<Vec<_>>()
    });
    let walked = planned.into_iter().collect::<Result<Vec<_>>>()?;
    for (index, module_tree) in to_walk.into_iter().zip(walked) {
        plans[index].module_tree = module_tree;
    }
    plans.sort_by(|left, right| {
        left.package_ctx
            .package_name
            .cmp(&right.package_ctx.package_name)
    });
    Ok(PlanningOutcome {
        plans,
        keys,
        loaded,
        api_facts_enabled,
    })
}

/// The path roots this run spells: one entry per planned package, keyed by
/// the identity a stored value names. Built from the plans before the macro
/// table consumes them.
pub(crate) fn current_path_roots(
    plans: &[PackageAnalysisPlan],
    analysis_root: &Path,
) -> HashMap<(String, String, String), (PathBuf, String)> {
    let mut roots = HashMap::with_hasher(Default::default());
    for plan in plans {
        let ctx = &plan.package_ctx;
        roots
            .entry((
                ctx.package_name.clone(),
                ctx.module_ref.version.clone(),
                ctx.source.clone(),
            ))
            .or_insert((
                ctx.root_dir.clone(),
                relative_display_path(analysis_root, &ctx.root_dir),
            ));
    }
    roots
}

/// Whether `RUSI_DEBUG_ROUNDTRIP` asks for the cache encoding round trip.
///
/// The variable is read once per run. Setting it makes every dependency
/// package's values travel through the encoding the dependency cache stores
/// them in, at the two points of the `--deps` path a cache loader would
/// substitute them at, so the report is produced from the decoded values
/// alone. The rusi README describes it as a debugging aid.
pub(crate) fn debug_roundtrip_enabled() -> bool {
    std::env::var("RUSI_DEBUG_ROUNDTRIP")
        .ok()
        .is_some_and(|value| {
            let value = value.trim();
            !value.is_empty() && value != "0"
        })
}

/// Encodes and decodes each dependency package's module tree and macro
/// pre-pass output, and leaves the decoded values in their place.
///
/// This is the first point a cache loader would substitute values at: the
/// tree and the pre-passes are complete, and `build_macro_table`, the first
/// reader that looks across packages, has not run yet. The file texts
/// discovery read stay in the tree; the encoded value does not hold them.
/// A decode that does not reproduce the values it was given is an error, so
/// the run fails loudly instead of reporting from changed values.
pub(crate) fn roundtrip_module_trees(plans: &mut [PackageAnalysisPlan], debug: bool) -> Result<()> {
    let mut packages = 0usize;
    for plan in plans.iter_mut() {
        if plan.package_ctx.workspace_member {
            continue;
        }
        let crate_name = plan.package_ctx.crate_name.clone();
        let unit = package_cache::PackageAnalysis {
            files: plan.module_tree.files.clone(),
            prepasses: plan.module_tree.prepasses.clone(),
            notes: plan.module_tree.notes.clone(),
            analyzed_files: Vec::new(),
        };
        let decoded = roundtrip_package(&unit)
            .with_context(|| format!("package `{crate_name}` module tree"))?;
        let tree = &mut plan.module_tree;
        tree.files = decoded.files;
        tree.prepasses = decoded.prepasses;
        tree.notes = decoded.notes;
        packages += 1;
    }
    debug_log(
        debug,
        format_args!("pass=package-cache-roundtrip stage=module-tree packages={packages}"),
    );
    Ok(())
}

/// Encodes and decodes each dependency package's analyzed files, and leaves
/// the decoded values in their place, keeping the run's order.
///
/// This is the second point a cache loader would substitute values at: the
/// files are complete, and `resolve_imports`, the first pass that changes
/// them, has not run yet. A decode that does not reproduce the values it was
/// given is an error, so the run fails loudly instead of reporting from
/// changed values.
pub(crate) fn roundtrip_analyzed_files(
    analyzed_files: &mut [AnalyzedFile],
    workspace_packages: &HashSet<String>,
    debug: bool,
) -> Result<()> {
    let mut by_crate: HashMap<String, Vec<usize>> = HashMap::with_hasher(Default::default());
    for (index, analyzed) in analyzed_files.iter().enumerate() {
        by_crate
            .entry(analyzed.crate_path.clone())
            .or_default()
            .push(index);
    }
    let mut packages = 0usize;
    let mut files = 0usize;
    for (crate_path, indexes) in &by_crate {
        if workspace_packages.contains(crate_path) {
            continue;
        }
        let unit = package_cache::PackageAnalysis {
            files: Vec::new(),
            prepasses: Vec::new(),
            notes: Vec::new(),
            analyzed_files: indexes
                .iter()
                .map(|&index| analyzed_files[index].clone())
                .collect(),
        };
        let decoded = roundtrip_package(&unit)
            .with_context(|| format!("package `{crate_path}` analyzed files"))?;
        if decoded.analyzed_files.len() != indexes.len() {
            return Err(anyhow::anyhow!(
                "the decoded package `{crate_path}` holds {} analyzed files, expected {}",
                decoded.analyzed_files.len(),
                indexes.len()
            ));
        }
        for (index, decoded_file) in std::iter::zip(indexes, decoded.analyzed_files) {
            analyzed_files[*index] = decoded_file;
        }
        packages += 1;
        files += indexes.len();
    }
    debug_log(
        debug,
        format_args!(
            "pass=package-cache-roundtrip stage=analyzed-files packages={packages} files={files}"
        ),
    );
    Ok(())
}

/// One package's values through the encoding, with the decoded copy checked
/// against the original. Equality is not the whole proof: a field the
/// encoding drops may also be missing from `PartialEq`, which is why the
/// corpus comparison compares whole reports as well.
pub(crate) fn roundtrip_package(
    unit: &package_cache::PackageAnalysis,
) -> Result<package_cache::PackageAnalysis> {
    let bytes = package_cache::encode(unit)?;
    let decoded = package_cache::decode(&bytes)?;
    if &decoded != unit {
        return Err(anyhow::anyhow!(
            "the decoded package's values differ from the ones encoded"
        ));
    }
    Ok(decoded)
}

/// Resolves imports per package and rewrites call targets through the resulting
/// alias table, so calls made through glob imports, renamed imports, and
/// `pub use` facades name the module that actually declares the callee.
pub(crate) fn resolve_imports(analyzed_files: &mut [AnalyzedFile]) -> ResolvedImports {
    let mut declarations_by_package: HashMap<String, Vec<Declaration>> =
        HashMap::with_hasher(Default::default());
    let mut use_records_by_package: HashMap<String, Vec<UseRecord>> =
        HashMap::with_hasher(Default::default());
    for analyzed in analyzed_files.iter() {
        // Grouped per crate, not per package: each Cargo target is its own
        // crate, so a `bin`'s `crate::` paths must not resolve against the
        // library's item table.
        let crate_path = analyzed.crate_path.clone();
        declarations_by_package
            .entry(crate_path.clone())
            .or_default()
            .extend(analyzed.declarations.iter().cloned());
        use_records_by_package
            .entry(crate_path)
            .or_default()
            .extend(analyzed.use_records.iter().cloned());
    }

    let crates: Vec<(String, Vec<Declaration>, Vec<UseRecord>)> = declarations_by_package
        .into_iter()
        .map(|(package_path, declarations)| {
            let records = use_records_by_package
                .remove(&package_path)
                .unwrap_or_default();
            (package_path, declarations, records)
        })
        .collect();
    let built = parallel_map_collect(&crates, |(package_path, declarations, records)| {
        let items = ItemTable::from_declarations(declarations);
        let resolution = ImportResolution::build(package_path, &items, records);
        (package_path.clone(), resolution)
    });
    let mut resolutions: HashMap<String, ImportResolution> =
        HashMap::with_hasher(Default::default());
    let mut unexpanded_globs = BTreeSet::new();
    for (package_path, resolution) in built {
        for glob in resolution.unexpanded_globs() {
            unexpanded_globs.insert(glob.to_string());
        }
        resolutions.insert(package_path, resolution);
    }

    for analyzed in analyzed_files.iter_mut() {
        apply_import_resolution(analyzed, &resolutions);
    }

    ResolvedImports {
        unexpanded_globs: unexpanded_globs.into_iter().collect(),
        resolutions,
    }
}

/// What import resolution produced: the globs it could not expand, and the
/// per-crate resolutions, which the body stage applies to the files it reads
/// again.
pub(crate) struct ResolvedImports {
    pub(crate) unexpanded_globs: Vec<String>,
    pub(crate) resolutions: HashMap<String, ImportResolution>,
}

/// Rewrites the call targets, paths and parameter types of one file's
/// functions and static initializers through the resolution of its crate.
pub(crate) fn apply_import_resolution(
    analyzed: &mut AnalyzedFile,
    resolutions: &HashMap<String, ImportResolution>,
) {
    let Some(resolution) = resolutions.get(&analyzed.crate_path) else {
        return;
    };
    let module_path = analyzed.module_path.clone();
    for initializer in &mut analyzed.static_initializers {
        rewrite_expr_paths(&mut initializer.value, resolution, &module_path);
    }
    for function in &mut analyzed.functions {
        // An import gives a name to a function and not to a method, so
        // `text.find('x')` has nothing to do with `use dep::find`. An operation
        // can hold a method call in the form of a function call.
        let is_method =
            |call: &SimplifiedCall| call.method_name.as_ref() == Some(&call.callee_text);
        let mut methods: HashSet<String> = function
            .direct_calls
            .iter()
            .filter(|call| is_method(call))
            .map(|call| call.callee_text.clone())
            .collect();
        for call in &function.direct_calls {
            if call.method_name.is_none() {
                methods.remove(&call.callee_text);
            }
        }
        for call in &mut function.direct_calls {
            if !is_method(call)
                && let Some(resolved) = resolution.resolve_path(&module_path, &call.callee_text)
            {
                call.callee_text = resolved;
            }
            if let Some(parts) = &mut call.qualified_trait_call {
                // A trait argument that names a local type keeps its
                // spelling (`ApiCtx`), so only the leading path of each
                // part is resolved.
                if let Some(self_type) = &mut parts.self_type {
                    rewrite_type_head(self_type, resolution, &module_path);
                }
                rewrite_type_head(&mut parts.trait_with_args, resolution, &module_path);
            }
            if let Some(receiver_expr) = &mut call.receiver_expr {
                rewrite_expr_paths(receiver_expr, resolution, &module_path);
            }
        }
        for operation in &mut function.operations {
            rewrite_operation_paths(operation, resolution, &module_path, &methods);
        }
        if let Some(element) = &mut function.closure_element {
            rewrite_expr_paths(&mut element.source, resolution, &module_path);
        }
        // Extractor types are usually imported (`use axum::extract::Query;`
        // then `q: Query<..>`), and the HTTP source table names them by
        // their full path, so a parameter's type is matched again with its
        // leading path resolved through the file's imports.
        for (index, ty) in function.param_types.iter().enumerate() {
            if function.param_source_categories.contains_key(&index) {
                continue;
            }
            if let Some(resolved) = resolved_type_text(resolution, &module_path, ty)
                && let Some(category) = infer_param_source_categories(&[resolved]).remove(&0)
            {
                function.param_source_categories.insert(index, category);
            }
        }
    }
}

/// A type's text with its leading path resolved through the imports in scope:
/// `Query<HashMap<..>>` under `use axum::extract::Query` reads
/// `axum::extract::Query<HashMap<..>>`. None when nothing resolves.
pub(crate) fn resolved_type_text(
    resolution: &ImportResolution,
    module_path: &[String],
    ty: &str,
) -> Option<String> {
    let normalized = ty.replace(' ', "");
    let unreferenced = normalized
        .trim_start_matches('&')
        .trim_start_matches("mut")
        .to_string();
    let head_end = unreferenced.find('<').unwrap_or(unreferenced.len());
    let head = &unreferenced[..head_end];
    if head.is_empty() {
        return None;
    }
    let resolved = resolution.resolve_path(module_path, head)?;
    (resolved != head).then(|| format!("{resolved}{}", &unreferenced[head_end..]))
}

/// Rewrites the leading path of a type text through the imports in scope:
/// `ToJson<ApiCtx>` under `use tojson::ToJson` reads
/// `context_impl_tojson::ToJson<ApiCtx>`. Nothing is rewritten when the head
/// resolves to nothing; the generic arguments are carried along untouched.
pub(crate) fn rewrite_type_head(
    type_text: &mut String,
    resolution: &ImportResolution,
    module_path: &[String],
) {
    let head_end = type_text.find('<').unwrap_or(type_text.len());
    let (head, rest) = type_text.split_at(head_end);
    let Some(resolved) = resolution.resolve_path(module_path, head) else {
        return;
    };
    *type_text = format!("{resolved}{rest}");
}

pub(crate) fn rewrite_operation_paths(
    operation: &mut Operation,
    resolution: &ImportResolution,
    module_path: &[String],
    methods: &HashSet<String>,
) {
    if let Operation::Expr(SimpleExpr::Call { callee, args, .. }) = operation
        && methods.contains(callee)
    {
        for arg in args {
            rewrite_expr_paths(arg, resolution, module_path);
        }
        return;
    }
    match operation {
        Operation::Assign { value, .. }
        | Operation::AssignField { value, .. }
        | Operation::AssignDeref { value, .. }
        | Operation::Expr(value)
        | Operation::Return(value) => rewrite_expr_paths(value, resolution, module_path),
    }
}

pub(crate) fn rewrite_expr_paths(
    expr: &mut SimpleExpr,
    resolution: &ImportResolution,
    module_path: &[String],
) {
    match expr {
        SimpleExpr::Call { callee, args, .. } => {
            if let Some(resolved) = resolution.resolve_path(module_path, callee) {
                *callee = resolved;
            }
            for arg in args {
                rewrite_expr_paths(arg, resolution, module_path);
            }
        }
        SimpleExpr::MethodCall { receiver, args, .. } => {
            rewrite_expr_paths(receiver, resolution, module_path);
            for arg in args {
                rewrite_expr_paths(arg, resolution, module_path);
            }
        }
        SimpleExpr::Compose(parts) => {
            for part in parts {
                rewrite_expr_paths(part, resolution, module_path);
            }
        }
        SimpleExpr::Field { base, .. } => rewrite_expr_paths(base, resolution, module_path),
        SimpleExpr::Reference { expr, .. } => rewrite_expr_paths(expr, resolution, module_path),
        SimpleExpr::Var(_) | SimpleExpr::Literal { .. } | SimpleExpr::Unknown => {}
    }
}
