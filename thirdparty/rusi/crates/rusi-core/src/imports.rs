use super::*;

pub(crate) fn module_path_for_file(package_ctx: &PackageContext, file_path: &Path) -> Vec<String> {
    module_path_for_file_under(&package_ctx.root_dir, file_path)
}

pub(crate) fn module_path_for_file_under(root_dir: &Path, file_path: &Path) -> Vec<String> {
    let relative = file_path
        .strip_prefix(root_dir)
        .unwrap_or(file_path)
        .to_string_lossy()
        .replace('\\', "/");
    let mut segments = Vec::new();
    for segment in relative.split('/') {
        if segment == "src" || segment.is_empty() {
            continue;
        }
        if let Some(stem) = segment.strip_suffix(".rs") {
            if stem == "lib" || stem == "main" || stem == "mod" {
                continue;
            }
            segments.push(stem.to_string());
        } else {
            segments.push(segment.to_string());
        }
    }
    segments
}

/// One `use` binding together with the scope it was written in.
pub(crate) struct ScopedImport {
    /// The module the `use` sits in, from the crate root.
    pub(crate) module: Vec<String>,
    /// The blocks between the module and the `use`, outermost first. Empty
    /// for a module-level `use`.
    pub(crate) blocks: Vec<String>,
    /// Whether the declaration is `pub` (or `pub(crate)` and the like), so a
    /// glob or path from outside the module can reach the binding.
    public: bool,
    pub(crate) import: ImportUsage,
}

/// The name of a block within its module: the position of its opening brace.
pub(crate) fn block_scope_id(block: &syn::Block) -> String {
    let start = block.brace_token.span.open().start();
    format!("{}:{}", start.line, start.column)
}

pub(crate) struct ImportScanner<'a> {
    pub(crate) evaluator: &'a CfgEvaluator,
    pub(crate) module: Vec<String>,
    pub(crate) blocks: Vec<String>,
    pub(crate) package_path: &'a str,
    pub(crate) file_path: &'a str,
    pub(crate) found: Vec<ScopedImport>,
}

impl<'ast> Visit<'ast> for ImportScanner<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        if !self
            .evaluator
            .is_enabled(&CfgExpr::from_attrs(item_attrs(node)))
        {
            return;
        }
        syn::visit::visit_item(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let Some(_) = &node.content else {
            return;
        };
        self.module.push(node.ident.to_string());
        let outer_blocks = std::mem::take(&mut self.blocks);
        syn::visit::visit_item_mod(self, node);
        self.blocks = outer_blocks;
        self.module.pop();
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.blocks.push(block_scope_id(node));
        syn::visit::visit_block(self, node);
        self.blocks.pop();
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut flat = Vec::new();
        flatten_use_tree(
            &node.tree,
            String::new(),
            self.package_path,
            self.file_path,
            node.span(),
            &mut flat,
        );
        let public = !matches!(node.vis, syn::Visibility::Inherited);
        for import in flat {
            self.found.push(ScopedImport {
                module: self.module.clone(),
                blocks: self.blocks.clone(),
                public,
                import,
            });
        }
    }
}

/// Every `use` in a file with the module and block it was written in, in
/// source order, collected ahead of call matching.
pub(crate) fn collect_scoped_imports(
    file: &syn::File,
    evaluator: &CfgEvaluator,
    module_path: &[String],
    package_path: &str,
    file_path: &str,
) -> Vec<ScopedImport> {
    let mut scanner = ImportScanner {
        evaluator,
        module: module_path.to_vec(),
        blocks: Vec::new(),
        package_path,
        file_path,
        found: Vec::new(),
    };
    scanner.visit_file(file);
    scanner.found
}

/// The module a `self::`, `super::` or `crate::` path starts in, with the
/// remaining segments. `None` when `super` climbs past the crate root.
pub(crate) fn absolutize_module_path(
    segments: &[&str],
    module: &[String],
) -> Option<(Vec<String>, usize)> {
    let mut base: Vec<String> = match segments.first().copied() {
        Some("crate") => Vec::new(),
        Some("self" | "super") => module.to_vec(),
        _ => return None,
    };
    let mut consumed = 1;
    if segments[0] == "super" {
        base.pop()?;
        while segments.get(consumed).copied() == Some("super") {
            base.pop()?;
            consumed += 1;
        }
    }
    Some((base, consumed))
}

/// The `use` bindings visible to a call in `module` inside `blocks`.
///
/// Rust does not carry a parent module's `use` into its children: only the
/// exact enclosing module's declarations apply, plus those of the blocks
/// around the call (a `use` in a function body binds in that block only).
/// Three forms reach into another module of the same file:
///
/// - `use super::*` and `use self::m::*` bring in that module's imports,
///   private ones too when the module is the current one or an ancestor, and
///   its `pub use` imports otherwise;
/// - `use super::name` and `use crate::m::name` take the binding `name` has
///   in that module the same way.
///
/// A module in another file is not known, and a name re-exported by another
/// module's `pub use` is followed only through these forms, so a path that
/// leaves them stays unresolved and matches nothing.
pub(crate) fn resolve_scoped_imports(
    all: &[ScopedImport],
    module: &[String],
    blocks: &[String],
) -> Vec<ImportUsage> {
    resolve_in_module(all, module, Some(blocks), module, &mut Vec::new())
}

pub(crate) fn resolve_in_module(
    all: &[ScopedImport],
    module: &[String],
    blocks: Option<&[String]>,
    viewer: &[String],
    visiting: &mut Vec<Vec<String>>,
) -> Vec<ImportUsage> {
    if visiting.iter().any(|seen| seen == module) {
        return Vec::new();
    }
    visiting.push(module.to_vec());
    let reach_private = module.len() <= viewer.len() && viewer.starts_with(module);
    let mut direct: Vec<&ScopedImport> = all
        .iter()
        .filter(|entry| {
            entry.module == module
                && match blocks {
                    Some(blocks) => {
                        entry.blocks.len() <= blocks.len() && blocks.starts_with(&entry.blocks)
                    }
                    None => entry.blocks.is_empty() && (reach_private || entry.public),
                }
        })
        .collect();
    direct.sort_by_key(|entry| entry.blocks.len());
    let mut resolved = Vec::new();
    for entry in direct {
        let path = entry.import.path.as_str();
        let segments: Vec<&str> = path.split("::").collect();
        let Some((target, consumed)) = absolutize_module_path(&segments, module) else {
            resolved.push(entry.import.clone());
            continue;
        };
        if segments.last().copied() == Some("*") {
            let mut target = target;
            target.extend(
                segments[consumed..segments.len() - 1]
                    .iter()
                    .map(|segment| segment.to_string()),
            );
            resolved.extend(resolve_in_module(all, &target, None, viewer, visiting));
            continue;
        }
        let Some((name, between)) = segments[consumed..].split_last() else {
            resolved.push(entry.import.clone());
            continue;
        };
        let mut target = target;
        target.extend(between.iter().map(|segment| segment.to_string()));
        let binding = entry
            .import
            .alias
            .clone()
            .unwrap_or_else(|| name.to_string());
        let found = resolve_in_module(all, &target, None, viewer, visiting)
            .into_iter()
            .rev()
            .find(|candidate| {
                candidate
                    .alias
                    .as_deref()
                    .unwrap_or_else(|| candidate.path.rsplit("::").next().unwrap_or(""))
                    == *name
            });
        match found {
            Some(mut found) => {
                found.alias = Some(binding);
                resolved.push(found);
            }
            None => resolved.push(entry.import.clone()),
        }
    }
    visiting.pop();
    resolved
}
