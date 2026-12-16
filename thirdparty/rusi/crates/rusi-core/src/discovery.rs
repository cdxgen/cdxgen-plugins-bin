use super::*;

#[allow(dead_code)]
pub(crate) fn workspace_package_contexts(metadata: &Metadata) -> Result<Vec<PackageContext>> {
    let mut packages = Vec::new();
    for package in metadata.workspace_packages() {
        packages.push(package_context(package, true)?);
    }
    packages.sort_by(|left, right| left.package_name.cmp(&right.package_name));
    Ok(packages)
}

pub(crate) fn package_context(package: &Package, workspace_member: bool) -> Result<PackageContext> {
    let manifest_path =
        fs::canonicalize(package.manifest_path.as_std_path()).with_context(|| {
            format!(
                "failed to resolve package manifest {}",
                package.manifest_path.as_std_path().display()
            )
        })?;
    let root_dir = manifest_path
        .parent()
        .map(Path::to_path_buf)
        .context("package manifest has no parent directory")?;
    let src_dir = root_dir.join("src");
    Ok(PackageContext {
        package_name: package.name.to_string(),
        crate_name: package.name.replace('-', "_"),
        manifest_path: manifest_path.clone(),
        root_dir,
        src_dir,
        source: package
            .source
            .as_ref()
            .map(|source| source.to_string())
            .unwrap_or_default(),
        module_ref: ModuleRef {
            name: package.name.to_string(),
            version: package.version.to_string(),
            manifest_path: manifest_path.display().to_string(),
            workspace_member,
        },
        workspace_member,
        package_id: package.id.clone(),
    })
}

pub(crate) fn discover_rust_files(
    package_ctx: &PackageContext,
    include_tests: bool,
) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut visited_dirs = HashSet::with_hasher(Default::default());
    let allowed_root = canonical_path(&package_ctx.root_dir);
    if package_ctx.src_dir.exists() {
        walk_rust_files(
            &package_ctx.src_dir,
            &allowed_root,
            &mut visited_dirs,
            &mut files,
        )?;
    }
    if include_tests {
        let tests_dir = package_ctx.root_dir.join("tests");
        if tests_dir.exists() {
            walk_rust_files(&tests_dir, &allowed_root, &mut visited_dirs, &mut files)?;
        }
    }
    files.sort();
    Ok(files)
}

pub(crate) fn walk_rust_files(
    dir: &Path,
    allowed_root: &Path,
    visited_dirs: &mut HashSet<PathBuf>,
    files: &mut Vec<PathBuf>,
) -> Result<()> {
    let metadata = fs::symlink_metadata(dir)
        .with_context(|| format!("failed to inspect {}", dir.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(());
    }
    let canonical_dir =
        fs::canonicalize(dir).with_context(|| format!("failed to resolve {}", dir.display()))?;
    if !canonical_dir.starts_with(allowed_root) || !visited_dirs.insert(canonical_dir.clone()) {
        return Ok(());
    }
    for entry in fs::read_dir(&canonical_dir)
        .with_context(|| format!("failed to read {}", canonical_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            walk_rust_files(&path, allowed_root, visited_dirs, files)?;
        } else if metadata.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            let canonical_file = fs::canonicalize(&path)
                .with_context(|| format!("failed to resolve {}", path.display()))?;
            if canonical_file.starts_with(allowed_root) {
                files.push(canonical_file);
            }
        }
    }
    Ok(())
}

pub(crate) fn canonical_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}
