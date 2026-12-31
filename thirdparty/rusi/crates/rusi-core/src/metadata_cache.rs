//! Cache of `cargo metadata` output under the per-user cache directory.
//!
//! The cache lives in `<cache base>/metadata/`, beside the dependency package
//! store. Its directory is owner-only and never opened through a symlink, like
//! the package store. An entry is keyed by the cargo version, the metadata
//! mode, the workspace root, every manifest under the workspace root, the
//! lockfile and the cargo config files that can change cargo's answer.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;
use cargo_metadata::{Metadata, MetadataCommand};
use sha2::{Digest, Sha256};

use crate::cache_dir::{
    ensure_owner_only_cache_dir, replace_cache_file, rusi_cache_base, temporary_path,
};

const METADATA_MAGIC: &[u8; 8] = b"rusimeta";
const METADATA_FORMAT_VERSION: u32 = 1;
const METADATA_MAX_BYTES: u64 = 512 * 1024 * 1024;

// Counted per thread: the metadata cache tests run beside other tests that
// also call cargo, and cargo is always run on the calling thread.
#[cfg(test)]
thread_local! {
    static SUBPROCESS_RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn subprocess_runs() -> usize {
    SUBPROCESS_RUNS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn reset_subprocess_runs() {
    SUBPROCESS_RUNS.with(|runs| runs.set(0));
}

fn record_subprocess() {
    #[cfg(test)]
    SUBPROCESS_RUNS.with(|runs| runs.set(runs.get() + 1));
}

/// The metadata cache directory, opened with the package store's directory
/// rules: owner only, never through a symlink, never another account's.
struct MetadataCache {
    dir: PathBuf,
}

impl MetadataCache {
    fn open(base: &Path) -> std::result::Result<Self, String> {
        ensure_owner_only_cache_dir(base)
            .map_err(|error| format!("the metadata cache base cannot be used: {error}"))?;
        let dir = base.join("metadata");
        ensure_owner_only_cache_dir(&dir).map_err(|error| {
            format!(
                "the metadata cache directory {} cannot be used safely: {error}",
                dir.display()
            )
        })?;
        Ok(Self { dir })
    }

    fn get(&self, key: &str) -> Option<Vec<u8>> {
        let path = self.dir.join(key);
        let metadata = std::fs::symlink_metadata(&path).ok()?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return None;
        }
        if metadata.len() > METADATA_MAX_BYTES + 56 {
            return None;
        }
        let bytes = std::fs::read(&path).ok()?;
        if bytes.len() < 40 || &bytes[..8] != METADATA_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
        if version != METADATA_FORMAT_VERSION {
            return None;
        }
        // Layout: magic (8), version (4), reserved (4), payload length (8),
        // digest (32), payload.
        if bytes.len() < 56 {
            return None;
        }
        let payload_len = u64::from_le_bytes(bytes[16..24].try_into().ok()?) as usize;
        if payload_len > METADATA_MAX_BYTES as usize || bytes.len() != 56 + payload_len {
            return None;
        }
        let digest = Sha256::digest(&bytes[56..]);
        if digest.as_slice() != &bytes[24..56] {
            return None;
        }
        Some(bytes[56..].to_vec())
    }

    fn put(&self, key: &str, payload: &[u8]) {
        let mut entry = Vec::with_capacity(56 + payload.len());
        entry.extend_from_slice(METADATA_MAGIC);
        entry.extend_from_slice(&METADATA_FORMAT_VERSION.to_le_bytes());
        entry.extend_from_slice(&0u32.to_le_bytes());
        entry.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        entry.extend_from_slice(&Sha256::digest(payload));
        entry.extend_from_slice(payload);
        let temp = temporary_path(&self.dir, ".tmp-");
        let target = self.dir.join(key);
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
            file.write_all(&entry)?;
            file.flush()?;
            replace_cache_file(&temp, &target)
        })();
        if write.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
    }
}

fn hash_file(hasher: &mut Sha256, path: &Path) {
    hasher.update(path.to_string_lossy().as_bytes());
    hasher.update([0]);
    match std::fs::read(path) {
        Ok(bytes) => {
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
        Err(_) => {
            hasher.update(b"missing");
        }
    }
    hasher.update([0]);
}

fn collect_manifests(dir: &Path, out: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == "target" || name == ".git" {
                continue;
            }
            collect_manifests(&path, out);
        } else if metadata.is_file() && entry.file_name() == "Cargo.toml" {
            out.insert(path);
        }
    }
}

fn first_quoted(value: &str) -> Option<String> {
    let start = value.find('"')?;
    let rest = &value[start + 1..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn manifest_table(text: &str, wanted: &str) -> bool {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[')
            && let Some(end) = line.find(']')
            && line[1..end].trim() == wanted
        {
            return true;
        }
    }
    false
}

fn package_workspace_pointer(path: &Path, text: &str) -> Option<PathBuf> {
    let mut section = String::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            if let Some(end) = line.find(']') {
                section = line[1..end].trim().to_string();
            }
            continue;
        }
        if section != "package" {
            continue;
        }
        let Some((left, right)) = line.split_once('=') else {
            continue;
        };
        if left.trim().trim_matches('"') != "workspace" {
            continue;
        }
        if let Some(relative) = first_quoted(right) {
            let target = path.join(relative);
            if target.is_dir() {
                return Some(std::fs::canonicalize(&target).unwrap_or(target));
            }
        }
    }
    None
}

/// The workspace root cargo will use for `dir`, found the way cargo walks up
/// manifests. A package `workspace` pointer is followed. Falling back to
/// `dir` keeps the cache key conservative for unusual layouts.
fn find_workspace_root(dir: &Path) -> PathBuf {
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut current = Some(dir.as_path());
    while let Some(path) = current {
        let manifest = path.join("Cargo.toml");
        if let Ok(text) = std::fs::read_to_string(&manifest) {
            if let Some(target) = package_workspace_pointer(path, &text) {
                return target;
            }
            if manifest_table(&text, "workspace") {
                return std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            }
        }
        current = path.parent();
    }
    dir
}

/// Additional manifest roots named by `path` dependencies or a package
/// `workspace` pointer in one manifest. Following these keeps an external
/// path dependency's manifest in the cache key.
fn manifest_linked_roots(manifest: &Path, text: &str) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut section = String::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            if let Some(end) = line.find(']') {
                section = line[1..end].trim().to_string();
            }
            continue;
        }
        let Some((left, right)) = line.split_once('=') else {
            continue;
        };
        let key = left
            .trim()
            .trim_matches('"')
            .rsplit('.')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        let dependency_section = section.contains("dependencies")
            || section.starts_with("patch")
            || section == "replace";
        let candidate = if (key == "path" && dependency_section)
            || (section == "package" && key == "workspace")
        {
            first_quoted(right)
        } else if dependency_section && right.contains("path") {
            right
                .split_once("path")
                .map(|(_, after)| after.trim_start())
                .and_then(|after| after.strip_prefix('='))
                .and_then(|value| first_quoted(value.trim_start()))
        } else {
            None
        };
        let Some(relative) = candidate else {
            continue;
        };
        let Some(parent) = manifest.parent() else {
            continue;
        };
        let candidate = parent.join(relative);
        let directory = if candidate.is_file() {
            candidate.parent().map(Path::to_path_buf)
        } else {
            Some(candidate)
        };
        if let Some(directory) = directory
            && directory.join("Cargo.toml").is_file()
        {
            roots.push(std::fs::canonicalize(&directory).unwrap_or(directory));
        }
    }
    roots
}

fn collect_ancestor_files(start: &Path, out: &mut BTreeSet<PathBuf>) {
    let mut current = Some(start);
    while let Some(dir) = current {
        for name in [
            "Cargo.toml",
            "Cargo.lock",
            ".cargo/config.toml",
            ".cargo/config",
            "rust-toolchain.toml",
            "rust-toolchain",
        ] {
            let path = dir.join(name);
            if path.is_file() {
                out.insert(path);
            }
        }
        current = dir.parent();
    }
}

fn cargo_home_dir(root: &Path) -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("CARGO_HOME").filter(|value| !value.is_empty()) {
        let home = PathBuf::from(home);
        return Some(if home.is_absolute() {
            home
        } else {
            root.join(home)
        });
    }
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME");
    home.filter(|value| !value.is_empty())
        .map(|home| PathBuf::from(home).join(".cargo"))
}

fn command_output(binary: &OsStr, args: &[&str], dir: &Path, toolchain: Option<&str>) -> String {
    let mut command = Command::new(binary);
    if let Some(toolchain) = toolchain {
        command.env(crate::network::TOOLCHAIN_ENV, toolchain);
    }
    crate::network::guard(&mut command, crate::network::is_offline(dir));
    command
        .args(args)
        .current_dir(dir)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

/// The cargo that reads the metadata and the rustc it asks. With a named
/// `toolchain`, `$CARGO` is passed over the way `network::exec_metadata` does.
fn toolchain_fingerprint(dir: &Path, toolchain: Option<&str>) -> String {
    let cargo = std::env::var_os("CARGO")
        .filter(|value| toolchain.is_none() && !value.is_empty())
        .unwrap_or_else(|| "cargo".into());
    let rustc = std::env::var_os("RUSTC")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "rustc".into());
    format!(
        "cargo={}\0rustc={}",
        command_output(&cargo, &["--version"], dir, toolchain),
        command_output(&rustc, &["-vV"], dir, toolchain)
    )
}

fn hash_environment(hasher: &mut Sha256) {
    let mut variables: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(key, value)| {
            let key = key.to_string_lossy().into_owned();
            let relevant = (key.starts_with("CARGO_")
                || key.starts_with("RUSTUP_")
                || matches!(
                    key.as_str(),
                    "RUSTC" | "RUSTFLAGS" | "RUSTDOCFLAGS" | "RUSTC_WRAPPER"
                ))
                && !["TOKEN", "PASSWORD", "SECRET", "CREDENTIAL"]
                    .iter()
                    .any(|private| key.contains(private));
            relevant.then(|| (key, value.to_string_lossy().into_owned()))
        })
        .collect();
    variables.sort();
    for (key, value) in variables {
        hasher.update(key.as_bytes());
        hasher.update([0]);
        hasher.update(value.as_bytes());
        hasher.update([0]);
    }
}

fn metadata_key(
    dir: &Path,
    filter_platform: Option<&str>,
    no_deps: bool,
    toolchain: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"rusi-metadata-cache-v2");
    hasher.update([0]);
    hasher.update(toolchain.as_bytes());
    hasher.update([0]);
    hasher.update(filter_platform.unwrap_or("").as_bytes());
    hasher.update([0]);
    hasher.update([u8::from(no_deps)]);
    hash_environment(&mut hasher);
    let root = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let workspace_root = find_workspace_root(&root);
    hasher.update(root.to_string_lossy().as_bytes());
    hasher.update([0]);
    hasher.update(workspace_root.to_string_lossy().as_bytes());
    hasher.update([0]);

    let mut manifests = BTreeSet::new();
    let mut pending_dirs: VecDeque<PathBuf> =
        VecDeque::from([root.clone(), workspace_root.clone()]);
    let mut seen_dirs = BTreeSet::new();
    while let Some(dir) = pending_dirs.pop_front() {
        let dir = std::fs::canonicalize(&dir).unwrap_or(dir);
        if seen_dirs.insert(dir.clone()) {
            collect_manifests(&dir, &mut manifests);
        }
    }
    let mut scanned_manifests = BTreeSet::new();
    loop {
        let fresh: Vec<PathBuf> = manifests
            .iter()
            .filter(|path| !scanned_manifests.contains(*path))
            .cloned()
            .collect();
        if fresh.is_empty() {
            break;
        }
        for manifest in fresh {
            scanned_manifests.insert(manifest.clone());
            let Ok(text) = std::fs::read_to_string(&manifest) else {
                continue;
            };
            for linked in manifest_linked_roots(&manifest, &text) {
                if !seen_dirs.contains(&linked) {
                    pending_dirs.push_back(linked);
                }
            }
        }
        while let Some(dir) = pending_dirs.pop_front() {
            let dir = std::fs::canonicalize(&dir).unwrap_or(dir);
            if seen_dirs.insert(dir.clone()) {
                collect_manifests(&dir, &mut manifests);
            }
        }
    }

    let mut files = manifests;
    collect_ancestor_files(&root, &mut files);
    collect_ancestor_files(&workspace_root, &mut files);
    if let Some(home) = cargo_home_dir(&root) {
        for name in ["config.toml", "config"] {
            let path = home.join(name);
            if path.is_file() {
                files.insert(path);
            }
        }
    }
    for path in files {
        hash_file(&mut hasher, &path);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Whether the manifest at `dir` is one package rather than a workspace with
/// members. Used to decide whether a structure-only run can ask cargo for
/// `--no-deps` output without changing the feature cfg set.
pub(crate) fn single_package_manifest(dir: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
        return false;
    };
    let mut section = String::new();
    let mut has_package = false;
    for raw in text.lines() {
        let line = raw.trim();
        let code = line.split('#').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with('[') {
            if !code.ends_with(']') {
                return false;
            }
            section = code.trim_matches(['[', ']']).to_string();
            if section == "package" {
                has_package = true;
            }
            continue;
        }
        let Some((key, value)) = code.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if section == "package" && key == "workspace" {
            return false;
        }
        if section == "workspace" && key == "members" {
            let value = value.trim();
            if value.starts_with('[') {
                if !value.ends_with(']') {
                    return false;
                }
                if !value[1..value.len() - 1].trim().is_empty() {
                    return false;
                }
            } else if !value.is_empty() {
                return false;
            }
        }
    }
    has_package
}

/// Whether resolved `cargo metadata` data is still needed even for a
/// structure-only run. A multi-package workspace can unify features across
/// members, a non-optional dependency can contribute macro names and endpoint
/// purls, and a default feature can enable an optional dependency. Tests can
/// name dev-dependencies, so they count when tests are included.
pub(crate) fn metadata_requires_resolved(metadata: &Metadata, include_tests: bool) -> bool {
    let workspace_packages = metadata.workspace_packages();
    if workspace_packages.len() != 1 {
        return true;
    }
    let Some(package) = workspace_packages.first().copied() else {
        return true;
    };
    let mut visited_features = BTreeSet::new();
    let mut enabled_names = BTreeSet::new();
    let mut pending = VecDeque::from(["default".to_string()]);
    while let Some(feature) = pending.pop_front() {
        if !visited_features.insert(feature.clone()) {
            continue;
        }
        for value in package.features.get(&feature).into_iter().flatten() {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            if let Some(dep) = value.strip_prefix("dep:") {
                enabled_names.insert(dep.to_string());
            } else if let Some((left, _right)) = value.split_once('/') {
                let left = left.trim();
                if !left.ends_with('?') && !left.is_empty() {
                    enabled_names.insert(left.to_string());
                }
            } else {
                enabled_names.insert(value.to_string());
                pending.push_back(value.to_string());
            }
        }
    }
    package.dependencies.iter().any(|dependency| {
        let kind_relevant = match dependency.kind {
            cargo_metadata::DependencyKind::Normal => true,
            cargo_metadata::DependencyKind::Development => include_tests,
            _ => false,
        };
        if !kind_relevant {
            return false;
        }
        if matches!(dependency.name.as_str(), "axum" | "actix-web" | "rocket") {
            return true;
        }
        if !dependency.optional {
            return true;
        }
        let local = dependency.rename.as_deref().unwrap_or(&dependency.name);
        [dependency.name.as_str(), local].into_iter().any(|name| {
            enabled_names.contains(name)
                || enabled_names.contains(&name.replace('-', "_"))
                || enabled_names.contains(&format!("dep:{name}"))
                || enabled_names.contains(&format!("dep:{}", name.replace('-', "_")))
        })
    })
}

fn run_cargo_metadata(
    dir: &Path,
    filter_platform: Option<&str>,
    toolchain: Option<&str>,
    no_deps: bool,
) -> Result<Metadata> {
    record_subprocess();
    if !no_deps {
        return crate::load_metadata(dir, filter_platform, toolchain);
    }
    let mut command = MetadataCommand::new();
    command.current_dir(dir);
    command.no_deps();
    crate::network::exec_metadata(
        command,
        toolchain,
        crate::network::is_offline(dir),
        filter_platform,
    )
}

/// Loads metadata through the cache under `base`, falling back to the cargo
/// subprocess on a miss or any cache problem.
pub(crate) fn load_metadata_cached_at(
    base: &Path,
    dir: &Path,
    filter_platform: Option<&str>,
    toolchain: Option<&str>,
    no_deps: bool,
    use_cache: bool,
) -> Result<Metadata> {
    let cache = if use_cache {
        MetadataCache::open(base).ok()
    } else {
        None
    };
    let mut kept = None;
    let key = cache.as_ref().map(|_| {
        let fingerprint = toolchain_fingerprint(dir, toolchain);
        metadata_key(dir, filter_platform, no_deps, &fingerprint)
    });
    if let (Some(cache), Some(key)) = (cache.as_ref(), key.as_ref())
        && let Some(bytes) = cache.get(key)
        && let Ok(metadata) = serde_json::from_slice::<Metadata>(&bytes)
    {
        if missing_sources(&metadata).is_empty() {
            return Ok(metadata);
        }
        // Cargo puts sources that were deleted back, when it can.
        kept = Some(metadata);
    }
    let metadata = match (
        run_cargo_metadata(dir, filter_platform, toolchain, no_deps),
        kept,
    ) {
        (Ok(metadata), _) | (Err(_), Some(metadata)) => metadata,
        (Err(error), None) => return Err(error),
    };
    if let (Some(cache), Some(key)) = (cache.as_ref(), key.as_ref())
        && let Ok(bytes) = serde_json::to_vec(&metadata)
        && bytes.len() <= METADATA_MAX_BYTES as usize
    {
        cache.put(key, &bytes);
    }
    Ok(metadata)
}

/// The dependencies, as `name@version`, whose sources are not where the
/// metadata has them.
pub(crate) fn missing_sources(metadata: &Metadata) -> BTreeSet<String> {
    metadata
        .packages
        .iter()
        .filter(|package| package.source.is_some() && !package.manifest_path.is_file())
        .map(|package| format!("{}@{}", package.name, package.version))
        .collect()
}

/// The direct dependencies of the workspace, as `name@version`.
pub(crate) fn direct_dependencies(metadata: &Metadata) -> BTreeSet<String> {
    let nodes = metadata
        .resolve
        .iter()
        .flat_map(|resolve| &resolve.nodes)
        .filter(|node| metadata.workspace_members.contains(&node.id));
    let direct: BTreeSet<_> = nodes.flat_map(|node| &node.dependencies).collect();
    metadata
        .packages
        .iter()
        .filter(|package| direct.contains(&package.id))
        .map(|package| format!("{}@{}", package.name, package.version))
        .collect()
}

/// The registry packages of the lock file that the metadata leaves out and whose
/// sources, or the archive with them, are not beside those of the others.
pub(crate) fn left_out_sources(metadata: &Metadata) -> BTreeSet<String> {
    let lock = metadata.workspace_root.join("Cargo.lock");
    let lock = std::fs::read_to_string(lock).unwrap_or_default();
    let known: BTreeSet<String> = metadata
        .packages
        .iter()
        .map(|package| format!("{}@{}", package.name, package.version))
        .collect();
    // `registry/src/<index>/<name>-<version>`, and next to it
    // `registry/cache/<index>/<name>-<version>.crate`.
    let homes: BTreeSet<&Path> = metadata
        .packages
        .iter()
        .filter(|package| package.source.is_some())
        .filter_map(|package| package.manifest_path.parent()?.parent())
        .map(|home| home.as_std_path())
        .collect();
    let is_there = |name: &str| {
        homes.iter().any(|home| {
            let archive = home.file_name().zip(home.ancestors().nth(2));
            home.join(name).is_dir()
                || archive.is_some_and(|(index, registry)| {
                    let archives = registry.join("cache").join(index);
                    archives.join(format!("{name}.crate")).is_file()
                })
        })
    };
    let value = |line: &str, key: &str| {
        let value = line.strip_prefix(key)?.strip_prefix(" = \"")?;
        Some(value.strip_suffix('"')?.to_string())
    };
    lock.split("[[package]]")
        .skip(1)
        .filter_map(|package| {
            let of = |key| package.lines().find_map(|line| value(line, key));
            let source = of("source")?;
            if !source.starts_with("registry+") && !source.starts_with("sparse+") {
                return None;
            }
            Some((of("name")?, of("version")?))
        })
        .filter(|(name, version)| !is_there(&format!("{name}-{version}")))
        .map(|(name, version)| format!("{name}@{version}"))
        .filter(|package| !known.contains(package))
        .collect()
}

/// Loads metadata using the per-user cache directory when `use_cache` is set.
pub(crate) fn load_metadata_cached(
    dir: &Path,
    filter_platform: Option<&str>,
    toolchain: Option<&str>,
    no_deps: bool,
    use_cache: bool,
) -> Result<Metadata> {
    let base = if use_cache {
        rusi_cache_base().ok()
    } else {
        None
    };
    match base {
        Some(base) => {
            load_metadata_cached_at(&base, dir, filter_platform, toolchain, no_deps, true)
        }
        None => run_cargo_metadata(dir, filter_platform, toolchain, no_deps),
    }
}

#[cfg(test)]
mod tests {
    use super::{load_metadata_cached_at, reset_subprocess_runs, subprocess_runs};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rusi-metadata-{name}-{stamp}"));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// The metadata cache key hashes the process environment, which the
    /// package key tests change, so these tests share their lock.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        crate::process_state_test_lock()
    }

    #[test]
    fn a_cached_metadata_read_skips_cargo_and_a_lockfile_change_misses() {
        let _guard = serial();
        let root = temp_dir("cache");
        let project = root.join("app");
        let cache = root.join("cache");
        fs::create_dir_all(&project).expect("project dir");
        fs::write(
            project.join("Cargo.toml"),
            "[package]\nname = \"meta-cache-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
        )
        .expect("manifest");
        fs::create_dir_all(project.join("src")).expect("src dir");
        fs::write(project.join("src").join("lib.rs"), "pub fn f() {}\n").expect("lib");
        // Give the fixture a lockfile before the cache is exercised, as a
        // real project has one; the first cached run then caches the entry.
        crate::load_metadata(&project, None, None).expect("fixture metadata succeeds");
        reset_subprocess_runs();
        let first = load_metadata_cached_at(&cache, &project, None, None, false, true)
            .expect("first metadata run succeeds");
        assert_eq!(first.packages.len(), 1);
        let after_first = subprocess_runs();
        let second = load_metadata_cached_at(&cache, &project, None, None, false, true)
            .expect("second metadata run succeeds");
        assert_eq!(second.packages[0].name, "meta-cache-fixture");
        assert_eq!(subprocess_runs(), after_first, "cache hit must skip cargo");
        let lock_path = project.join("Cargo.lock");
        let lock = fs::read_to_string(&lock_path).expect("lockfile exists");
        fs::write(&lock_path, format!("{lock}\n# changed\n")).expect("modify lockfile");
        let _ = load_metadata_cached_at(&cache, &project, None, None, false, true)
            .expect("metadata after lockfile change succeeds");
        assert!(
            subprocess_runs() > after_first,
            "a changed Cargo.lock must run cargo metadata again"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_metadata_cache_directory_is_refused() {
        let root = temp_dir("symlink");
        let real = root.join("real");
        fs::create_dir_all(&real).expect("real dir");
        std::os::unix::fs::symlink(&real, root.join("metadata")).expect("symlink");
        assert!(super::MetadataCache::open(&root).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_changed_external_path_dependency_manifest_misses_the_cache() {
        let _guard = serial();
        let root = temp_dir("path-dep");
        let project = root.join("app");
        let dependency = root.join("dep");
        let cache = root.join("cache");
        fs::create_dir_all(project.join("src")).expect("project dirs");
        fs::create_dir_all(dependency.join("src")).expect("dependency dirs");
        fs::write(
            project.join("Cargo.toml"),
            "[package]\nname = \"meta-path-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [workspace]\n\n[dependencies]\ndep = { path = \"../dep\" }\n",
        )
        .expect("app manifest");
        fs::write(
            project.join("src/lib.rs"),
            "pub fn f() { let _ = dep::d(); }\n",
        )
        .expect("lib");
        fs::write(
            dependency.join("Cargo.toml"),
            "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
        )
        .expect("dep manifest");
        fs::write(dependency.join("src/lib.rs"), "pub fn d() {}\n").expect("dep lib");
        crate::load_metadata(&project, None, None).expect("fixture metadata succeeds");
        reset_subprocess_runs();
        let _ = load_metadata_cached_at(&cache, &project, None, None, false, true)
            .expect("first cached run succeeds");
        let after_first = subprocess_runs();
        let _ = load_metadata_cached_at(&cache, &project, None, None, false, true)
            .expect("second cached run succeeds");
        assert_eq!(subprocess_runs(), after_first, "the warm run hits");
        let dep_manifest = dependency.join("Cargo.toml");
        let text = fs::read_to_string(&dep_manifest).expect("dep manifest exists");
        fs::write(&dep_manifest, text.replace("0.1.0", "0.2.0")).expect("change dep version");
        let _ = load_metadata_cached_at(&cache, &project, None, None, false, true)
            .expect("metadata after path dependency change succeeds");
        assert!(
            subprocess_runs() > after_first,
            "a changed external path dependency manifest misses the cache"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn metadata_requires_resolved_covers_strong_features_and_test_dev_dependencies() {
        let root = temp_dir("requires");
        let strong = root.join("strong");
        let opt = root.join("opt");
        fs::create_dir_all(strong.join("src")).unwrap();
        fs::create_dir_all(opt.join("src")).unwrap();
        fs::write(
            strong.join("Cargo.toml"),
            "[package]\nname = \"strong-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [workspace]\n\n[dependencies]\nopt = { path = \"../opt\", optional = true }\n\n\
             [features]\ndefault = [\"opt/extra\"]\n",
        )
        .unwrap();
        fs::write(strong.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        fs::write(
            opt.join("Cargo.toml"),
            "[package]\nname = \"opt\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [workspace]\n\n[features]\nextra = []\n",
        )
        .unwrap();
        fs::write(opt.join("src/lib.rs"), "pub fn o() {}\n").unwrap();
        let metadata = crate::load_metadata(&strong, None, None).expect("strong metadata");
        assert!(
            super::metadata_requires_resolved(&metadata, false),
            "a strong dependency feature enables the optional dependency"
        );

        let dev = root.join("dev");
        let devdep = root.join("devdep");
        fs::create_dir_all(dev.join("src")).unwrap();
        fs::create_dir_all(devdep.join("src")).unwrap();
        fs::write(
            dev.join("Cargo.toml"),
            "[package]\nname = \"dev-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [workspace]\n\n[dev-dependencies]\ndevdep = { path = \"../devdep\" }\n",
        )
        .unwrap();
        fs::write(dev.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        fs::write(
            devdep.join("Cargo.toml"),
            "[package]\nname = \"devdep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
        )
        .unwrap();
        fs::write(devdep.join("src/lib.rs"), "pub fn d() {}\n").unwrap();
        let metadata = crate::load_metadata(&dev, None, None).expect("dev metadata");
        assert!(!super::metadata_requires_resolved(&metadata, false));
        assert!(super::metadata_requires_resolved(&metadata, true));
        let _ = fs::remove_dir_all(&root);
    }
}
