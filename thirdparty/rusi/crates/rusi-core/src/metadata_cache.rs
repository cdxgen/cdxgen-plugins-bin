//! Cache of `cargo metadata` output under the per-user cache directory.
//!
//! The cache lives in `<cache base>/metadata/`, beside the dependency package
//! store. Its directory is owner-only and never opened through a symlink, like
//! the package store. An entry is keyed by the cargo version, the metadata
//! mode, the workspace root, every manifest under the workspace root, the
//! lockfile and the cargo config files that can change cargo's answer.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use cargo_metadata::{Metadata, MetadataCommand};
use sha2::{Digest, Sha256};

use crate::cache_dir::{create_owner_only_dir, owned_by_current_user, rusi_cache_base};
use crate::runtime::capture_command_output;

const METADATA_MAGIC: &[u8; 8] = b"rusimeta";
const METADATA_FORMAT_VERSION: u32 = 1;
const METADATA_MAX_BYTES: u64 = 512 * 1024 * 1024;

#[cfg(test)]
static SUBPROCESS_RUNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
pub(crate) fn subprocess_runs() -> usize {
    SUBPROCESS_RUNS.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(test)]
pub(crate) fn reset_subprocess_runs() {
    SUBPROCESS_RUNS.store(0, std::sync::atomic::Ordering::Relaxed);
}

fn record_subprocess() {
    #[cfg(test)]
    SUBPROCESS_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// The metadata cache directory, opened with the package store's directory
/// rules: owner only, never through a symlink, never another account's.
struct MetadataCache {
    dir: PathBuf,
}

impl MetadataCache {
    fn open(base: &Path) -> std::result::Result<Self, String> {
        let dir = base.join("metadata");
        match std::fs::symlink_metadata(&dir) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(format!(
                        "the metadata cache directory {} is a symlink; refusing to use it",
                        dir.display()
                    ));
                }
                if !metadata.is_dir() {
                    return Err(format!(
                        "the metadata cache path {} is not a directory; refusing to use it",
                        dir.display()
                    ));
                }
                if !owned_by_current_user(&metadata) {
                    return Err(format!(
                        "the metadata cache directory {} is not owned by the current user; \
                         refusing to use it",
                        dir.display()
                    ));
                }
            }
            Err(_) => {
                if std::fs::symlink_metadata(base).is_err() {
                    create_owner_only_dir(base).map_err(|error| error.to_string())?;
                }
                if create_owner_only_dir(&dir).is_err() {
                    let metadata = std::fs::symlink_metadata(&dir).map_err(|error| {
                        format!(
                            "the metadata cache directory {} cannot be used: {error}",
                            dir.display()
                        )
                    })?;
                    if metadata.file_type().is_symlink() {
                        return Err(format!(
                            "the metadata cache directory {} is a symlink; refusing to use it",
                            dir.display()
                        ));
                    }
                    if !metadata.is_dir() {
                        return Err(format!(
                            "the metadata cache path {} is not a directory; refusing to use it",
                            dir.display()
                        ));
                    }
                    if !owned_by_current_user(&metadata) {
                        return Err(format!(
                            "the metadata cache directory {} is not owned by the current user; \
                             refusing to use it",
                            dir.display()
                        ));
                    }
                }
            }
        }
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
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let temp = self.dir.join(format!(
            ".tmp-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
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
            std::fs::rename(&temp, &target)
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

fn metadata_key(
    dir: &Path,
    filter_platform: Option<&str>,
    no_deps: bool,
    cargo_version: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"rusi-metadata-cache-v1");
    hasher.update([0]);
    hasher.update(cargo_version.as_bytes());
    hasher.update([0]);
    hasher.update(filter_platform.unwrap_or("").as_bytes());
    hasher.update([0]);
    hasher.update([u8::from(no_deps)]);
    let root = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    hasher.update(root.to_string_lossy().as_bytes());
    hasher.update([0]);

    let mut manifests = BTreeSet::new();
    collect_manifests(&root, &mut manifests);
    let mut ancestor = Some(root.as_path());
    while let Some(current) = ancestor {
        let manifest = current.join("Cargo.toml");
        if manifest.is_file() {
            manifests.insert(manifest.clone());
        }
        let lock = current.join("Cargo.lock");
        if lock.is_file() {
            manifests.insert(lock);
        }
        for config in [".cargo/config.toml", ".cargo/config"] {
            let path = current.join(config);
            if path.is_file() {
                manifests.insert(path);
            }
        }
        ancestor = current.parent();
    }
    if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
        for config in ["config.toml", "config"] {
            let path = Path::new(&cargo_home).join(config);
            if path.is_file() {
                manifests.insert(path);
            }
        }
    } else if let Ok(home) = std::env::var("HOME") {
        for config in [".cargo/config.toml", ".cargo/config"] {
            let path = Path::new(&home).join(config);
            if path.is_file() {
                manifests.insert(path);
            }
        }
    }
    for path in manifests {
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
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed.trim_matches(['[', ']']).to_string();
            if section == "package" {
                has_package = true;
            }
            continue;
        }
        if section == "workspace"
            && let Some(value) = trimmed.strip_prefix("members")
            && let Some(value) = value.trim_start().strip_prefix('=')
        {
            let value = value.trim();
            if !value.is_empty() && value != "[]" {
                return false;
            }
        }
    }
    has_package
}

/// Whether resolved `cargo metadata` data is still needed even for a
/// structure-only run. A multi-package workspace can unify features across
/// members, a non-optional normal dependency can contribute macro names and
/// endpoint purls, and a default feature can enable an optional dependency.
pub(crate) fn metadata_requires_resolved(metadata: &Metadata) -> bool {
    if metadata.workspace_packages().len() != 1 {
        return true;
    }
    let Some(package) = metadata.packages.first() else {
        return true;
    };
    let mut defaults = std::collections::BTreeSet::new();
    let mut pending = vec!["default".to_string()];
    while let Some(feature) = pending.pop() {
        if !defaults.insert(feature.clone()) {
            continue;
        }
        for value in package.features.get(&feature).into_iter().flatten() {
            if let Some(dep) = value.strip_prefix("dep:") {
                defaults.insert(dep.to_string());
            } else if !value.contains('/') {
                pending.push(value.clone());
            }
        }
    }
    package.dependencies.iter().any(|dependency| {
        if dependency.kind != cargo_metadata::DependencyKind::Normal {
            return false;
        }
        let framework = matches!(dependency.name.as_str(), "axum" | "actix-web" | "rocket");
        if framework {
            return true;
        }
        if !dependency.optional {
            return true;
        }
        let local = dependency.rename.as_deref().unwrap_or(&dependency.name);
        defaults.contains(&dependency.name)
            || defaults.contains(local)
            || defaults.contains(&format!("dep:{}", dependency.name))
    })
}

fn run_cargo_metadata(
    dir: &Path,
    filter_platform: Option<&str>,
    no_deps: bool,
) -> Result<Metadata> {
    record_subprocess();
    if !no_deps {
        return crate::load_metadata(dir, filter_platform);
    }
    let mut command = MetadataCommand::new();
    command.current_dir(dir);
    command.no_deps();
    if let Some(triple) = filter_platform {
        command.other_options(vec!["--filter-platform".to_string(), triple.to_string()]);
    }
    command.exec().context("cargo metadata failed")
}

/// Loads metadata through the cache under `base`, falling back to the cargo
/// subprocess on a miss or any cache problem.
pub(crate) fn load_metadata_cached_at(
    base: &Path,
    dir: &Path,
    filter_platform: Option<&str>,
    no_deps: bool,
    use_cache: bool,
) -> Result<Metadata> {
    let cache = if use_cache {
        MetadataCache::open(base).ok()
    } else {
        None
    };
    let cargo_version = capture_command_output("cargo", &["--version"]);
    let key = cache
        .as_ref()
        .map(|_| metadata_key(dir, filter_platform, no_deps, &cargo_version));
    if let (Some(cache), Some(key)) = (cache.as_ref(), key.as_ref())
        && let Some(bytes) = cache.get(key)
        && let Ok(metadata) = serde_json::from_slice::<Metadata>(&bytes)
    {
        return Ok(metadata);
    }
    let metadata = run_cargo_metadata(dir, filter_platform, no_deps)?;
    if let (Some(cache), Some(key)) = (cache.as_ref(), key.as_ref())
        && let Ok(bytes) = serde_json::to_vec(&metadata)
        && bytes.len() <= METADATA_MAX_BYTES as usize
    {
        cache.put(key, &bytes);
    }
    Ok(metadata)
}

/// Loads metadata using the per-user cache directory when `use_cache` is set.
pub(crate) fn load_metadata_cached(
    dir: &Path,
    filter_platform: Option<&str>,
    no_deps: bool,
    use_cache: bool,
) -> Result<Metadata> {
    let base = if use_cache {
        rusi_cache_base().ok()
    } else {
        None
    };
    match base {
        Some(base) => load_metadata_cached_at(&base, dir, filter_platform, no_deps, true),
        None => run_cargo_metadata(dir, filter_platform, no_deps),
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

    #[test]
    fn a_cached_metadata_read_skips_cargo_and_a_lockfile_change_misses() {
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
        crate::load_metadata(&project, None).expect("fixture metadata succeeds");
        reset_subprocess_runs();
        let first = load_metadata_cached_at(&cache, &project, None, false, true)
            .expect("first metadata run succeeds");
        assert_eq!(first.packages.len(), 1);
        let after_first = subprocess_runs();
        let second = load_metadata_cached_at(&cache, &project, None, false, true)
            .expect("second metadata run succeeds");
        assert_eq!(second.packages[0].name, "meta-cache-fixture");
        assert_eq!(subprocess_runs(), after_first, "cache hit must skip cargo");
        let lock_path = project.join("Cargo.lock");
        let lock = fs::read_to_string(&lock_path).expect("lockfile exists");
        fs::write(&lock_path, format!("{lock}\n# changed\n")).expect("modify lockfile");
        let _ = load_metadata_cached_at(&cache, &project, None, false, true)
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
}
