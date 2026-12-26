//! The per-user cache directory rusi keeps its derived state under.
//!
//! Two consumers share this module. The compiler backend materializes and
//! builds the embedded `rusi-rustc-wrapper` sources in a directory keyed by
//! version and content hash, and the dependency package cache
//! ([`crate::package_store`]) stores its entries in a `packages/` directory
//! beside them. Both live under one base so `RUSI_CACHE_DIR` points at one
//! place, and both need the same guarantees from it: absolute paths, and
//! directories that belong to the running user and are never created through
//! a symlink.
//!
//! There is deliberately no fallback to the system temp dir: the wrapper tree
//! is compiled and executed, and a predictable path under a world-writable
//! directory lets another local user plant a `build.rs`, a `.cargo/config.toml`
//! or a symlink ahead of us.

use std::path::PathBuf;

use anyhow::{Result, anyhow};

/// Per-user cache directory. `RUSI_CACHE_DIR` wins, then `XDG_CACHE_HOME`,
/// then the platform's per-user cache root.
pub fn rusi_cache_base() -> Result<PathBuf> {
    let from_env = |key: &str| std::env::var_os(key).filter(|v| !v.is_empty());
    #[cfg(windows)]
    let home = from_env("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let home = from_env("HOME").map(|home| PathBuf::from(home).join(".cache"));
    cache_base_from(
        from_env("RUSI_CACHE_DIR").map(PathBuf::from),
        from_env("XDG_CACHE_HOME").map(PathBuf::from),
        home,
    )
}

/// [`rusi_cache_base`] over explicit values: `home` is the platform's per-user
/// cache root (`$HOME/.cache`, or `%LOCALAPPDATA%` on Windows).
///
/// Every candidate must be absolute. A relative path resolves against the
/// working directory (often the very repository being analyzed) and a tree
/// planted there would be compiled and run. A relative `RUSI_CACHE_DIR` is an
/// explicit choice, so it is an error rather than silently skipped; relative
/// XDG and home values are ignored, as the XDG specification requires.
pub fn cache_base_from(
    rusi_cache_dir: Option<PathBuf>,
    xdg_cache_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Result<PathBuf> {
    if let Some(dir) = rusi_cache_dir {
        if !dir.is_absolute() {
            return Err(anyhow!(
                "RUSI_CACHE_DIR={} is not an absolute path; the embedded compiler wrapper is \
                 built and run from it, so it must not depend on the working directory",
                dir.display()
            ));
        }
        return Ok(dir);
    }
    if let Some(dir) = xdg_cache_home.filter(|dir| dir.is_absolute()) {
        return Ok(dir.join("rusi"));
    }
    home.filter(|dir| dir.is_absolute()).map(|dir| dir.join("rusi")).ok_or_else(|| {
        anyhow!(
            "no per-user cache directory for the embedded compiler wrapper; set RUSI_CACHE_DIR, \
             XDG_CACHE_HOME or HOME, or point RUSI_WRAPPER_SOURCE at a rusi checkout"
        )
    })
}

/// Creates `path` with owner-only permissions.
///
/// On Unix the directory gets mode `0700`; on other hosts the platform's
/// default applies, and the checks that need an owner concept are skipped by
/// their callers. An existing entry is left untouched: callers inspect what
/// is already there and decide whether to refuse it.
pub fn create_owner_only_dir(path: &std::path::Path) -> Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(path)
        .map_err(|error| anyhow!("failed to create {}: {error}", path.display()))
}

/// Ensures a cache directory exists, belongs to the current user and is not
/// reached through a symlink at its own path. The base directory received the
/// same check by callers before creating children under it.
pub(crate) fn ensure_owner_only_cache_dir(path: &std::path::Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(anyhow!("cache path {} is a symlink", path.display()));
            }
            if !metadata.is_dir() {
                return Err(anyhow!("cache path {} is not a directory", path.display()));
            }
            if !owned_by_current_user(&metadata) {
                return Err(anyhow!(
                    "cache path {} is not owned by the current user",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(_) => {
            create_owner_only_dir(path)?;
            let metadata = std::fs::symlink_metadata(path)
                .map_err(|error| anyhow!("failed to inspect {}: {error}", path.display()))?;
            if metadata.file_type().is_symlink()
                || !metadata.is_dir()
                || !owned_by_current_user(&metadata)
            {
                return Err(anyhow!(
                    "cache path {} cannot be used safely",
                    path.display()
                ));
            }
            Ok(())
        }
    }
}

/// A temporary name in `dir` for an atomic cache write. The pid and counter
/// separate concurrent writers in one process, while the timestamp avoids
/// colliding with a stale temporary left by a crashed process that reused a
/// pid.
pub(crate) fn temporary_path(dir: &std::path::Path, prefix: &str) -> std::path::PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    dir.join(format!(
        "{prefix}{}-{}-{nanos}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ))
}

/// Removes the auxiliary caches that live beside `packages/`: metadata
/// answers, file hash records and the compiler backend's build directories
/// for read-only projects. `cache prune
/// --all` calls this after clearing package entries so one command empties
/// the whole rusi cache directory. Symlinks and directories owned by another
/// account are refused rather than followed.
pub fn prune_auxiliary_caches(base: &std::path::Path) -> (u64, Vec<String>) {
    let mut removed = 0u64;
    let mut problems = Vec::new();
    for name in ["metadata", "file-hashes", "builds"] {
        let dir = base.join(name);
        match std::fs::symlink_metadata(&dir) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => problems.push(format!("{}: {error}", dir.display())),
            Ok(metadata) if metadata.file_type().is_symlink() => match std::fs::remove_file(&dir) {
                Ok(()) => removed += 1,
                Err(error) => problems.push(format!("{}: {error}", dir.display())),
            },
            Ok(metadata) if metadata.is_dir() => {
                if owned_by_current_user(&metadata) {
                    match std::fs::remove_dir_all(&dir) {
                        Ok(()) => removed += 1,
                        Err(error) => problems.push(format!("{}: {error}", dir.display())),
                    }
                } else {
                    problems.push(format!(
                        "{} is not owned by the current user",
                        dir.display()
                    ));
                }
            }
            Ok(_) => match std::fs::remove_file(&dir) {
                Ok(()) => removed += 1,
                Err(error) => problems.push(format!("{}: {error}", dir.display())),
            },
        }
    }
    (removed, problems)
}

/// Renames a temporary cache entry over its target. On Windows renaming over
/// an existing file fails, so an existing entry is removed first; a missing
/// target is the normal fresh-write path. Readers see either the old complete
/// entry, no entry, or the new complete entry, and every failure is a cache
/// miss rather than a wrong answer.
pub(crate) fn replace_cache_file(
    temp: &std::path::Path,
    target: &std::path::Path,
) -> std::io::Result<()> {
    match std::fs::rename(temp, target) {
        Ok(()) => Ok(()),
        Err(_error) if cfg!(windows) => {
            match std::fs::remove_file(target) {
                Ok(()) => {}
                Err(remove_error) if remove_error.kind() == std::io::ErrorKind::NotFound => {}
                Err(remove_error) => return Err(remove_error),
            }
            std::fs::rename(temp, target)
        }
        Err(error) => Err(error),
    }
}

/// Whether `metadata` describes a directory the current user owns.
///
/// Ownership has no meaning on hosts without uid numbers, where every
/// directory passes. A directory this process does not own may hold entries
/// planted by another account, so callers refuse it outright rather than
/// trusting its contents.
#[cfg(unix)]
pub(crate) fn owned_by_current_user(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.uid() == unsafe { libc::getuid() }
}

#[cfg(not(unix))]
pub(crate) fn owned_by_current_user(_metadata: &std::fs::Metadata) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::cache_base_from;

    /// Built from the temp dir so the paths are absolute on every host.
    fn absolute(name: &str) -> PathBuf {
        std::env::temp_dir().join(name)
    }

    #[test]
    fn explicit_values_are_used_in_order() {
        let rusi = absolute("rusi-cache-base");
        let xdg = absolute("rusi-xdg-base");
        let home = absolute("rusi-home-base");
        assert_eq!(
            cache_base_from(Some(rusi.clone()), Some(xdg.clone()), Some(home.clone())).ok(),
            Some(rusi.clone())
        );
        assert_eq!(
            cache_base_from(None, Some(xdg.clone()), Some(home.clone())).ok(),
            Some(xdg.join("rusi"))
        );
        assert_eq!(
            cache_base_from(None, None, Some(home.clone())).ok(),
            Some(home.join("rusi"))
        );
        assert!(cache_base_from(None, None, None).is_err());
    }

    #[test]
    fn replacing_a_cache_file_overwrites_an_existing_entry() {
        let root = std::env::temp_dir().join(format!("rusi-cache-replace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("entry");
        let temp = root.join("entry.tmp");
        std::fs::write(&target, b"old").unwrap();
        std::fs::write(&temp, b"new").unwrap();
        super::replace_cache_file(&temp, &target).expect("replace succeeds");
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert!(!temp.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn relative_values_are_rejected_or_ignored() {
        let absolute = absolute("rusi-cache-base");
        let relative = PathBuf::from("relative/cache");
        // A relative RUSI_CACHE_DIR is an explicit choice, so it errors.
        let error = cache_base_from(Some(relative.clone()), Some(absolute.clone()), None)
            .expect_err("a relative RUSI_CACHE_DIR is an error");
        assert!(
            error.to_string().contains("not an absolute path"),
            "{error}"
        );
        // Relative XDG and home values are ignored, as the XDG specification
        // requires, and the next candidate answers (with the platform's
        // cache directory appended).
        assert_eq!(
            cache_base_from(None, Some(relative.clone()), Some(absolute.clone())).ok(),
            Some(absolute.join("rusi"))
        );
    }
}
