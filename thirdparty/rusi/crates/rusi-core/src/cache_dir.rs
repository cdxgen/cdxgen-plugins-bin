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
