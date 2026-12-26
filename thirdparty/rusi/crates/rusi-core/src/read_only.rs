//! Running cargo on a source tree that cannot be written.
//!
//! Cargo wants to write two things below a workspace: `Cargo.lock`, when it
//! is missing or out of date, and the target directory. On a read-only tree
//! the lock file is kept in a private directory through Cargo's
//! `resolver.lockfile-path` setting (Cargo 1.97 or newer), and the compiler
//! backend builds outside the tree. Cargo still reads the manifests and
//! sources where they are, so every path it reports is the real one.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

use crate::cache_dir::{
    create_owner_only_dir, ensure_owner_only_cache_dir, rusi_cache_base, temporary_path,
};

/// Cargo's environment spelling of `resolver.lockfile-path`.
pub const LOCKFILE_PATH_ENV: &str = "CARGO_RESOLVER_LOCKFILE_PATH";

/// Whether files can be created in `path`, or in its nearest existing
/// ancestor when it does not exist yet. Nothing is left behind.
pub fn is_writable_dir(path: &Path) -> bool {
    path.ancestors()
        .find(|ancestor| ancestor.exists())
        .is_some_and(can_create_in)
}

#[cfg(unix)]
fn can_create_in(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    // `access` also answers for a read-only mount, which the mode bits do not.
    std::ffi::CString::new(dir.as_os_str().as_bytes())
        .is_ok_and(|dir| unsafe { libc::access(dir.as_ptr(), libc::W_OK | libc::X_OK) } == 0)
}

#[cfg(not(unix))]
fn can_create_in(dir: &Path) -> bool {
    let probe = temporary_path(dir, ".rusi-probe-");
    fs::create_dir(&probe).is_ok() && fs::remove_dir(&probe).is_ok()
}

/// Whether `cargo_output` says that cargo could not write a lock file.
pub(crate) fn is_lockfile_write_error(cargo_output: &str) -> bool {
    cargo_output
        .lines()
        .any(|line| line.contains("failed to write ") && line.contains("Cargo.lock"))
}

/// A `Cargo.lock` of this run's own, in a directory only the current user can
/// read, removed when the value is dropped.
pub struct PrivateLockfile {
    dir: PathBuf,
}

impl PrivateLockfile {
    /// Starts from the workspace's own lock file where it has one, so that
    /// cargo resolves what it would have resolved in place.
    pub fn for_workspace(workspace_root: &Path) -> Result<Self> {
        let dir = temporary_path(&std::env::temp_dir(), "rusi-lock-");
        create_owner_only_dir(&dir)?;
        let lockfile = Self {
            dir: fs::canonicalize(&dir).unwrap_or(dir),
        };
        // Read and written rather than copied: a copy would keep the
        // read-only permissions of the original.
        match fs::read(workspace_root.join("Cargo.lock")) {
            Ok(bytes) => fs::write(lockfile.path(), bytes)
                .with_context(|| format!("failed to write {}", lockfile.path().display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to read {}/Cargo.lock", workspace_root.display())
                });
            }
        }
        Ok(lockfile)
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join("Cargo.lock")
    }
}

impl Drop for PrivateLockfile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The directory the compiler backend builds in when it cannot build below
/// `analysis_root`: one per analysed directory, under `CARGO_TARGET_DIR`
/// when that names a writable place, else under the rusi cache directory.
pub fn external_build_dir(analysis_root: &Path) -> Result<PathBuf> {
    external_build_dir_from(
        analysis_root,
        std::env::var_os("CARGO_TARGET_DIR"),
        rusi_cache_base,
    )
}

fn external_build_dir_from(
    analysis_root: &Path,
    cargo_target_dir: Option<OsString>,
    cache_base: impl FnOnce() -> Result<PathBuf>,
) -> Result<PathBuf> {
    let digest = Sha256::digest(analysis_root.as_os_str().as_encoded_bytes());
    let name: String = digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    // Cargo reads a relative CARGO_TARGET_DIR from the directory it runs in.
    let target_dir = cargo_target_dir
        .filter(|value| !value.is_empty())
        .map(|value| analysis_root.join(value))
        .filter(|dir| is_writable_dir(dir));
    let dir = match target_dir {
        Some(target_dir) => target_dir.join("rusi").join(name),
        None => {
            let base = cache_base()?;
            fs::create_dir_all(&base)
                .with_context(|| format!("failed to create {}", base.display()))?;
            ensure_owner_only_cache_dir(&base)?;
            let builds = base.join("builds");
            ensure_owner_only_cache_dir(&builds)?;
            builds.join(name)
        }
    };
    fs::create_dir_all(&dir).with_context(|| format!("failed to create {}", dir.display()))?;
    fs::canonicalize(&dir).with_context(|| format!("failed to resolve {}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = temporary_path(&std::env::temp_dir(), &format!("rusi-read-only-{name}-"));
        fs::create_dir_all(&dir).expect("temp dir");
        fs::canonicalize(&dir).expect("canonical temp dir")
    }

    #[test]
    fn only_the_lock_file_write_failure_is_recognized() {
        assert!(is_lockfile_write_error(
            "error: failed to write /a b/Cargo.lock\n\nCaused by:\n  Read-only file system"
        ));
        assert!(!is_lockfile_write_error(
            "error: failed to write /a/target/x"
        ));
        assert!(!is_lockfile_write_error(
            "error: no matching package named `x` found\nrequired by Cargo.lock"
        ));
    }

    #[test]
    fn a_private_lock_file_starts_from_the_workspace_one_and_is_removed() {
        let root = temp_dir("lock");
        let empty = PrivateLockfile::for_workspace(&root).expect("lock file");
        assert!(!empty.path().exists());
        fs::write(root.join("Cargo.lock"), "version = 4\n").expect("lock");
        let seeded = PrivateLockfile::for_workspace(&root).expect("lock file");
        assert_eq!(
            fs::read_to_string(seeded.path()).expect("seeded"),
            "version = 4\n"
        );
        assert_ne!(empty.path(), seeded.path());
        let path = seeded.path();
        drop(seeded);
        assert!(!path.parent().expect("parent").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_build_directory_is_under_cargo_target_dir_or_the_cache() {
        let root = temp_dir("build");
        let project = root.join("project");
        let cache = root.join("cache");
        let target = root.join("target-dir");
        fs::create_dir_all(&project).expect("project");
        let pick = |variable: Option<&Path>| {
            external_build_dir_from(&project, variable.map(OsString::from), || Ok(cache.clone()))
                .expect("build dir")
        };
        assert!(pick(None).starts_with(cache.join("builds")));
        assert!(pick(Some(&target)).starts_with(target.join("rusi")));
        assert_eq!(pick(None), pick(None));
        let _ = fs::remove_dir_all(&root);
    }
}
