//! The compiler backend's payload cache: what one compilation unit's
//! wrapper run produced, kept between runs so a unit cargo finds fresh can
//! be taken from the store instead of recompiled.
//!
//! The unit is one cargo compilation unit of one analyzed project, named by
//! `rusi_schema::compiler_unit_id` (its canonical output directory and its
//! `-C extra-filename` suffix), and keyed with the wrapper binary's content
//! hash and the analysis settings the wrapper reads from its environment;
//! the project's canonical path is hashed in with them, because a payload
//! names the files of the checkout it came from. The entries live in the
//! same `packages/` directory as the dependency package cache, with the
//! same header, checksum, atomic write and retention, told apart by their
//! own payload format version and key domain.
//!
//! A measurement against cargo 1.93 (this crate's tests) found that the
//! fingerprint does NOT cover the variables the wrapper reads, such as
//! `RUSI_DATA_FLOW_MODE` and `RUSI_MAX_CALL_CANDIDATES`: with one changed,
//! every unit stays fresh and the wrapper never runs. A changed wrapper
//! binary does move the fingerprint, so cargo rebuilds on its own. The
//! driver therefore records the settings and the wrapper hash in the
//! embedded build directory and clears the directory when either changed
//! or the cache is off.

use std::path::Path;

use anyhow::{Result, anyhow};
use rusi_core::package_store::{PackageStore, RetentionLimits, StoreState};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Version of the compiler payload encoding this module writes and reads.
/// The entry header carries it beside the entry layout version, so a
/// change to the stored fields turns every stored entry into a miss.
pub const COMPILER_PAYLOAD_FORMAT_VERSION: u32 = 4;

/// One unit's stored payload: the unit it belongs to, and the artifact the
/// wrapper wrote for it, as the file name and the JSON text kept verbatim
/// so a served payload merges as the bytes the wrapper wrote. A unit whose
/// analysis found nothing carries neither.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPayload {
    pub unit: String,
    pub file: Option<String>,
    pub artifact_json: Option<String>,
}

impl StoredPayload {
    /// The artifact file name, when it is a plain `.json` file name. The
    /// name comes from the store, which another process could have
    /// written, so a name with a directory part is refused rather than
    /// joined into a path.
    pub fn artifact_file_name(&self) -> Option<&str> {
        let file = self.file.as_deref()?;
        let plain = Path::new(file)
            .file_name()
            .is_some_and(|name| name == std::ffi::OsStr::new(file));
        (plain && file.ends_with(".json") && !file.starts_with('.')).then_some(file)
    }
}

/// The compiler payload cache, when the run has one.
pub struct CompilerPayloadCache {
    store: PackageStore,
    limits: RetentionLimits,
}

impl CompilerPayloadCache {
    /// Resolves the cache from the environment, the same way the package
    /// cache resolves: `RUSI_CACHE_DIR`, then `XDG_CACHE_HOME`, then the
    /// platform default, refused when the directory is not the current
    /// user's. `None` when `--no-cache` or `RUSI_NO_CACHE` turned the cache
    /// off, or the directory cannot be used; a compiler-backend run then
    /// keeps no payloads and clears its build directory instead.
    pub fn resolve(no_cache: bool) -> Option<Self> {
        if no_cache || rusi_core::package_store::disabled_by_env() {
            return None;
        }
        match PackageStore::resolve() {
            StoreState::Enabled(store) => {
                let (limits, _warnings) = RetentionLimits::from_env();
                Some(Self { store, limits })
            }
            StoreState::Disabled { .. } => None,
        }
    }

    /// The entry key: a domain tag, the payload format version, the
    /// analyzed project's canonical path, the unit's identity, the
    /// wrapper's content hash and the analysis settings the wrapper reads.
    pub fn key(analysis_root: &Path, unit_id: &str, wrapper_hash: &str, settings: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"rusi-compiler-payload");
        hasher.update(COMPILER_PAYLOAD_FORMAT_VERSION.to_le_bytes());
        hasher.update([0]);
        hasher.update(analysis_root.to_string_lossy().as_bytes());
        hasher.update([0]);
        hasher.update(unit_id.as_bytes());
        hasher.update([0]);
        hasher.update(wrapper_hash.as_bytes());
        hasher.update([0]);
        hasher.update(settings.as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        let mut text = String::with_capacity(64);
        for byte in digest {
            text.push_str(&format!("{byte:02x}"));
        }
        text
    }

    /// Reads the payload under `key`. Every problem is a miss; the caller
    /// rebuilds the crate.
    pub fn get(&self, key: &str) -> Option<StoredPayload> {
        let entry = self
            .store
            .get_of_version(
                key,
                self.limits.max_entry_bytes,
                COMPILER_PAYLOAD_FORMAT_VERSION,
            )
            .ok()?;
        let payload = serde_json::from_slice(&entry.payload).ok()?;
        SERVED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(payload)
    }

    /// Writes the payload under `key`, atomically, with the store's own
    /// checksum. A failed write only costs the run its reuse.
    pub fn put(&self, key: &str, payload: &StoredPayload) {
        let Ok(bytes) = serde_json::to_vec(payload) else {
            return;
        };
        if self
            .store
            .put_of_version(key, &bytes, b"", COMPILER_PAYLOAD_FORMAT_VERSION)
            .is_ok()
        {
            STORED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Whether a run that wrote entries should sweep, so the compiler
    /// payloads share the package cache's retention.
    pub fn sweep_if_due(&self) {
        if self.store.sweep_is_due() {
            let _ = self.store.sweep(&self.limits, false);
        }
    }
}

/// What the current process's driver did with the payload cache: how many
/// fresh crates were served from the store, how many had to be rebuilt for
/// a missing or unreadable payload, and how many payloads were stored. The
/// compiler-backend tests assert on these instead of on wall time.
static SERVED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static REBUILT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static STORED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The process's cache counters, for the compiler-backend tests: (served,
/// rebuilt, stored) since the last reset.
#[cfg(test)]
pub fn counters() -> (usize, usize, usize) {
    use std::sync::atomic::Ordering::Relaxed;
    (
        SERVED.load(Relaxed),
        REBUILT.load(Relaxed),
        STORED.load(Relaxed),
    )
}

/// Counts the fresh crates a pass found without a servable payload, which
/// the driver rebuilds.
pub fn note_rebuilds(count: usize) {
    REBUILT.fetch_add(count, std::sync::atomic::Ordering::Relaxed);
}

/// Resets the counters, for a test that measures one run.
#[cfg(test)]
pub fn reset_counters() {
    use std::sync::atomic::Ordering::Relaxed;
    SERVED.store(0, Relaxed);
    REBUILT.store(0, Relaxed);
    STORED.store(0, Relaxed);
}

/// The SHA-256 of the wrapper binary, in hex: half of the cache key, and
/// the driver's record of which wrapper the embedded build directory was
/// last used with.
pub fn file_hash(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)
        .map_err(|error| anyhow!("failed to read {}: {error}", path.display()))?;
    let mut text = String::with_capacity(64);
    for byte in Sha256::digest(&bytes) {
        text.push_str(&format!("{byte:02x}"));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_of(root: &str, unit: &str, wrapper: &str, settings: &str) -> String {
        CompilerPayloadCache::key(Path::new(root), unit, wrapper, settings)
    }

    #[test]
    fn the_key_moves_with_every_input() {
        let base = key_of("/work/a", "u1", "w1", "mode=security");
        assert_eq!(base, key_of("/work/a", "u1", "w1", "mode=security"));
        assert_ne!(base, key_of("/work/b", "u1", "w1", "mode=security"));
        assert_ne!(base, key_of("/work/a", "u2", "w1", "mode=security"));
        assert_ne!(base, key_of("/work/a", "u1", "w2", "mode=security"));
        assert_ne!(base, key_of("/work/a", "u1", "w1", "mode=security-deps"));
    }

    #[test]
    fn a_payload_round_trips_through_json() {
        let payload = StoredPayload {
            unit: "unit-abc".to_string(),
            file: Some("artifact-abc.json".to_string()),
            artifact_json: Some("{}".to_string()),
        };
        let bytes = serde_json::to_vec(&payload).expect("encode");
        let decoded: StoredPayload = serde_json::from_slice(&bytes).expect("decode");
        assert_eq!(decoded.unit, "unit-abc");
        assert_eq!(decoded.artifact_file_name(), Some("artifact-abc.json"));
        assert_eq!(decoded.artifact_json.as_deref(), Some("{}"));
    }

    #[test]
    fn a_stored_artifact_name_with_a_directory_part_is_refused() {
        let named = |file: &str| StoredPayload {
            unit: "unit".to_string(),
            file: Some(file.to_string()),
            artifact_json: Some("{}".to_string()),
        };
        for file in [
            "../escape.json",
            "/tmp/abs.json",
            "nested/a.json",
            ".hidden.json",
            "a.txt",
        ] {
            assert_eq!(named(file).artifact_file_name(), None, "{file}");
        }
        assert_eq!(
            named("artifact-1.json").artifact_file_name(),
            Some("artifact-1.json")
        );
    }
}
