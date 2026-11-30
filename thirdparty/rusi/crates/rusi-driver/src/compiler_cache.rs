//! The compiler backend's payload cache: what one crate's wrapper run
//! produced, kept between runs so a crate cargo finds fresh can be taken
//! from the store instead of recompiled.
//!
//! The unit is one crate of one analyzed project, keyed by the crate's
//! `-C metadata` hash, the wrapper binary's content hash and the
//! data-flow mode; the project's canonical path is hashed in with them,
//! because a payload names the files of the checkout it came from. The
//! entries live in the same `packages/` directory as the dependency
//! package cache, with the same header, checksum, atomic write and
//! retention, told apart by their own payload format version; the payload
//! is the artifact the wrapper wrote beside its file name.
//!
//! A measurement against cargo 1.93 (this crate's tests) found that the
//! fingerprint does NOT cover `RUSI_DATA_FLOW_MODE`: with the variable
//! changed, every unit stays fresh and the wrapper never runs. A changed
//! wrapper binary does move the fingerprint, so cargo rebuilds on its own.
//! The driver therefore records the mode and the wrapper hash in the
//! embedded build directory and clears the directory when the mode changed
//! or the cache is off.
//!
//! The same measurement found that cargo 1.93 passes a different hash in
//! `-C metadata` from the one in `-C extra-filename`, whose form is what
//! the artifact file names carry and what the driver can read off a fresh
//! unit's message. The wrapper keys its payload by the extra-filename
//! hash, falling back to `-C metadata` when no filename was set, so both
//! sides of the cache name the crate the same way.

use std::path::Path;

use anyhow::{Result, anyhow};
use rusi_core::package_store::{PackageStore, RetentionLimits, StoreState};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Version of the compiler payload encoding this module writes and reads.
/// The entry header carries it beside the entry layout version, so a
/// change to the stored fields turns every stored entry into a miss.
pub const COMPILER_PAYLOAD_FORMAT_VERSION: u32 = 3;

/// One crate's stored payload: the artifact file name the wrapper used,
/// and the artifact's JSON text, kept verbatim so a served payload merges
/// as the bytes the wrapper wrote.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPayload {
    pub file: String,
    pub artifact_json: String,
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
    /// analyzed project's canonical path, the crate's metadata hash, the
    /// wrapper's content hash and the data-flow mode.
    pub fn key(
        analysis_root: &Path,
        metadata_hash: &str,
        wrapper_hash: &str,
        data_flow_mode: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"rusi-compiler-payload");
        hasher.update(COMPILER_PAYLOAD_FORMAT_VERSION.to_le_bytes());
        hasher.update([0]);
        hasher.update(analysis_root.to_string_lossy().as_bytes());
        hasher.update([0]);
        hasher.update(metadata_hash.as_bytes());
        hasher.update([0]);
        hasher.update(wrapper_hash.as_bytes());
        hasher.update([0]);
        hasher.update(data_flow_mode.as_bytes());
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
        let _ = self
            .store
            .put_of_version(key, &bytes, b"", COMPILER_PAYLOAD_FORMAT_VERSION);
        STORED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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

    fn key_of(root: &str, metadata: &str, wrapper: &str, mode: &str) -> String {
        CompilerPayloadCache::key(Path::new(root), metadata, wrapper, mode)
    }

    #[test]
    fn the_key_moves_with_every_input() {
        let base = key_of("/work/a", "m1", "w1", "security");
        assert_eq!(base, key_of("/work/a", "m1", "w1", "security"));
        assert_ne!(base, key_of("/work/b", "m1", "w1", "security"));
        assert_ne!(base, key_of("/work/a", "m2", "w1", "security"));
        assert_ne!(base, key_of("/work/a", "m1", "w2", "security"));
        assert_ne!(base, key_of("/work/a", "m1", "w1", "security-deps"));
    }

    #[test]
    fn a_payload_round_trips_through_json() {
        let payload = StoredPayload {
            file: "artifact-abc.json".to_string(),
            artifact_json: "{}".to_string(),
        };
        let bytes = serde_json::to_vec(&payload).expect("encode");
        let decoded: StoredPayload = serde_json::from_slice(&bytes).expect("decode");
        assert_eq!(decoded.file, "artifact-abc.json");
        assert_eq!(decoded.artifact_json, "{}");
    }
}
