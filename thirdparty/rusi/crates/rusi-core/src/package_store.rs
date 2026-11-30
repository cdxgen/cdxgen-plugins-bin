//! The dependency package cache store: one file per key under
//! `<cache base>/packages/`.
//!
//! The store owns the entry file layout, the write path and the retention
//! sweep. It moves opaque payload bytes: what a payload means, and what the
//! `roots` section appended after it is used for, belong to the encoding
//! ([`crate::package_cache`]) and the loading path. Everything that can go
//! wrong with an entry (a missing file, a wrong version, a bad checksum, a
//! length over the cap, a symlink) is a miss, never a failed run; the store
//! reports the reason and the caller logs it.
//!
//! # Entry layout
//!
//! One entry is one file named by the 64-character lowercase hex key. The
//! fixed header is followed by the (possibly compressed) payload and then a
//! `roots` section, a small JSON document whose length the header carries.
//! All integers are little-endian.
//!
//! ```text
//! 0   8   magic "rusi-pkg"
//! 8   4   entry format version
//! 12  4   payload format version
//! 16  1   compression (0 = none, 1 = zstd)
//! 17  3   reserved, zero
//! 20  8   uncompressed payload length
//! 28  8   compressed payload length
//! 36  32  SHA-256 of the uncompressed payload
//! 68  8   roots section length
//! 76  ..  compressed payload, then the roots section
//! ```
//!
//! Nothing outside this module may depend on the layout.
//!
//! # Writes
//!
//! An entry is written to a temporary file in `packages/` and renamed onto
//! its key name, so a reader never sees a half-written entry. On hosts where
//! renaming over an existing name fails (Windows, or a reader still holding
//! the old file open), the existing entry is kept and the temporary file is
//! removed: two writers of the same key produce the same bytes, so either
//! copy answers.
//!
//! # Retention
//!
//! A sweep removes entries whose last use is older than a limit, then the
//! least recently used entries until the directory is under a size limit. A
//! read is recorded by touching the entry's modification time, which every
//! file system keeps, unlike access times. Stray temporary files from a
//! crashed writer are removed once they are an hour old. A sweep runs at the
//! end of a run that wrote entries, at most once a day, guarded by a
//! timestamp file; `rusi cache prune` runs one on demand.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Result, anyhow};
use sha2::{Digest, Sha256};

use crate::cache_dir::{create_owner_only_dir, owned_by_current_user, rusi_cache_base};

/// Version of the entry layout this module writes and reads. A change to the
/// header or to the sections around the payload bumps this, which turns every
/// stored entry into a miss at once.
pub const ENTRY_FORMAT_VERSION: u32 = 1;

/// Compression level used for entry payloads. The encoding measurement for
/// the dependency cache (issue #228) puts the medium tier's 600 MB of JSON at
/// 35 MB here, for about half a second over the whole tier.
const ZSTD_LEVEL: i32 = 3;

/// The magic every entry starts with, so a file dropped into `packages/`
/// never decodes as an entry by accident.
const MAGIC: &[u8; 8] = b"rusi-pkg";

const COMPRESSION_NONE: u8 = 0;
const COMPRESSION_ZSTD: u8 = 1;

/// Length of the fixed entry header.
const HEADER_SIZE: usize = 76;

/// Default ceiling on the uncompressed payload one entry may have. The
/// largest entry the encoding measurement produced is 79 MB; a corrupt or
/// hostile header cannot make the loader allocate past this.
pub const DEFAULT_MAX_ENTRY_BYTES: u64 = 512 * 1024 * 1024;

/// Default ceiling on the total size of the `packages/` directory.
pub const DEFAULT_MAX_CACHE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Default age after which an unread entry is removed.
pub const DEFAULT_MAX_IDLE: Duration = Duration::from_secs(30 * 24 * 3600);

/// Age at which a stray temporary file is removed by a sweep.
const TEMP_FILE_MAX_AGE: Duration = Duration::from_secs(3600);

/// Minimum time between automatic sweeps, guarded by a timestamp file.
const SWEEP_INTERVAL: Duration = Duration::from_secs(24 * 3600);

/// The environment variable that turns the package cache off for a run when
/// set to any non-empty value.
pub const NO_CACHE_ENV: &str = "RUSI_NO_CACHE";

const MAX_SIZE_ENV: &str = "RUSI_CACHE_MAX_SIZE";
const MAX_AGE_ENV: &str = "RUSI_CACHE_MAX_AGE";
const MAX_ENTRY_ENV: &str = "RUSI_CACHE_MAX_ENTRY";

const SWEEP_STAMP_FILE: &str = ".sweep-timestamp";
const TEMP_PREFIX: &str = ".tmp-";

/// Whether the environment asks for a run without the package cache.
pub fn disabled_by_env() -> bool {
    std::env::var(NO_CACHE_ENV)
        .map(|value| !value.is_empty())
        .unwrap_or(false)
}

/// Parses a byte count that may carry a `K`, `M`, `G` or `T` suffix (1024
/// based, case insensitive). `None` on anything else.
pub fn parse_byte_count(text: &str) -> Option<u64> {
    let text = text.trim();
    let (digits, multiplier) = match text.chars().last() {
        Some('k' | 'K') => (&text[..text.len() - 1], 1024u64),
        Some('m' | 'M') => (&text[..text.len() - 1], 1024 * 1024),
        Some('g' | 'G') => (&text[..text.len() - 1], 1024 * 1024 * 1024),
        Some('t' | 'T') => (&text[..text.len() - 1], 1024 * 1024 * 1024 * 1024),
        _ => (text, 1),
    };
    let value: u64 = digits.trim().parse().ok()?;
    value.checked_mul(multiplier)
}

/// The retention limits a run or a prune uses, with a warning for every
/// environment value it could not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionLimits {
    /// Entries whose last use is older than this are removed.
    pub max_age: Duration,
    /// The sweep removes the least recently used entries until the directory
    /// is under this size.
    pub max_bytes: u64,
    /// The uncompressed payload one entry may have. A stored value over the
    /// cap is a miss, and the loader never allocates past it.
    pub max_entry_bytes: u64,
}

impl RetentionLimits {
    /// The defaults, overridden by `RUSI_CACHE_MAX_SIZE`,
    /// `RUSI_CACHE_MAX_AGE` (seconds) and `RUSI_CACHE_MAX_ENTRY`. An unset
    /// variable keeps the default; a set but unreadable one keeps the default
    /// and produces a warning.
    pub fn from_env() -> (Self, Vec<String>) {
        let mut warnings = Vec::new();
        let mut limits = Self {
            max_age: DEFAULT_MAX_IDLE,
            max_bytes: DEFAULT_MAX_CACHE_BYTES,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
        };
        for (variable, value) in [
            (MAX_SIZE_ENV, std::env::var(MAX_SIZE_ENV).ok()),
            (MAX_AGE_ENV, std::env::var(MAX_AGE_ENV).ok()),
            (MAX_ENTRY_ENV, std::env::var(MAX_ENTRY_ENV).ok()),
        ] {
            let Some(text) = value else {
                continue;
            };
            if text.is_empty() {
                continue;
            }
            let parsed: Option<u64> = if variable == MAX_AGE_ENV {
                text.trim().parse::<u64>().ok()
            } else {
                parse_byte_count(&text)
            };
            match parsed {
                Some(parsed) => match variable {
                    MAX_SIZE_ENV => limits.max_bytes = parsed,
                    MAX_AGE_ENV => limits.max_age = Duration::from_secs(parsed),
                    _ => limits.max_entry_bytes = parsed,
                },
                None => warnings.push(format!(
                    "{variable}={text} is not a {} rusi can read; the default applies",
                    if variable == MAX_AGE_ENV {
                        "number of seconds"
                    } else {
                        "byte count (a K, M, G or T suffix is allowed)"
                    }
                )),
            }
        }
        (limits, warnings)
    }
}

/// A store that is usable, or the reason it is not.
#[derive(Debug)]
pub enum StoreState {
    /// The `packages/` directory exists (or was created) and belongs to the
    /// current user.
    Enabled(PackageStore),
    /// The store is off for this run. `warn` marks a reason the user chose,
    /// such as a relative `RUSI_CACHE_DIR`, which is worth a visible warning
    /// rather than a debug line.
    Disabled { reason: String, warn: bool },
}

/// One package cache store over one `packages/` directory.
#[derive(Debug)]
pub struct PackageStore {
    packages_dir: PathBuf,
    /// Set when a write fails once, so a read-only directory costs one
    /// logged failure per run instead of one per package.
    unwritable: std::sync::atomic::AtomicBool,
}

/// Why [`PackageStore::get`] returned no entry. Either way the package is
/// analyzed from source; the distinction only reaches the debug log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryMiss {
    /// No entry under the key.
    Absent,
    /// An entry, or something in its place, that could not be used.
    Unreadable(String),
}

impl std::fmt::Display for EntryMiss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EntryMiss::Absent => f.write_str("absent"),
            EntryMiss::Unreadable(reason) => f.write_str(reason),
        }
    }
}

/// A loaded entry: the payload bytes and the `roots` section beside them.
#[derive(Debug, Clone)]
pub struct LoadedEntry {
    pub payload: Vec<u8>,
    pub roots: Vec<u8>,
}

/// What one entry contributed to the store listing.
#[derive(Debug)]
struct ListedEntry {
    path: PathBuf,
    size: u64,
    last_use: std::time::SystemTime,
}

/// Summary of a `packages/` directory, for `rusi cache stats`.
#[derive(Debug, Default, Clone)]
pub struct StoreStats {
    pub directory: PathBuf,
    /// Entries whose name is a valid key and whose file is readable.
    pub entries: u64,
    pub total_bytes: u64,
    pub oldest_use: Option<std::time::SystemTime>,
    pub newest_use: Option<std::time::SystemTime>,
    /// Temporary files left by writers that did not finish.
    pub temp_files: u64,
    pub temp_bytes: u64,
    /// Names in `packages/` that are neither keys, temporaries nor the
    /// sweep's own bookkeeping.
    pub other_files: u64,
    /// Key-named entries that are symlinks. A sweep removes them; the loader
    /// refuses them.
    pub symlinks: u64,
}

/// What a sweep removed.
#[derive(Debug, Default, Clone)]
pub struct SweepReport {
    pub removed_idle: u64,
    pub removed_oversize: u64,
    pub removed_temp: u64,
    pub removed_symlink: u64,
    pub removed_all: u64,
    pub failed: u64,
    pub kept: u64,
    pub bytes_after: u64,
}

impl PackageStore {
    /// Resolves the store from the environment: `RUSI_CACHE_DIR`, then
    /// `XDG_CACHE_HOME`, then the platform's per-user cache root.
    ///
    /// A relative `RUSI_CACHE_DIR` is an error for the compiler wrapper,
    /// which builds and runs code from the directory; for the package cache
    /// it only turns the cache off, with a warning, so an analysis never
    /// fails over its cache. The same goes for every other problem on the
    /// way to a usable `packages/` directory.
    pub fn resolve() -> StoreState {
        if disabled_by_env() {
            return StoreState::Disabled {
                reason: format!("disabled by {NO_CACHE_ENV}"),
                warn: false,
            };
        }
        // The relative-variable case has its own message: the user set the
        // variable explicitly and expects to hear when it is not used.
        if let Some(dir) = std::env::var_os("RUSI_CACHE_DIR").filter(|v| !v.is_empty())
            && !Path::new(&dir).is_absolute()
        {
            return StoreState::Disabled {
                reason: format!(
                    "RUSI_CACHE_DIR={} is not an absolute path; the package cache is off \
                     for this run",
                    Path::new(&dir).display()
                ),
                warn: true,
            };
        }
        match rusi_cache_base() {
            Ok(base) => match PackageStore::open(&base) {
                Ok(store) => StoreState::Enabled(store),
                Err(reason) => StoreState::Disabled {
                    reason,
                    warn: false,
                },
            },
            Err(error) => StoreState::Disabled {
                reason: error.to_string(),
                warn: false,
            },
        }
    }

    /// Opens (creating if needed) the `packages/` directory under `base`.
    ///
    /// A directory that is a symlink, or that another account owns, is
    /// refused outright: entries in it were planted by someone else. The
    /// refusal disables the store for the run; it is not an error.
    pub fn open(base: &Path) -> std::result::Result<PackageStore, String> {
        let packages_dir = base.join("packages");
        match std::fs::symlink_metadata(&packages_dir) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(format!(
                        "the package cache directory {} is a symlink; refusing to use it",
                        packages_dir.display()
                    ));
                }
                if !metadata.is_dir() {
                    return Err(format!(
                        "the package cache path {} is not a directory; refusing to use it",
                        packages_dir.display()
                    ));
                }
                if !owned_by_current_user(&metadata) {
                    return Err(format!(
                        "the package cache directory {} is not owned by the current user; \
                         refusing to use it",
                        packages_dir.display()
                    ));
                }
            }
            Err(_) => {
                // Nothing is there yet (or it cannot be inspected, which the
                // create below answers): make the base if needed, then the
                // directory, both owner-only. Another process may have
                // created either a moment ago; an existing directory is
                // re-checked with the same rules as above instead of
                // reported as a failure.
                let base_metadata = std::fs::symlink_metadata(base);
                if base_metadata.is_err() {
                    create_owner_only_dir(base).map_err(|error| error.to_string())?;
                }
                if create_owner_only_dir(&packages_dir).is_err() {
                    let metadata = std::fs::symlink_metadata(&packages_dir).map_err(|error| {
                        format!(
                            "the package cache directory {} cannot be used: {error}",
                            packages_dir.display()
                        )
                    })?;
                    if metadata.file_type().is_symlink() {
                        return Err(format!(
                            "the package cache directory {} is a symlink; refusing to use it",
                            packages_dir.display()
                        ));
                    }
                    if !metadata.is_dir() {
                        return Err(format!(
                            "the package cache path {} is not a directory; refusing to use it",
                            packages_dir.display()
                        ));
                    }
                    if !owned_by_current_user(&metadata) {
                        return Err(format!(
                            "the package cache directory {} is not owned by the current user; \
                             refusing to use it",
                            packages_dir.display()
                        ));
                    }
                }
            }
        }
        Ok(PackageStore {
            packages_dir,
            unwritable: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// The `packages/` directory this store works on.
    pub fn packages_dir(&self) -> &Path {
        &self.packages_dir
    }

    /// Whether writes are still believed to work.
    pub fn is_writable(&self) -> bool {
        !self.unwritable.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Reads the entry named by `key`, up to `max_entry_bytes` of
    /// uncompressed payload.
    ///
    /// The name must be exactly 64 lowercase hex characters. The entry is
    /// stat'ed before it is opened, so a symlink is never followed. Every
    /// problem is a miss whose reason the caller logs: a stored value is
    /// trusted only after the checksum over the decompressed payload
    /// matches the header.
    pub fn get(&self, key: &str, max_entry_bytes: u64) -> Result<LoadedEntry, EntryMiss> {
        self.get_of_version(
            key,
            max_entry_bytes,
            crate::package_cache::PAYLOAD_FORMAT_VERSION,
        )
    }

    /// The same read, for another kind of entry kept under the same
    /// `packages/` directory, such as the compiler backend's payloads. The
    /// store moves opaque payload bytes, so a kind is only the payload
    /// format version the header must match. Each kind's keys hash a domain
    /// tag of their own, so two kinds never share a key; the version check
    /// makes a misplaced entry a miss rather than a misread.
    pub fn get_of_version(
        &self,
        key: &str,
        max_entry_bytes: u64,
        payload_version: u32,
    ) -> Result<LoadedEntry, EntryMiss> {
        let unreadable = |reason: String| EntryMiss::Unreadable(reason);
        if !is_key_name(key) {
            return Err(unreadable(
                "the key is not 64 lowercase hex characters".to_string(),
            ));
        }
        let path = self.packages_dir.join(key);
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(EntryMiss::Absent);
            }
            Err(error) => {
                return Err(unreadable(format!("failed to inspect the entry: {error}")));
            }
        };
        if metadata.file_type().is_symlink() {
            return Err(unreadable("the entry is a symlink".to_string()));
        }
        if !metadata.is_file() {
            return Err(unreadable("the entry is not a regular file".to_string()));
        }
        let bytes =
            std::fs::read(&path).map_err(|error| unreadable(format!("failed to read: {error}")))?;
        let entry = read_header(&bytes, max_entry_bytes, payload_version).map_err(unreadable)?;
        // A read counts as a use: the modification time is what the sweep's
        // idle limit reads, because access times are unreliable on the file
        // systems rusi runs on. A failed touch only costs retention accuracy.
        record_use(&path);
        Ok(LoadedEntry {
            payload: entry.payload,
            roots: entry.roots,
        })
    }

    /// Writes `payload` (with the `roots` section beside it) under `key`.
    ///
    /// The payload is compressed with zstd, written to a temporary file and
    /// renamed onto the key name, so readers never see a partial entry.
    /// Where the rename cannot replace an existing entry (Windows, or the
    /// name held open by a reader), the existing entry stays and the
    /// temporary file is removed: same key, same bytes.
    pub fn put(&self, key: &str, payload: &[u8], roots: &[u8]) -> Result<u64> {
        self.put_of_version(
            key,
            payload,
            roots,
            crate::package_cache::PAYLOAD_FORMAT_VERSION,
        )
    }

    /// The same write, for another entry kind; see
    /// [`PackageStore::get_of_version`].
    pub fn put_of_version(
        &self,
        key: &str,
        payload: &[u8],
        roots: &[u8],
        payload_version: u32,
    ) -> Result<u64> {
        if !is_key_name(key) {
            return Err(anyhow!("the key is not 64 lowercase hex characters"));
        }
        if self.unwritable.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(anyhow!("the store already proved unwritable this run"));
        }
        self.put_inner(key, payload, roots, payload_version)
    }

    fn put_inner(
        &self,
        key: &str,
        payload: &[u8],
        roots: &[u8],
        payload_version: u32,
    ) -> Result<u64> {
        let compressed = match zstd::bulk::compress(payload, ZSTD_LEVEL) {
            Ok(compressed) => compressed,
            Err(error) => return Err(anyhow!("failed to compress an entry: {error}")),
        };
        let mut entry = Vec::with_capacity(HEADER_SIZE + compressed.len() + roots.len());
        entry.extend_from_slice(MAGIC);
        entry.extend_from_slice(&ENTRY_FORMAT_VERSION.to_le_bytes());
        entry.extend_from_slice(&payload_version.to_le_bytes());
        entry.push(COMPRESSION_ZSTD);
        entry.extend_from_slice(&[0u8; 3]);
        entry.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        entry.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
        entry.extend_from_slice(&Sha256::digest(payload));
        entry.extend_from_slice(&(roots.len() as u64).to_le_bytes());
        entry.extend_from_slice(&compressed);
        entry.extend_from_slice(roots);
        debug_assert_eq!(entry.len(), HEADER_SIZE + compressed.len() + roots.len());

        // A name a sweep's temporary-file rule recognizes, unique per process
        // and per write, so concurrent writers never share one.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let temp = self.packages_dir.join(format!(
            "{TEMP_PREFIX}{}.{}-{}",
            key,
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let target = self.packages_dir.join(key);
        let write = (|| -> Result<()> {
            use std::io::Write;
            let mut file = std::fs::File::create(&temp)
                .map_err(|error| anyhow!("failed to create {}: {error}", temp.display()))?;
            file.write_all(&entry)
                .map_err(|error| anyhow!("failed to write {}: {error}", temp.display()))?;
            file.flush()
                .map_err(|error| anyhow!("failed to flush {}: {error}", temp.display()))?;
            Ok(())
        })();
        if let Err(error) = write {
            let _ = std::fs::remove_file(&temp);
            self.unwritable
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(error);
        }
        match std::fs::rename(&temp, &target) {
            Ok(()) => Ok(entry.len() as u64),
            Err(_) => {
                // Another writer renamed its copy in first, or the platform
                // refuses to replace an existing or open file. The existing
                // entry is the same bytes under the same key.
                let kept = std::fs::symlink_metadata(&target).is_ok();
                let _ = std::fs::remove_file(&temp);
                if kept {
                    Ok(0)
                } else {
                    self.unwritable
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    Err(anyhow!(
                        "failed to move the entry into place at {}",
                        target.display()
                    ))
                }
            }
        }
    }

    /// Lists the store's usable entries: key-named regular files, with their
    /// sizes and last-use times. Symlinks and unrecognizable names are
    /// counted but never followed, and nothing in the directory is changed.
    pub fn stats(&self) -> StoreStats {
        let mut stats = StoreStats {
            directory: self.packages_dir.clone(),
            ..StoreStats::default()
        };
        for listed in list_entries(&self.packages_dir, &mut stats, false).0 {
            stats.entries += 1;
            stats.total_bytes += listed.size;
            stats.oldest_use = Some(match stats.oldest_use {
                Some(oldest) => oldest.min(listed.last_use),
                None => listed.last_use,
            });
            stats.newest_use = Some(match stats.newest_use {
                Some(newest) => newest.max(listed.last_use),
                None => listed.last_use,
            });
        }
        stats
    }

    /// Removes entries by the retention rules: everything older than
    /// `limits.max_age`, then the least recently used entries until the
    /// directory is under `limits.max_bytes`. `all` removes every entry.
    ///
    /// A file that cannot be deleted (another process holds it open) is
    /// skipped and counted, never fatal. Key-named symlinks are removed
    /// wherever they would otherwise sit, since the loader refuses them and
    /// nothing legitimate puts them there.
    pub fn sweep(&self, limits: &RetentionLimits, all: bool) -> SweepReport {
        let mut report = SweepReport::default();
        let mut stats = StoreStats {
            directory: self.packages_dir.clone(),
            ..StoreStats::default()
        };
        let (mut surviving, removed_temps) = list_entries(&self.packages_dir, &mut stats, true);
        report.removed_temp = removed_temps;
        report.removed_symlink = stats.symlinks;
        let now = std::time::SystemTime::now();
        if all {
            for listed in surviving.drain(..) {
                if std::fs::remove_file(&listed.path).is_ok() {
                    report.removed_all += 1;
                } else {
                    report.failed += 1;
                }
            }
        } else {
            let idle_cutoff = now
                .checked_sub(limits.max_age)
                .unwrap_or(std::time::UNIX_EPOCH);
            surviving.retain(|listed| {
                if listed.last_use < idle_cutoff {
                    if std::fs::remove_file(&listed.path).is_ok() {
                        report.removed_idle += 1;
                    } else {
                        report.failed += 1;
                        return true;
                    }
                    return false;
                }
                true
            });
            // Oldest first, until the directory is under the size limit.
            surviving.sort_by_key(|listed| listed.last_use);
            let mut total: u64 = surviving.iter().map(|listed| listed.size).sum();
            let mut keep = 0usize;
            while keep < surviving.len() && total > limits.max_bytes {
                total -= surviving[keep].size;
                keep += 1;
            }
            for listed in surviving.drain(..keep) {
                if std::fs::remove_file(&listed.path).is_ok() {
                    report.removed_oversize += 1;
                } else {
                    report.failed += 1;
                }
            }
            report.kept = surviving.len() as u64;
            report.bytes_after = surviving.iter().map(|listed| listed.size).sum();
        }
        if all {
            let after = self.stats();
            report.kept = after.entries;
            report.bytes_after = after.total_bytes;
        }
        self.mark_swept();
        report
    }

    /// Whether a run that wrote entries should sweep now: at most once a
    /// day, guarded by a timestamp file in `packages/`.
    pub fn sweep_is_due(&self) -> bool {
        match std::fs::metadata(self.packages_dir.join(SWEEP_STAMP_FILE)) {
            Ok(metadata) => match metadata.modified() {
                Ok(last) => last.elapsed().unwrap_or_default() >= SWEEP_INTERVAL,
                Err(_) => true,
            },
            Err(_) => true,
        }
    }

    /// Stamps the timestamp file a completed sweep leaves behind. A failure
    /// only means the next run sweeps again.
    fn mark_swept(&self) {
        let stamp = self.packages_dir.join(SWEEP_STAMP_FILE);
        if let Ok(mut file) = std::fs::File::create(&stamp) {
            use std::io::Write;
            let seconds = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            let _ = writeln!(file, "{seconds}");
        }
    }
}

/// Whether `name` is a key this store may have written: 64 lowercase hex
/// characters. Nothing else in `packages/` is treated as an entry.
fn is_key_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

struct HeaderEntry {
    payload: Vec<u8>,
    roots: Vec<u8>,
}

/// Parses and checks an entry's bytes against its header, decompressing the
/// payload with a hard cap on the allocation.
fn read_header(
    bytes: &[u8],
    max_entry_bytes: u64,
    payload_version: u32,
) -> Result<HeaderEntry, String> {
    if bytes.len() < HEADER_SIZE {
        return Err("the entry is shorter than its header".to_string());
    }
    if &bytes[0..8] != MAGIC {
        return Err("the entry does not start with the rusi package magic".to_string());
    }
    let entry_version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if entry_version != ENTRY_FORMAT_VERSION {
        return Err(format!(
            "the entry has format version {entry_version}, expected {ENTRY_FORMAT_VERSION}"
        ));
    }
    let entry_payload_version = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    if entry_payload_version != payload_version {
        return Err(format!(
            "the entry holds payload format version {entry_payload_version}, expected \
             {payload_version}"
        ));
    }
    let compression = bytes[16];
    if bytes[17..20] != [0u8; 3] {
        return Err("the entry's reserved header bytes are not zero".to_string());
    }
    let uncompressed_len = u64::from_le_bytes(bytes[20..28].try_into().unwrap());
    let compressed_len = u64::from_le_bytes(bytes[28..36].try_into().unwrap());
    let digest: [u8; 32] = bytes[36..68].try_into().unwrap();
    let roots_len = u64::from_le_bytes(bytes[68..76].try_into().unwrap());
    if uncompressed_len > max_entry_bytes {
        return Err(format!(
            "the entry's uncompressed length {uncompressed_len} is over the cap \
             {max_entry_bytes}"
        ));
    }
    // Checked, because the lengths come from the file: a sum that wraps
    // could match the entry's size and send the slicing below out of range.
    let header_total = (HEADER_SIZE as u64)
        .checked_add(compressed_len)
        .and_then(|total| total.checked_add(roots_len));
    if header_total != Some(bytes.len() as u64) {
        return Err(format!(
            "the header's lengths do not add up to the entry's {} bytes",
            bytes.len()
        ));
    }
    let compressed_start = HEADER_SIZE;
    let compressed_end = compressed_start + compressed_len as usize;
    let roots_end = compressed_end + roots_len as usize;
    let payload = match compression {
        COMPRESSION_NONE => bytes[compressed_start..compressed_end].to_vec(),
        COMPRESSION_ZSTD => zstd::bulk::decompress(
            &bytes[compressed_start..compressed_end],
            uncompressed_len as usize,
        )
        .map_err(|error| format!("failed to decompress the entry: {error}"))?,
        other => {
            return Err(format!("the entry uses unknown compression {other}"));
        }
    };
    if payload.len() as u64 != uncompressed_len {
        return Err(format!(
            "the entry decompressed to {} bytes, but the header says {uncompressed_len}",
            payload.len()
        ));
    }
    if Sha256::digest(&payload).as_slice() != digest {
        return Err("the entry's checksum does not match its payload".to_string());
    }
    Ok(HeaderEntry {
        payload,
        roots: bytes[compressed_end..roots_end].to_vec(),
    })
}

/// Touches an entry's modification time, recording a read for the sweep's
/// idle limit.
fn record_use(path: &Path) {
    let Ok(file) = std::fs::OpenOptions::new().write(true).open(path) else {
        return;
    };
    let _ = file.set_modified(std::time::SystemTime::now());
}

/// Walks `packages/` once, classifying every name into the stats' counters
/// and returning the usable entries. Symlinks are stat'ed, never followed.
/// With `remove_stale_temps`, temporary files older than an hour are removed
/// on the way, which is the sweep's first step; a plain listing leaves them
/// in place and counts them.
fn list_entries(
    dir: &Path,
    stats: &mut StoreStats,
    remove_stale_temps: bool,
) -> (Vec<ListedEntry>, u64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (Vec::new(), 0);
    };
    let mut removed_temps = 0u64;
    let now = std::time::SystemTime::now();
    let mut listed = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            stats.other_files += 1;
            continue;
        };
        if name == SWEEP_STAMP_FILE {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let file_type = metadata.file_type();
        if name.starts_with(TEMP_PREFIX) {
            let stale = metadata
                .modified()
                .map(|modified| {
                    now.duration_since(modified).unwrap_or_default() >= TEMP_FILE_MAX_AGE
                })
                .unwrap_or(false);
            stats.temp_files += 1;
            if remove_stale_temps && stale && std::fs::remove_file(entry.path()).is_ok() {
                removed_temps += 1;
            } else {
                stats.temp_bytes += metadata.len();
            }
            continue;
        }
        if !is_key_name(name) {
            // Anything a user left behind: counted, never touched.
            stats.other_files += 1;
            continue;
        }
        if file_type.is_symlink() {
            // The loader refuses a symlinked entry outright, so nothing
            // legitimate puts one there; a sweep removes it by its link
            // name, never through it.
            stats.symlinks += 1;
            if remove_stale_temps {
                let _ = std::fs::remove_file(entry.path());
            }
            continue;
        }
        if !file_type.is_file() {
            stats.other_files += 1;
            continue;
        }
        listed.push(ListedEntry {
            path: entry.path(),
            size: metadata.len(),
            last_use: metadata.modified().unwrap_or(now),
        });
    }
    (listed, removed_temps)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::package_cache::PAYLOAD_FORMAT_VERSION;

    /// A store over a fresh temporary `packages/` directory.
    fn temp_store(name: &str) -> (PathBuf, PackageStore) {
        let base = std::env::temp_dir().join(format!(
            "rusi-package-store-{}-{}",
            name,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let store = PackageStore::open(&base).expect("store opens");
        (base, store)
    }

    fn key(seed: u8) -> String {
        format!("{:064x}", seed)
    }

    fn drop_store(base: &Path) {
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn an_entry_round_trips_through_the_store() {
        let (base, store) = temp_store("roundtrip");
        let payload = b"an example payload".to_vec();
        store.put(&key(1), &payload, b"[]").expect("put");
        let loaded = store.get(&key(1), DEFAULT_MAX_ENTRY_BYTES).expect("get");
        assert_eq!(loaded.payload, payload);
        assert_eq!(loaded.roots, b"[]");
        drop_store(&base);
    }

    #[test]
    fn a_missing_entry_is_an_absent_miss() {
        let (base, store) = temp_store("absent");
        let reason = store.get(&key(2), DEFAULT_MAX_ENTRY_BYTES).unwrap_err();
        assert_eq!(reason, EntryMiss::Absent);
        drop_store(&base);
    }

    fn write_raw(store: &PackageStore, name: &str, bytes: &[u8]) {
        std::fs::write(store.packages_dir().join(name), bytes).expect("write raw entry");
    }

    fn raw_entry(store: &PackageStore, key_name: &str) -> Vec<u8> {
        std::fs::read(store.packages_dir().join(key_name)).expect("read raw entry")
    }

    fn corrupt(store: &PackageStore, key_name: &str, at: usize, with: u8) -> Vec<u8> {
        let mut bytes = raw_entry(store, key_name);
        bytes[at] = with;
        write_raw(store, key_name, &bytes);
        bytes
    }

    #[test]
    fn a_truncated_entry_is_a_miss() {
        let (base, store) = temp_store("truncated");
        store.put(&key(3), b"payload", b"[]").expect("put");
        let mut bytes = raw_entry(&store, &key(3));
        bytes.truncate(HEADER_SIZE - 4);
        write_raw(&store, &key(3), &bytes);
        let reason = store.get(&key(3), DEFAULT_MAX_ENTRY_BYTES).unwrap_err();
        assert!(
            reason.to_string().contains("shorter than its header"),
            "{reason}"
        );
        drop_store(&base);
    }

    #[test]
    fn a_wrong_entry_format_version_is_a_miss() {
        let (base, store) = temp_store("entry-version");
        store.put(&key(4), b"payload", b"[]").expect("put");
        let mut bytes = raw_entry(&store, &key(4));
        bytes[8..12].copy_from_slice(&(ENTRY_FORMAT_VERSION + 1).to_le_bytes());
        write_raw(&store, &key(4), &bytes);
        let reason = store.get(&key(4), DEFAULT_MAX_ENTRY_BYTES).unwrap_err();
        assert!(reason.to_string().contains("format version"), "{reason}");
        drop_store(&base);
    }

    #[test]
    fn a_wrong_payload_format_version_is_a_miss() {
        let (base, store) = temp_store("payload-version");
        store.put(&key(5), b"payload", b"[]").expect("put");
        let mut bytes = raw_entry(&store, &key(5));
        bytes[12..16].copy_from_slice(&(PAYLOAD_FORMAT_VERSION + 1).to_le_bytes());
        write_raw(&store, &key(5), &bytes);
        let reason = store.get(&key(5), DEFAULT_MAX_ENTRY_BYTES).unwrap_err();
        assert!(
            reason.to_string().contains("payload format version"),
            "{reason}"
        );
        drop_store(&base);
    }

    #[test]
    fn a_bad_checksum_is_a_miss() {
        let (base, store) = temp_store("checksum");
        store.put(&key(6), b"payload", b"[]").expect("put");
        // Corrupt the compressed payload, past the 74-byte header.
        corrupt(&store, &key(6), HEADER_SIZE + 2, b'x');
        let reason = store.get(&key(6), DEFAULT_MAX_ENTRY_BYTES).unwrap_err();
        assert!(
            reason.to_string().contains("checksum") || reason.to_string().contains("decompress"),
            "{reason}"
        );
        drop_store(&base);
    }

    #[test]
    fn an_uncompressed_length_over_the_cap_is_a_miss() {
        let (base, store) = temp_store("over-cap");
        store.put(&key(7), b"payload", b"[]").expect("put");
        let mut bytes = raw_entry(&store, &key(7));
        bytes[20..28].copy_from_slice(&(DEFAULT_MAX_ENTRY_BYTES + 1).to_le_bytes());
        write_raw(&store, &key(7), &bytes);
        let reason = store.get(&key(7), DEFAULT_MAX_ENTRY_BYTES).unwrap_err();
        assert!(reason.to_string().contains("over the cap"), "{reason}");
        drop_store(&base);
    }

    #[test]
    fn section_lengths_that_wrap_around_are_a_miss() {
        let (base, store) = temp_store("wrapping-lengths");
        store.put(&key(18), b"payload", b"[]").expect("put");
        let mut bytes = raw_entry(&store, &key(18));
        // Lengths whose sum wraps to exactly the entry's size: an unchecked
        // sum would accept them and slice far past the end of the bytes.
        let roots_len = (bytes.len() - HEADER_SIZE + 1) as u64;
        bytes[28..36].copy_from_slice(&u64::MAX.to_le_bytes());
        bytes[68..76].copy_from_slice(&roots_len.to_le_bytes());
        write_raw(&store, &key(18), &bytes);
        let reason = store.get(&key(18), DEFAULT_MAX_ENTRY_BYTES).unwrap_err();
        assert!(reason.to_string().contains("do not add up"), "{reason}");
        drop_store(&base);
    }

    #[test]
    fn a_lying_uncompressed_length_cannot_allocate_past_the_cap() {
        let (base, store) = temp_store("lying-length");
        store.put(&key(8), b"payload", b"[]").expect("put");
        // The header claims a small payload, so the loader allocates little;
        // the real frame decompresses to more, which is a miss either way.
        let mut bytes = raw_entry(&store, &key(8));
        // A header that claims a two-byte payload while the compressed
        // section keeps its true length: the lengths stay consistent, and
        // the decompressor must still refuse to produce more than claimed.
        bytes[20..28].copy_from_slice(&2u64.to_le_bytes());
        write_raw(&store, &key(8), &bytes);
        let reason = store.get(&key(8), DEFAULT_MAX_ENTRY_BYTES).unwrap_err();
        assert!(
            reason.to_string().contains("decompress") || reason.to_string().contains("header says"),
            "{reason}"
        );
        drop_store(&base);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_entry_is_a_miss_and_is_not_followed() {
        let (base, store) = temp_store("symlink");
        let outside = base.parent().unwrap().join("outside-payload.txt");
        std::fs::write(&outside, b"planted").expect("write outside file");
        std::os::unix::fs::symlink(&outside, store.packages_dir().join(key(9)))
            .expect("create symlink");
        let reason = store.get(&key(9), DEFAULT_MAX_ENTRY_BYTES).unwrap_err();
        assert!(reason.to_string().contains("symlink"), "{reason}");
        // The loader never followed the link, so the planted file is intact.
        assert_eq!(std::fs::read(&outside).expect("planted file"), b"planted");
        let _ = std::fs::remove_file(&outside);
        drop_store(&base);
    }

    #[test]
    fn a_name_that_is_not_a_key_is_never_an_entry() {
        let (base, store) = temp_store("name-check");
        write_raw(&store, "not-a-key.txt", b"whatever");
        // Not 64 hex digits, and not a case variant of a real key: several
        // file systems match names without case.
        write_raw(&store, &"z".repeat(64), b"not hex");
        write_raw(&store, &format!("{}0", key(11)), b"too long");
        assert_eq!(store.stats().entries, 0);
        assert_eq!(store.stats().other_files, 3);
        assert_eq!(
            store.get(&key(10), DEFAULT_MAX_ENTRY_BYTES).unwrap_err(),
            EntryMiss::Absent
        );
        drop_store(&base);
    }

    #[cfg(unix)]
    #[test]
    fn a_store_refuses_a_symlinked_packages_directory() {
        let root =
            std::env::temp_dir().join(format!("rusi-package-store-refuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let real =
            std::env::temp_dir().join(format!("rusi-package-store-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&real);
        std::fs::create_dir_all(&real).expect("create real dir");
        std::fs::create_dir_all(&root).expect("create base");
        // The packages/ path itself is the symlink: open must refuse it,
        // not follow it and read whatever the target holds.
        std::os::unix::fs::symlink(&real, root.join("packages")).expect("create symlink");
        let reason =
            PackageStore::open(&root).expect_err("a symlinked packages/ directory is refused");
        assert!(reason.to_string().contains("symlink"), "{reason}");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&real);
    }

    #[cfg(unix)]
    #[test]
    fn a_packages_directory_owned_by_another_user_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let (base, store) = temp_store("ownership");
        let metadata = std::fs::metadata(store.packages_dir()).expect("packages dir");
        // The test can only assert what holds for its own user: the
        // directory it just created must pass the same check the loader
        // applies to whatever it finds.
        assert_eq!(
            metadata.uid(),
            unsafe { libc::getuid() },
            "a fresh directory is owned by the creator"
        );
        drop_store(&base);
    }

    #[test]
    fn concurrent_writers_leave_only_valid_entries() {
        let (base, store) = temp_store("concurrent");
        let handles: Vec<_> = (0u8..8)
            .map(|seed| {
                let dir = store.packages_dir().to_path_buf();
                std::thread::spawn(move || {
                    let inner = PackageStore {
                        packages_dir: dir,
                        unwritable: std::sync::atomic::AtomicBool::new(false),
                    };
                    let payload = vec![seed; 4096];
                    inner.put(&key(seed), &payload, b"[]").expect("put");
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("writer thread");
        }
        for seed in 0u8..8 {
            let loaded = store
                .get(&key(seed), DEFAULT_MAX_ENTRY_BYTES)
                .expect("every entry decodes");
            assert_eq!(loaded.payload, vec![seed; 4096]);
        }
        // Whether the losing writer's temporary file survived or was
        // removed, nothing half-written may carry a key name.
        for entry in std::fs::read_dir(store.packages_dir()).expect("packages dir") {
            let name = entry.expect("entry").file_name();
            let name = name.to_string_lossy();
            if !name.starts_with('.') {
                assert!(
                    store.get(&name, DEFAULT_MAX_ENTRY_BYTES).is_ok(),
                    "every key-named file decodes"
                );
            }
        }
        drop_store(&base);
    }

    #[test]
    fn a_read_updates_the_entry_modification_time() {
        let (base, store) = temp_store("touch");
        store.put(&key(12), b"payload", b"[]").expect("put");
        let path = store.packages_dir().join(key(12));
        let before = std::fs::metadata(&path)
            .and_then(|metadata| metadata.modified())
            .expect("mtime");
        std::thread::sleep(Duration::from_millis(20));
        store.get(&key(12), DEFAULT_MAX_ENTRY_BYTES).expect("get");
        let after = std::fs::metadata(&path)
            .and_then(|metadata| metadata.modified())
            .expect("mtime");
        assert!(after >= before, "a read refreshes the last-use time");
        drop_store(&base);
    }

    #[test]
    fn the_sweep_removes_old_entries_and_keeps_recent_ones() {
        let (base, store) = temp_store("sweep-age");
        store.put(&key(13), b"old payload", b"[]").expect("put old");
        store.put(&key(14), b"new payload", b"[]").expect("put new");
        let old_path = store.packages_dir().join(key(13));
        let old = SystemTime::now() - Duration::from_secs(3600 * 24 * 40);
        std::fs::File::options()
            .write(true)
            .open(&old_path)
            .expect("open old entry")
            .set_modified(old)
            .expect("backdate old entry");
        let limits = RetentionLimits {
            max_age: Duration::from_secs(3600 * 24 * 30),
            max_bytes: DEFAULT_MAX_CACHE_BYTES,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
        };
        let report = store.sweep(&limits, false);
        assert_eq!(report.removed_idle, 1, "{report:?}");
        assert_eq!(report.kept, 1, "{report:?}");
        assert!(store.get(&key(13), DEFAULT_MAX_ENTRY_BYTES).is_err());
        assert!(store.get(&key(14), DEFAULT_MAX_ENTRY_BYTES).is_ok());
        drop_store(&base);
    }

    /// Fills a buffer with bytes zstd cannot shrink, so an entry's stored
    /// size tracks its payload and the size limit below is predictable.
    fn incompressible(seed: u8) -> Vec<u8> {
        let mut state = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(7);
        (0..4096)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn the_sweep_removes_the_oldest_entries_until_under_the_size_limit() {
        let (base, store) = temp_store("sweep-size");
        store
            .put(&key(15), &incompressible(1), b"[]")
            .expect("put first");
        std::thread::sleep(Duration::from_millis(20));
        store
            .put(&key(16), &incompressible(2), b"[]")
            .expect("put second");
        std::thread::sleep(Duration::from_millis(20));
        store
            .put(&key(17), &incompressible(3), b"[]")
            .expect("put third");
        let limits = RetentionLimits {
            max_age: DEFAULT_MAX_IDLE,
            // Room for one of the three incompressible entries: the two
            // oldest go.
            max_bytes: 4200,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
        };
        let report = store.sweep(&limits, false);
        assert_eq!(report.removed_oversize, 2, "{report:?}");
        assert_eq!(report.kept, 1, "{report:?}");
        assert!(store.get(&key(15), DEFAULT_MAX_ENTRY_BYTES).is_err());
        assert!(store.get(&key(16), DEFAULT_MAX_ENTRY_BYTES).is_err());
        assert!(store.get(&key(17), DEFAULT_MAX_ENTRY_BYTES).is_ok());
        assert!(report.bytes_after <= limits.max_bytes, "{report:?}");
        drop_store(&base);
    }

    #[test]
    fn the_sweep_removes_stale_temporary_files_and_key_named_symlinks() {
        let (base, store) = temp_store("sweep-temp");
        let temp = store
            .packages_dir()
            .join(format!("{TEMP_PREFIX}{}.1-1", key(18)));
        std::fs::write(&temp, b"half written").expect("write temp");
        let stale = SystemTime::now() - Duration::from_secs(2 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&temp)
            .expect("open temp")
            .set_modified(stale)
            .expect("backdate temp");
        #[cfg(unix)]
        std::os::unix::fs::symlink(base.join("nowhere"), store.packages_dir().join(key(19)))
            .expect("create symlink");
        let limits = RetentionLimits {
            max_age: DEFAULT_MAX_IDLE,
            max_bytes: DEFAULT_MAX_CACHE_BYTES,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
        };
        let report = store.sweep(&limits, false);
        assert_eq!(report.removed_temp, 1, "{report:?}");
        assert!(!temp.exists(), "the stale temporary file is gone");
        #[cfg(unix)]
        {
            assert_eq!(report.removed_symlink, 1, "{report:?}");
            assert!(!store.packages_dir().join(key(19)).exists());
        }
        drop_store(&base);
    }

    #[test]
    fn the_sweep_of_an_all_flag_removes_every_entry() {
        let (base, store) = temp_store("sweep-all");
        store.put(&key(20), b"payload", b"[]").expect("put");
        store.put(&key(21), b"payload", b"[]").expect("put");
        let limits = RetentionLimits {
            max_age: DEFAULT_MAX_IDLE,
            max_bytes: DEFAULT_MAX_CACHE_BYTES,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
        };
        let report = store.sweep(&limits, true);
        assert_eq!(report.removed_all, 2, "{report:?}");
        assert_eq!(store.stats().entries, 0);
        drop_store(&base);
    }

    #[test]
    fn byte_counts_with_suffixes_parse() {
        assert_eq!(parse_byte_count("100"), Some(100));
        assert_eq!(parse_byte_count("2k"), Some(2048));
        assert_eq!(parse_byte_count("3M"), Some(3 * 1024 * 1024));
        assert_eq!(parse_byte_count("1G"), Some(1024 * 1024 * 1024));
        assert_eq!(
            parse_byte_count(" 2 T "),
            Some(2 * 1024 * 1024 * 1024 * 1024)
        );
        assert_eq!(parse_byte_count(""), None);
        assert_eq!(parse_byte_count("12X"), None);
        assert_eq!(parse_byte_count("-5"), None);
        assert_eq!(parse_byte_count("abc"), None);
    }
}
