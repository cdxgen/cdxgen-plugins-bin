//! Hidden incremental file-unit cache used by the reuse spike.
//!
//! A unit is one workspace file's item-level `AnalyzedFile` before import
//! resolution, keyed by its content hash, cfg facts, the macro scope table's
//! input digest, the report path and rusi version. The cache is enabled
//! only when `RUSI_INCREMENTAL_FILE_CACHE=1` is set and the normal cache
//! switches are on.

use std::path::PathBuf;

use sha2::{Digest, Sha256};

use crate::AnalyzedFile;
use crate::cache_dir::{
    ensure_owner_only_cache_dir, replace_cache_file, rusi_cache_base, temporary_path,
};

pub(crate) fn enabled() -> bool {
    std::env::var("RUSI_INCREMENTAL_FILE_CACHE")
        .ok()
        .is_some_and(|value| matches!(value.trim(), "1" | "true"))
}

pub(crate) struct FileUnitCache {
    dir: Option<PathBuf>,
}

impl FileUnitCache {
    pub(crate) fn open() -> Self {
        let dir = (|| -> Option<PathBuf> {
            let base = rusi_cache_base().ok()?;
            ensure_owner_only_cache_dir(&base).ok()?;
            let dir = base.join("file-units");
            ensure_owner_only_cache_dir(&dir).ok()?;
            Some(dir)
        })();
        Self { dir }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn key(
        &self,
        report_path: &str,
        content_hash: &str,
        cfg_facts: &str,
        test_enabled: bool,
        macro_fingerprint: &str,
        api_facts_enabled: bool,
        package_identity: &str,
        crate_path: &str,
        module_path: &str,
        memory_api_fingerprint: &str,
        collect_bodies: bool,
        record_id_components: bool,
        expansion_scope: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        for part in [
            "rusi-file-unit-v2",
            env!("CARGO_PKG_VERSION"),
            report_path,
            content_hash,
            cfg_facts,
            if test_enabled { "1" } else { "0" },
            macro_fingerprint,
            if api_facts_enabled { "1" } else { "0" },
            package_identity,
            crate_path,
            module_path,
            memory_api_fingerprint,
            if collect_bodies { "1" } else { "0" },
            if record_id_components { "1" } else { "0" },
            expansion_scope,
        ] {
            hasher.update(part.as_bytes());
            hasher.update([0]);
        }
        hex(&hasher.finalize())
    }

    pub(crate) fn get(&self, key: &str) -> Option<AnalyzedFile> {
        let dir = self.dir.as_ref()?;
        let path = dir.join(key);
        let metadata = std::fs::symlink_metadata(&path).ok()?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > 512 * 1024 * 1024 + 48
        {
            return None;
        }
        let bytes = std::fs::read(&path).ok()?;
        if !bytes.starts_with(b"RUSIFU2") || bytes.len() < 48 {
            return None;
        }
        let compressed_len =
            usize::try_from(u64::from_le_bytes(bytes[8..16].try_into().ok()?)).ok()?;
        if bytes.len() != 48usize.checked_add(compressed_len)? {
            return None;
        }
        let digest = Sha256::digest(&bytes[48..]);
        if digest.as_slice() != &bytes[16..48] {
            return None;
        }
        let payload = zstd::bulk::decompress(&bytes[48..], 512 * 1024 * 1024).ok()?;
        crate::package_cache::decode_analyzed_file(&payload).ok()
    }

    pub(crate) fn put(&self, key: &str, file: &AnalyzedFile) {
        let Some(dir) = self.dir.as_ref() else {
            return;
        };
        let Ok(payload) = crate::package_cache::encode_analyzed_file(file) else {
            return;
        };
        let compressed = match zstd::bulk::compress(&payload, 1) {
            Ok(compressed) => compressed,
            Err(_) => return,
        };
        let mut entry = Vec::with_capacity(48 + compressed.len());
        entry.extend_from_slice(b"RUSIFU2");
        entry.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
        // The checksum protects the compressed bytes below.
        entry.extend_from_slice(&Sha256::digest(&compressed));
        entry.extend_from_slice(&compressed);
        let temp = temporary_path(dir, ".tmp-");
        let target = dir.join(key);
        let write = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut out = options.open(&temp)?;
            out.write_all(&entry)?;
            out.flush()?;
            replace_cache_file(&temp, &target)
        })();
        if write.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
    }
}

fn hex(digest: &[u8]) -> String {
    let mut text = String::with_capacity(digest.len() * 2);
    for byte in digest {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

pub(crate) fn content_hash(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}
