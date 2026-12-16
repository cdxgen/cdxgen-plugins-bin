//! The dependency package cache against the real `--deps` path.
//!
//! Every test here runs `analyze` on a small workspace with a path
//! dependency, with `RUSI_CACHE_DIR` pointed at a temporary directory, and
//! compares the report byte for byte with a `--no-cache` run of the same
//! tree. A cache that changes one byte of a report is wrong, whatever the
//! provocation: a truncated entry, a bad checksum, a symlink, a read-only
//! directory.
//!
//! The tests read and clear environment variables, which is process-global,
//! so they run one at a time behind a lock.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use rusi_core::{AnalyzeOptionsInput, analyze, package_store};

fn guard() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One workspace under `root`: an `app` member that depends on two path
/// packages, one of which exports a macro the app expands, and a second
/// dependency chain `mid` over `leaf`, so a change to `leaf` must miss both.
fn write_workspace(root: &Path) {
    // The app is its own workspace; the dependencies are sibling packages
    // that opt out with an empty `[workspace]` table each, so they stay
    // resolved dependencies (the tier the cache stores) rather than
    // workspace members.
    fs::create_dir_all(root.join("app/src")).unwrap();
    fs::write(
        root.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n\n\
         [dependencies]\ndep-lib = { path = \"../dep-lib\" }\nmid-lib = { path = \"../mid-lib\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("app/src/lib.rs"),
        "dep_lib::dep_macro!();\npub fn run() -> u32 { dep_lib::plain() + mid_lib::value() }\n",
    )
    .unwrap();

    fs::create_dir_all(root.join("dep-lib/src")).unwrap();
    fs::write(
        root.join("dep-lib/Cargo.toml"),
        "[package]\nname = \"dep-lib\"\nversion = \"1.2.3\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .unwrap();
    fs::write(
        root.join("dep-lib/src/lib.rs"),
        "#[macro_export]\nmacro_rules! dep_macro {\n    () => { pub fn from_macro() {} };\n}\n\
         pub fn plain() -> u32 { 7 }\n",
    )
    .unwrap();

    fs::create_dir_all(root.join("mid-lib/src")).unwrap();
    fs::write(
        root.join("mid-lib/Cargo.toml"),
        "[package]\nname = \"mid-lib\"\nversion = \"0.4.0\"\nedition = \"2021\"\n\n[workspace]\n\n\
         [dependencies]\nleaf-lib = { path = \"../leaf-lib\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("mid-lib/src/lib.rs"),
        "pub fn value() -> u32 { leaf_lib::leaf() + 1 }\n",
    )
    .unwrap();

    fs::create_dir_all(root.join("leaf-lib/src")).unwrap();
    fs::write(
        root.join("leaf-lib/Cargo.toml"),
        "[package]\nname = \"leaf-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .unwrap();
    fs::write(
        root.join("leaf-lib/src/lib.rs"),
        "pub fn leaf() -> u32 { 3 }\n",
    )
    .unwrap();
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rusi-package-cache-run-{}-{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn options(dir: &Path, deps: bool, no_cache: bool) -> AnalyzeOptionsInput {
    AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: dir.to_path_buf(),
        backend: "stable".to_string(),
        analysis_scope: rusi_core::AnalysisScope::Default,
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        custom_data_flow_patterns: None,
        include_tests: false,
        debug: false,
        max_call_candidates: rusi_core::DEFAULT_MAX_CALL_CANDIDATES,
        max_dep_call_candidates: rusi_core::DEFAULT_MAX_DEP_CALL_CANDIDATES,
        include_dependencies: deps,
        no_cache,
        all_platforms: false,
    }
}

fn report_of(ws: &Path, no_cache: bool) -> String {
    let report = analyze(options(&ws.join("app"), true, no_cache)).expect("analysis succeeds");
    serde_json::to_string(&report).expect("report serializes")
}

fn entry_names(cache: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(cache.join("packages")).expect("packages dir exists") {
        let name = entry.expect("entry").file_name();
        let name = name.to_string_lossy().into_owned();
        let hex_ok = name.len() == 64
            && name
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if hex_ok {
            names.push(name);
        }
    }
    names.sort();
    names
}

/// Sets `RUSI_CACHE_DIR` for the duration of `work` and restores it after.
fn with_cache_dir<T>(cache: &Path, work: impl FnOnce() -> T) -> T {
    let previous = std::env::var("RUSI_CACHE_DIR").ok();
    unsafe {
        std::env::set_var("RUSI_CACHE_DIR", cache);
    }
    let result = work();
    match previous {
        Some(previous) => unsafe {
            std::env::set_var("RUSI_CACHE_DIR", previous);
        },
        None => unsafe {
            std::env::remove_var("RUSI_CACHE_DIR");
        },
    }
    result
}

/// Runs cold (populating the store), then warm, and requires both reports
/// to equal the `--no-cache` report byte for byte.
#[test]
fn cold_then_warm_matches_no_cache_byte_for_byte() {
    let _guard = guard();
    let ws = temp_dir("cold-warm");
    let cache = temp_dir("cold-warm-cache");
    write_workspace(&ws);
    with_cache_dir(&cache, || {
        let cold = report_of(&ws, false);
        // Every dependency stored: one entry per package.
        assert_eq!(entry_names(&cache).len(), 3, "one entry per dependency");
        let warm = report_of(&ws, false);
        let plain = report_of(&ws, true);
        assert_eq!(cold, warm, "the warm report equals the cold report");
        assert_eq!(cold, plain, "the cached report equals the no-cache report");
    });
    fs::remove_dir_all(&ws).unwrap();
    fs::remove_dir_all(&cache).unwrap();
}

/// Patches a stored entry and requires the next run to miss it and still
/// produce the `--no-cache` report. `patch` receives the entry bytes.
fn run_corrupted_entry(name: &str, patch: impl FnOnce(&Path)) {
    let _guard = guard();
    let ws = temp_dir(name);
    let cache = temp_dir(format!("{name}-cache").as_str());
    write_workspace(&ws);
    with_cache_dir(&cache, || {
        let plain = report_of(&ws, true);
        report_of(&ws, false);
        let entries = entry_names(&cache);
        assert!(!entries.is_empty(), "the cold run stored entries");
        patch(&cache.join("packages").join(&entries[0]));
        let warm = report_of(&ws, false);
        assert_eq!(warm, plain, "a corrupted entry is a miss, not a change");
    });
    fs::remove_dir_all(&ws).unwrap();
    fs::remove_dir_all(&cache).unwrap();
}

#[test]
fn a_truncated_entry_is_a_miss() {
    run_corrupted_entry("truncated", |entry| {
        let mut bytes = fs::read(entry).unwrap();
        bytes.truncate(bytes.len() / 3);
        fs::write(entry, bytes).unwrap();
    });
}

/// The header layout, pinned by `package_store`: the entry format version
/// occupies bytes 8 to 12, the payload format version 12 to 16, the
/// uncompressed length 20 to 28. A test that moves these bytes pins the
/// layout itself as well as the loader's rejection of each corruption.
#[test]
fn a_wrong_entry_format_version_is_a_miss() {
    run_corrupted_entry("entry-version", |entry| {
        let mut bytes = fs::read(entry).unwrap();
        bytes[8..12].copy_from_slice(&999u32.to_le_bytes());
        fs::write(entry, bytes).unwrap();
    });
}

#[test]
fn a_wrong_payload_format_version_is_a_miss() {
    run_corrupted_entry("payload-version", |entry| {
        let mut bytes = fs::read(entry).unwrap();
        bytes[12..16].copy_from_slice(&999u32.to_le_bytes());
        fs::write(entry, bytes).unwrap();
    });
}

/// Decompresses the entry's payload, flips a byte of it, compresses again,
/// and writes the result with the original checksum left standing, so the
/// loader fails the checksum comparison itself.
#[test]
fn a_bad_checksum_is_a_miss() {
    run_corrupted_entry("checksum", |entry| {
        let bytes = fs::read(entry).unwrap();
        let compressed_len = u64::from_le_bytes(bytes[28..36].try_into().unwrap()) as usize;
        let compressed = 76..76 + compressed_len;
        let roots_len = u64::from_le_bytes(bytes[68..76].try_into().unwrap()) as usize;
        let payload = zstd::bulk::decompress(&bytes[compressed.clone()], 64 * 1024 * 1024)
            .expect("the stored payload decompresses");
        let mut tampered = payload.clone();
        let middle = payload.len() / 2;
        tampered[middle] ^= 0xff;
        let recompressed =
            zstd::bulk::compress(&tampered, 3).expect("the tampered payload compresses");
        let mut rewritten = Vec::with_capacity(76 + recompressed.len() + roots_len);
        rewritten.extend_from_slice(&bytes[..20]);
        rewritten.extend_from_slice(&(tampered.len() as u64).to_le_bytes());
        rewritten.extend_from_slice(&(recompressed.len() as u64).to_le_bytes());
        rewritten.extend_from_slice(&bytes[36..68]); // the stale checksum
        rewritten.extend_from_slice(&bytes[68..76]); // the roots length
        rewritten.extend_from_slice(&recompressed);
        rewritten.extend_from_slice(&bytes[76 + compressed_len..]);
        fs::write(entry, rewritten).unwrap();
    });
}

#[test]
fn an_uncompressed_length_over_the_cap_is_a_miss() {
    run_corrupted_entry("over-cap", |entry| {
        let mut bytes = fs::read(entry).unwrap();
        bytes[20..28].copy_from_slice(&((1u64) << 60).to_le_bytes());
        fs::write(entry, bytes).unwrap();
    });
}

#[cfg(unix)]
#[test]
fn a_symlinked_entry_is_a_miss() {
    run_corrupted_entry("symlink", |entry| {
        let target = entry.with_extension("planted");
        fs::write(&target, b"not an entry").unwrap();
        fs::remove_file(entry).unwrap();
        std::os::unix::fs::symlink(&target, entry).expect("create the symlink");
    });
}

/// A file in `packages/` whose name is not a key: never looked up, never
/// counted as an entry, and no obstacle to a correct run.
#[test]
fn a_foreign_name_in_the_store_is_ignored() {
    let _guard = guard();
    let ws = temp_dir("foreign-name");
    let cache = temp_dir("foreign-name-cache");
    write_workspace(&ws);
    with_cache_dir(&cache, || {
        let plain = report_of(&ws, true);
        report_of(&ws, false);
        assert_eq!(entry_names(&cache).len(), 3);
        fs::write(cache.join("packages").join("not-a-key.txt"), b"stray").unwrap();
        fs::write(cache.join("packages").join("z".repeat(64)), b"not hex").unwrap();
        let warm = report_of(&ws, false);
        assert_eq!(warm, plain);
        assert_eq!(entry_names(&cache).len(), 3, "only keys count as entries");
    });
    fs::remove_dir_all(&ws).unwrap();
    fs::remove_dir_all(&cache).unwrap();
}

/// A read-only `packages/` directory: hits are still read, nothing is
/// written, and the report is the `--no-cache` report. Skipped when the
/// test runs as root, where no directory is read-only.
#[cfg(unix)]
#[test]
fn a_read_only_cache_directory_writes_nothing() {
    let _guard = guard();
    if unsafe { libc::geteuid() } == 0 {
        println!("skipped: the test runs as root, where no directory is read-only");
        return;
    }
    let ws = temp_dir("read-only");
    let cache = temp_dir("read-only-cache");
    write_workspace(&ws);
    with_cache_dir(&cache, || {
        report_of(&ws, false);
        let before = entry_names(&cache);
        assert_eq!(before.len(), 3);

        // Drop the write bit, add a fourth dependency so the warm run has
        // something it would like to store, and require the run to complete
        // with the report a run without the cache produces.
        let packages = cache.join("packages");
        let mut permissions = fs::metadata(&packages).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(0o500);
        fs::set_permissions(&packages, permissions.clone()).unwrap();

        fs::create_dir_all(ws.join("extra-lib/src")).unwrap();
        fs::write(
            ws.join("extra-lib/Cargo.toml"),
            "[package]\nname = \"extra-lib\"\nversion = \"0.2.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("extra-lib/src/lib.rs"),
            "pub fn extra() -> u32 { 11 }\n",
        )
        .unwrap();
        let manifest = ws.join("app/Cargo.toml");
        let text = fs::read_to_string(&manifest).unwrap();
        fs::write(
            &manifest,
            format!("{text}extra-lib = {{ path = \"../extra-lib\" }}\n"),
        )
        .unwrap();
        let source = ws.join("app/src/lib.rs");
        let text = fs::read_to_string(&source).unwrap();
        fs::write(
            &source,
            format!("{text}pub fn also() -> u32 {{ extra_lib::extra() }}\n"),
        )
        .unwrap();

        let plain = report_of(&ws, true);
        let warm = report_of(&ws, false);

        permissions.set_mode(0o700);
        fs::set_permissions(&packages, permissions).unwrap();
        assert_eq!(warm, plain, "the run completes with the right report");
        assert_eq!(before, entry_names(&cache), "nothing is written");
    });
    fs::remove_dir_all(&ws).unwrap();
    fs::remove_dir_all(&cache).unwrap();
}

/// Two versions of one crate share a crate name but are two packages; each
/// is stored under its own key, and a warm run loads both.
#[test]
fn two_versions_of_one_crate_are_each_stored() {
    let _guard = guard();
    let ws = temp_dir("twins");
    let cache = temp_dir("twins-cache");
    write_workspace(&ws);
    for (dir, version, value) in [("twin-1", "1.0.0", 1), ("twin-2", "2.0.0", 2)] {
        fs::create_dir_all(ws.join(dir).join("src")).unwrap();
        fs::write(
            ws.join(dir).join("Cargo.toml"),
            format!(
                "[package]\nname = \"twin\"\nversion = \"{version}\"\nedition = \"2021\"\n\n\
                 [workspace]\n"
            ),
        )
        .unwrap();
        fs::write(
            ws.join(dir).join("src/lib.rs"),
            format!("pub fn twin() -> u32 {{ {value} }}\n"),
        )
        .unwrap();
    }
    let manifest = ws.join("app/Cargo.toml");
    let text = fs::read_to_string(&manifest).unwrap();
    fs::write(
        &manifest,
        format!(
            "{text}twin_one = {{ path = \"../twin-1\", package = \"twin\" }}\n\
             twin_two = {{ path = \"../twin-2\", package = \"twin\" }}\n"
        ),
    )
    .unwrap();
    with_cache_dir(&cache, || {
        let cold = report_of(&ws, false);
        assert_eq!(
            entry_names(&cache).len(),
            5,
            "both versions of the crate are stored beside the other three"
        );
        let warm = report_of(&ws, false);
        let plain = report_of(&ws, true);
        assert_eq!(cold, plain);
        assert_eq!(warm, plain);
    });
    fs::remove_dir_all(&ws).unwrap();
    fs::remove_dir_all(&cache).unwrap();
}

/// A dependency file the run cannot read gives that package no key: it is
/// analyzed from source and not stored, the packages that do not reach it
/// are stored as usual, and the run does not fail.
#[cfg(unix)]
#[test]
fn an_unreadable_dependency_file_only_keeps_its_package_out() {
    let _guard = guard();
    if unsafe { libc::geteuid() } == 0 {
        println!("skipped: the test runs as root, which can read any file");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let ws = temp_dir("unreadable");
    let cache = temp_dir("unreadable-cache");
    write_workspace(&ws);
    let data = ws.join("dep-lib/data.bin");
    fs::write(&data, b"opaque").unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o000)).unwrap();
    with_cache_dir(&cache, || {
        let cached = report_of(&ws, false);
        let plain = report_of(&ws, true);
        assert_eq!(cached, plain);
        assert_eq!(
            entry_names(&cache).len(),
            2,
            "mid-lib and leaf-lib are stored, dep-lib is not"
        );
    });
    fs::set_permissions(&data, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_dir_all(&ws).unwrap();
    fs::remove_dir_all(&cache).unwrap();
}

/// A changed dependency source moves its own key and the keys of the
/// packages above it; the others keep hitting. The reports stay identical
/// to a run without the cache.
#[test]
fn a_changed_dependency_misses_itself_and_the_packages_above_it() {
    let _guard = guard();
    let ws = temp_dir("changed-dep");
    let cache = temp_dir("changed-dep-cache");
    write_workspace(&ws);
    with_cache_dir(&cache, || {
        report_of(&ws, false);
        assert_eq!(entry_names(&cache).len(), 3);

        fs::write(
            ws.join("leaf-lib/src/lib.rs"),
            "pub fn leaf() -> u32 { 4 }\n",
        )
        .unwrap();
        let warm = report_of(&ws, false);

        // leaf-lib moved, mid-lib moved with it (its key is a Merkle step
        // over leaf-lib's), dep-lib did not: its entry is still read.
        let plain = report_of(&ws, true);
        assert_eq!(warm, plain);
        // The old entries for leaf-lib and mid-lib stay under their previous
        // keys until a sweep removes them.
        assert_eq!(
            entry_names(&cache).len(),
            5,
            "leaf-lib and mid-lib stored again"
        );
    });
    fs::remove_dir_all(&ws).unwrap();
    fs::remove_dir_all(&cache).unwrap();
}

/// The dependency moves to another directory: the key is location
/// independent, the stored paths are rebased, and the warm report in the
/// new location equals a cold run there.
#[test]
fn a_moved_dependency_reports_the_new_location() {
    let _guard = guard();
    let ws = temp_dir("moved-dep");
    let cache = temp_dir("moved-dep-cache");
    write_workspace(&ws);
    let moved = temp_dir("moved-dep-new-location");
    with_cache_dir(&cache, || {
        report_of(&ws, false);
        assert_eq!(entry_names(&cache).len(), 3);
        // Copy the workspace elsewhere and drop the originals, so every
        // path the warm run could name is the new one.
        copy_dir(&ws, &moved);
        let warm = report_of(&moved, false);
        let plain = report_of(&moved, true);
        assert_eq!(
            warm, plain,
            "the warm report in the new location equals the cold one"
        );
        assert!(
            !warm.contains(ws.to_string_lossy().as_ref()),
            "no path of the old location reaches the report"
        );
    });
    fs::remove_dir_all(&ws).unwrap();
    fs::remove_dir_all(&cache).unwrap();
    fs::remove_dir_all(&moved).unwrap();
}

/// `--no-cache` and `RUSI_NO_CACHE`: the run neither reads nor writes the
/// store; nothing appears under the cache directory at all.
#[test]
fn the_switches_leave_the_cache_directory_untouched() {
    let _guard = guard();
    let ws = temp_dir("switches");
    let cache = temp_dir("switches-cache");
    write_workspace(&ws);
    with_cache_dir(&cache, || {
        report_of(&ws, true); // --no-cache
        assert!(
            !cache.join("packages").exists(),
            "--no-cache creates nothing under the cache directory"
        );
        unsafe {
            std::env::set_var("RUSI_NO_CACHE", "1");
        }
        report_of(&ws, false);
        unsafe {
            std::env::set_var("RUSI_NO_CACHE", "yes");
        }
        report_of(&ws, false);
        unsafe {
            std::env::remove_var("RUSI_NO_CACHE");
        }
        assert!(
            !cache.join("packages").exists(),
            "RUSI_NO_CACHE creates nothing under the cache directory"
        );
    });
    fs::remove_dir_all(&ws).unwrap();
    fs::remove_dir_all(&cache).unwrap();
}

/// A relative `RUSI_CACHE_DIR` turns the cache off with a warning instead
/// of failing the run, the way it does for the compiler wrapper.
#[test]
fn a_relative_cache_directory_disables_the_cache() {
    let _guard = guard();
    let ws = temp_dir("relative-dir");
    write_workspace(&ws);
    let previous = std::env::var("RUSI_CACHE_DIR").ok();
    unsafe {
        std::env::set_var("RUSI_CACHE_DIR", "relative/cache");
    }
    let report = analyze(options(&ws.join("app"), true, false));
    match previous {
        Some(value) => unsafe {
            std::env::set_var("RUSI_CACHE_DIR", value);
        },
        None => unsafe {
            std::env::remove_var("RUSI_CACHE_DIR");
        },
    }
    let report = report.expect("the run completes");
    let plain = analyze(options(&ws.join("app"), true, true)).expect("the no-cache run completes");
    assert_eq!(
        serde_json::to_string(&report).unwrap(),
        serde_json::to_string(&plain).unwrap()
    );
    fs::remove_dir_all(&ws).unwrap();
}

/// The store's limits come from the environment: a tiny
/// `RUSI_CACHE_MAX_SIZE` makes the end-of-run sweep evict everything, and
/// the next run still reports correctly from source.
#[test]
fn the_retention_limits_remove_what_the_environment_says() {
    let _guard = guard();
    let ws = temp_dir("limits");
    let cache = temp_dir("limits-cache");
    write_workspace(&ws);
    unsafe {
        std::env::set_var("RUSI_CACHE_MAX_SIZE", "1");
    }
    with_cache_dir(&cache, || {
        report_of(&ws, false);
        assert_eq!(
            entry_names(&cache).len(),
            0,
            "the sweep removed every entry over the size limit"
        );
        let warm = report_of(&ws, false);
        let plain = report_of(&ws, true);
        assert_eq!(warm, plain);
    });
    unsafe {
        std::env::remove_var("RUSI_CACHE_MAX_SIZE");
    }
    fs::remove_dir_all(&ws).unwrap();
    fs::remove_dir_all(&cache).unwrap();
}

/// The store API answers for a directory that does not exist, and the
/// loader treats every unreadable entry as a miss rather than a failure.
#[test]
fn a_missing_cache_directory_reports_an_empty_store() {
    let _guard = guard();
    let cache = temp_dir("missing-cache");
    let _ = fs::remove_dir_all(&cache);
    let store = with_cache_dir(&cache, || match package_store::PackageStore::resolve() {
        package_store::StoreState::Enabled(store) => Some(store),
        package_store::StoreState::Disabled { reason, .. } => {
            panic!("a creatable cache directory opens: {reason}")
        }
    })
    .expect("the store opened");
    // Resolving opened it; the sweep's timestamp aside, it is empty.
    let stats = store.stats();
    assert_eq!(stats.entries, 0);
    assert_eq!(stats.total_bytes, 0);
    fs::remove_dir_all(&cache).unwrap();
}

/// Copies a directory tree without following symlinks.
fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn incremental_file_unit_cache_edit_matches_cold_run() {
    let _guard = guard();
    let root = temp_dir("incremental-units");
    let app = root.join("app");
    let src = app.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname = \"inc-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .unwrap();
    fs::write(
        src.join("lib.rs"),
        "mod helper;\npub fn run(x: String) -> String { helper::pass(x) }\n",
    )
    .unwrap();
    fs::write(
        src.join("helper.rs"),
        "pub fn pass(value: String) -> String { let _ = 1usize; value }\n",
    )
    .unwrap();
    let cache = root.join("cache");
    let previous_cache = std::env::var_os("RUSI_CACHE_DIR");
    let previous_incremental = std::env::var_os("RUSI_INCREMENTAL_FILE_CACHE");
    unsafe {
        std::env::set_var("RUSI_CACHE_DIR", &cache);
        std::env::set_var("RUSI_INCREMENTAL_FILE_CACHE", "1");
    }
    let options = || AnalyzeOptionsInput {
        dir: app.clone(),
        ..AnalyzeOptionsInput::default()
    };
    let _ = analyze(options()).expect("first run succeeds");
    assert!(
        fs::read_dir(cache.join("file-units"))
            .map(|entries| entries.count() > 0)
            .unwrap_or(false),
        "the hidden file-unit cache writes entries"
    );
    fs::write(
        src.join("helper.rs"),
        "pub fn pass(value: String) -> String { let _ = 2usize; value }\n",
    )
    .unwrap();
    let warm = analyze(options()).expect("warm run succeeds");
    unsafe {
        std::env::remove_var("RUSI_INCREMENTAL_FILE_CACHE");
        std::env::set_var("RUSI_CACHE_DIR", root.join("cold-cache"));
    }
    let cold = analyze(options()).expect("cold run succeeds");
    unsafe {
        match previous_cache {
            Some(value) => std::env::set_var("RUSI_CACHE_DIR", value),
            None => std::env::remove_var("RUSI_CACHE_DIR"),
        }
        match previous_incremental {
            Some(value) => std::env::set_var("RUSI_INCREMENTAL_FILE_CACHE", value),
            None => std::env::remove_var("RUSI_INCREMENTAL_FILE_CACHE"),
        }
    }
    assert_eq!(
        serde_json::to_vec(&warm).unwrap(),
        serde_json::to_vec(&cold).unwrap(),
        "warm run after an edit must match a cold run on the edited fixture"
    );
    let _ = fs::remove_dir_all(&root);
}
