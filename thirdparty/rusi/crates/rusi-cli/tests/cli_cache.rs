//! The cache commands and concurrent runs against the real binary.
//!
//! `rusi cache stats` and `rusi cache prune` answer for missing, empty and
//! populated directories, a prune keeps a recently used entry while removing
//! an old one, and two `rusi` processes started together on one fixture and
//! one cache both report correctly and leave only decodable entries behind.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rusi"))
}

fn temp_dir(name: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let serial = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "rusi-cli-cache-{name}-{}-{serial}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// One workspace under `ws`: the `app` member with a path dependency that
/// opt out of the workspace, the shape the cache stores.
fn write_workspace(ws: &Path) {
    fs::create_dir_all(ws.join("app/src")).unwrap();
    fs::write(
        ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n\n\
         [dependencies]\ndep-lib = { path = \"../dep-lib\" }\n",
    )
    .unwrap();
    fs::write(
        ws.join("app/src/lib.rs"),
        "dep_lib::dep_macro!();\npub fn run() -> u32 { dep_lib::plain() }\n",
    )
    .unwrap();
    fs::create_dir_all(ws.join("dep-lib/src")).unwrap();
    fs::write(
        ws.join("dep-lib/Cargo.toml"),
        "[package]\nname = \"dep-lib\"\nversion = \"1.2.3\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .unwrap();
    fs::write(
        ws.join("dep-lib/src/lib.rs"),
        "#[macro_export]\nmacro_rules! dep_macro {\n    () => { pub fn from_macro() {} };\n}\n\
         pub fn plain() -> u32 { 7 }\n",
    )
    .unwrap();
}

fn analyze(dir: &Path, cache: &Path, extra_args: &[&str]) -> Vec<u8> {
    let output = binary()
        .args(["analyze", "--dir"])
        .arg(dir)
        .args(["--deps"])
        .args(extra_args)
        .env("RUSI_CACHE_DIR", cache)
        .output()
        .expect("rusi runs");
    assert!(
        output.status.success(),
        "analysis succeeds: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Without --out the report goes to stdout; an empty stdout would make
    // every comparison below vacuous.
    assert!(
        output.stdout.starts_with(b"{"),
        "the report is written to stdout"
    );
    output.stdout
}

fn stats_json(cache: &Path) -> serde_json::Value {
    let output = binary()
        .args(["cache", "stats", "--json"])
        .env("RUSI_CACHE_DIR", cache)
        .output()
        .expect("rusi cache stats runs");
    assert!(output.status.success(), "stats exits 0");
    serde_json::from_slice(&output.stdout).expect("stats prints a JSON object")
}

fn prune(cache: &Path, extra_args: &[&str]) {
    let output = binary()
        .args(["cache", "prune"])
        .args(extra_args)
        .env("RUSI_CACHE_DIR", cache)
        .output()
        .expect("rusi cache prune runs");
    assert!(output.status.success(), "prune exits 0");
}

fn entry_names(cache: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(cache.join("packages")).expect("packages dir exists") {
        let name = entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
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

/// Backdates one entry's modification time, as if it had not been read for
/// a long time.
fn backdate(cache: &Path, name: &str) {
    let path = cache.join("packages").join(name);
    let stale = SystemTime::now() - std::time::Duration::from_secs(3600 * 24 * 60);
    fs::File::options()
        .write(true)
        .open(&path)
        .expect("entry opens")
        .set_modified(stale)
        .expect("entry is backdated");
}

#[test]
fn stats_json_keys_are_sorted_and_prune_all_removes_auxiliary_caches() {
    let cache = temp_dir("sorted-aux");
    fs::create_dir_all(cache.join("metadata")).unwrap();
    fs::write(cache.join("metadata").join("entry"), b"x").unwrap();
    fs::create_dir_all(cache.join("file-hashes")).unwrap();
    fs::write(cache.join("file-hashes").join("entry"), b"x").unwrap();
    fs::create_dir_all(cache.join("file-units")).unwrap();
    fs::write(cache.join("file-units").join("entry"), b"x").unwrap();
    let output = binary()
        .args(["cache", "stats", "--json"])
        .env("RUSI_CACHE_DIR", &cache)
        .output()
        .expect("stats runs");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("utf8");
    let keys = [
        "directory",
        "entries",
        "newest_use",
        "oldest_use",
        "other_files",
        "symlinks",
        "temp_bytes",
        "temp_files",
        "total_bytes",
    ];
    let positions: Vec<usize> = keys
        .iter()
        .map(|key| {
            text.find(&format!("\"{key}\":")).unwrap_or_else(|| {
                panic!("missing key {key} in {text}");
            })
        })
        .collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "cache stats JSON is sorted: {text}"
    );
    prune(&cache, &["--all"]);
    for name in ["metadata", "file-hashes", "file-units"] {
        assert!(
            !cache.join(name).exists(),
            "prune --all removes the {name} cache"
        );
    }
}

#[test]
fn stats_answers_for_a_missing_directory() {
    let cache = temp_dir("missing");
    let _ = fs::remove_dir_all(&cache);
    let stats = stats_json(&cache);
    assert_eq!(stats["entries"], 0);
    assert_eq!(stats["total_bytes"], 0);
    assert_eq!(stats["oldest_use"], serde_json::Value::Null);
    prune(&cache, &["--all"]);
}

#[test]
fn stats_answers_for_an_empty_directory() {
    let cache = temp_dir("empty");
    let stats = stats_json(&cache);
    assert_eq!(stats["entries"], 0);
    assert_eq!(stats["other_files"], 0);
}

#[test]
fn stats_and_prune_answer_for_a_populated_directory() {
    let ws = temp_dir("populated-ws");
    let cache = temp_dir("populated-cache");
    write_workspace(&ws);
    analyze(&ws.join("app"), &cache, &[]);
    assert_eq!(entry_names(&cache).len(), 1);
    let stats = stats_json(&cache);
    assert_eq!(stats["entries"], 1);
    assert!(
        stats["total_bytes"].as_u64().expect("total_bytes") > 0,
        "the entry has bytes"
    );
    assert!(stats["oldest_use"].is_u64(), "oldest use is a timestamp");
    assert_eq!(
        stats["directory"],
        cache.join("packages").to_string_lossy().as_ref()
    );

    // `--all` empties the directory; the command still exits 0.
    prune(&cache, &["--all"]);
    assert_eq!(entry_names(&cache).len(), 0);
    let stats = stats_json(&cache);
    assert_eq!(stats["entries"], 0);
}

#[test]
fn a_prune_keeps_the_recent_entry_and_removes_the_old_one() {
    let ws = temp_dir("prune-ws");
    let cache = temp_dir("prune-cache");
    write_workspace(&ws);
    analyze(&ws.join("app"), &cache, &[]);
    let stale_entry = entry_names(&cache);
    assert_eq!(stale_entry.len(), 1);
    let stale_entry = stale_entry[0].clone();
    backdate(&cache, &stale_entry);
    // A second workspace whose dependency differs, so the warm run stores a
    // second entry under a different key instead of refreshing the first.
    let second = temp_dir("prune-second");
    write_workspace(&second);
    fs::write(
        second.join("dep-lib/src/lib.rs"),
        "#[macro_export]\nmacro_rules! dep_macro {\n    () => { pub fn from_macro() {} };\n}\n\
         pub fn plain() -> u32 { 8 }\n",
    )
    .unwrap();
    analyze(&second.join("app"), &cache, &[]);
    let names = entry_names(&cache);
    assert_eq!(names.len(), 2);
    let fresh_entry = names
        .iter()
        .find(|name| **name != stale_entry)
        .expect("a second entry under another key")
        .clone();

    // One hour: the entry backdated sixty days goes, the fresh one stays.
    prune(&cache, &["--max-age", "3600"]);
    let kept = entry_names(&cache);
    assert_eq!(kept, vec![fresh_entry], "the fresh entry stays");

    // The store still answers: a warm run hits and reports as before.
    let cached = analyze(&second.join("app"), &cache, &[]);
    let plain = analyze(&second.join("app"), &cache, &["--no-cache"]);
    assert_eq!(cached, plain);
}

/// Two `rusi` processes started together on the same fixture and cache:
/// both reports are correct, and every entry left behind decodes, which a
/// warm run proves by loading them all.
#[test]
fn two_concurrent_runs_leave_only_decodable_entries() {
    let ws = temp_dir("concurrent-ws");
    let cache = temp_dir("concurrent-cache");
    write_workspace(&ws);
    let plain = analyze(&ws.join("app"), &cache, &["--no-cache"]);

    let dir = ws.join("app");
    let dir_arg = dir.to_string_lossy().into_owned();
    let cache_arg = cache.to_string_lossy().into_owned();
    let first = binary()
        .args(["analyze", "--dir", &dir_arg, "--deps"])
        .env("RUSI_CACHE_DIR", &cache_arg)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the first process starts");
    let second = binary()
        .args(["analyze", "--dir", &dir_arg, "--deps"])
        .env("RUSI_CACHE_DIR", &cache_arg)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the second process starts");
    let first_report = first.wait_with_output().expect("the first process ends");
    let second_report = second.wait_with_output().expect("the second process ends");
    assert!(first_report.status.success(), "the first run succeeds");
    assert!(second_report.status.success(), "the second run succeeds");
    assert_eq!(
        first_report.stdout, plain,
        "the first concurrent report matches the no-cache report"
    );
    assert_eq!(
        second_report.stdout, plain,
        "the second concurrent report matches the no-cache report"
    );
    assert!(!entry_names(&cache).is_empty(), "entries were stored");

    // Every entry left behind decodes: a warm run loads all of them.
    let warm = analyze(&ws.join("app"), &cache, &[]);
    assert_eq!(warm, plain, "the warm report matches the no-cache report");
}
