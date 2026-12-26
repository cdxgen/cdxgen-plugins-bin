//! A source tree that cannot be written, made so by permissions. Each test
//! analyzes a tree while it is writable and again, at the same path, after
//! the write permissions are removed, and expects the same report. Nothing
//! is checked when the tests run as root, which permissions do not stop.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

/// A temporary directory holding the source tree in `src` and everything a
/// run may write beside it.
struct Sandbox {
    root: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        set_writable(&self.root.join("src"), true);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().expect("parent")).expect("create directory");
    fs::write(path, content).expect("write file");
}

fn set_writable(path: &Path, writable: bool) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.is_symlink() {
        return;
    }
    if metadata.is_dir() {
        for entry in fs::read_dir(path).expect("read directory") {
            set_writable(&entry.expect("entry").path(), writable);
        }
    }
    let mode = metadata.permissions().mode();
    let mode = if writable {
        mode | 0o200
    } else {
        mode & !0o222
    };
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set permissions");
}

/// Every path below `dir`, to show that a run left nothing behind.
fn listing(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).expect("read directory") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                pending.push(path.clone());
            }
            found.push(path);
        }
    }
    found.sort();
    found
}

impl Sandbox {
    /// A workspace in `src/ws` and a path dependency beside it in
    /// `src/outside`, or `None` for a user that permissions do not stop.
    fn new(label: &str) -> Option<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "rusi-read-only-{label}-{nanos}-{}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join("src")).expect("sandbox");
        let root = fs::canonicalize(root).expect("canonical sandbox");
        let sandbox = Self { root };

        let src = sandbox.root.join("src");
        set_writable(&src, false);
        let stopped = fs::write(src.join("probe"), "").is_err();
        set_writable(&src, true);
        if !stopped {
            eprintln!("skipped: this user writes to a directory without write permission");
            return None;
        }

        write(
            &src.join("ws/Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/left-out\"]\n\
             resolver = \"2\"\n\n\
             [workspace.package]\nversion = \"0.3.0\"\nedition = \"2021\"\n\n\
             [workspace.dependencies]\noutside = { path = \"../outside\" }\n\
             core-lib = { path = \"crates/core-lib\" }\n",
        );
        write(
            &src.join("ws/crates/core-lib/Cargo.toml"),
            "[package]\nname = \"core-lib\"\nversion.workspace = true\nedition.workspace = true\n\
             build = \"build.rs\"\n\n\
             [lib]\nname = \"core_lib\"\npath = \"source/library.rs\"\n\n\
             [dependencies]\noutside.workspace = true\n",
        );
        write(
            &src.join("ws/crates/core-lib/build.rs"),
            "use std::{env, fs, path::Path};\n\nfn main() {\n    \
             let out = env::var(\"OUT_DIR\").unwrap();\n    \
             fs::write(\n        Path::new(&out).join(\"generated.rs\"),\n        \
             \"pub fn generated(command: &str) {\\n    \
             let _ = std::process::Command::new(command).status();\\n}\\n\",\n    )\n    \
             .unwrap();\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n",
        );
        write(
            &src.join("ws/crates/core-lib/source/library.rs"),
            "include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\n\n\
             pub fn run(command: &str) {\n    generated(&outside::pass(command));\n}\n\n\
             pub struct Shared<T>(*mut T);\nunsafe impl<T> Send for Shared<T> {}\n",
        );
        write(
            &src.join("ws/crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion.workspace = true\nedition.workspace = true\n\n\
             [[bin]]\nname = \"tool\"\npath = \"entry/start.rs\"\n\n\
             [dependencies]\ncore-lib.workspace = true\n",
        );
        write(
            &src.join("ws/crates/app/entry/start.rs"),
            "fn main() {\n    let command = std::env::args().nth(1).unwrap_or_default();\n    \
             core_lib::run(&command);\n}\n",
        );
        // Excluded from the workspace, so its broken manifest is never read.
        write(
            &src.join("ws/crates/left-out/Cargo.toml"),
            "[package\nnot toml",
        );
        write(
            &src.join("outside/Cargo.toml"),
            "[package]\nname = \"outside\"\nversion = \"2.0.0\"\nedition = \"2021\"\n\n[workspace]\n",
        );
        write(
            &src.join("outside/src/lib.rs"),
            "pub fn pass(value: &str) -> String {\n    value.to_string()\n}\n",
        );
        Some(sandbox)
    }

    fn project(&self) -> PathBuf {
        self.root.join("src/ws")
    }

    fn run(&self, command: &[&str], envs: &[(&str, &Path)]) -> Output {
        let out = self.root.join("report.json");
        let _ = fs::remove_file(&out);
        let mut rusi = Command::new(env!("CARGO_BIN_EXE_rusi"));
        rusi.args(command)
            .arg("--dir")
            .arg(self.project())
            .arg("--out")
            .arg(out)
            .env("RUSI_CACHE_DIR", self.root.join("cache"))
            .env_remove("CARGO_TARGET_DIR");
        for (key, value) in envs {
            rusi.env(key, value);
        }
        rusi.output().expect("run rusi")
    }

    fn report(&self, command: &[&str], envs: &[(&str, &Path)]) -> Value {
        let output = self.run(command, envs);
        assert!(
            output.status.success(),
            "rusi {command:?} failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = fs::read(self.root.join("report.json")).expect("report");
        serde_json::from_slice(&text).expect("report json")
    }

    /// The report of the writable tree and of the same tree without write
    /// permission. `lockfile` is what the workspace holds before each run.
    fn both(
        &self,
        command: &[&str],
        envs: &[(&str, &Path)],
        lockfile: Option<&str>,
    ) -> (Value, Value) {
        let lock = self.project().join("Cargo.lock");
        let reset = || {
            match lockfile {
                Some(text) => write(&lock, text),
                None => {
                    let _ = fs::remove_file(&lock);
                }
            }
            let _ = fs::remove_dir_all(self.project().join("target"));
            // Or the second run would be answered from the first one's
            // cached metadata, and never ask cargo.
            let _ = fs::remove_dir_all(self.root.join("cache/metadata"));
        };
        reset();
        let writable = self.report(command, envs);
        reset();
        let src = self.root.join("src");
        set_writable(&src, false);
        let before = listing(&src);
        let read_only = self.report(command, envs);
        assert_eq!(listing(&src), before, "the run wrote below the source");
        if let Some(text) = lockfile {
            assert_eq!(fs::read_to_string(&lock).expect("lock"), text);
        }
        set_writable(&src, true);
        (writable, read_only)
    }
}

fn has_file(report: &Value, suffix: &str) -> bool {
    report["files"]
        .as_array()
        .expect("files")
        .iter()
        .any(|file| {
            file["path"]
                .as_str()
                .is_some_and(|path| path.ends_with(suffix))
        })
}

#[test]
fn a_read_only_workspace_without_a_lock_file_gives_the_same_report() {
    let Some(sandbox) = Sandbox::new("unlocked") else {
        return;
    };
    for command in [
        &["analyze", "--offline", "--no-cache"][..],
        &["analyze", "--offline", "--deps"],
        &[
            "analyze",
            "--offline",
            "--callgraph",
            "none",
            "--dataflow",
            "none",
        ],
        &["cryptos", "--offline"],
    ] {
        let (writable, read_only) = sandbox.both(command, &[], None);
        assert_eq!(writable, read_only, "{command:?}");
    }
    let (writable, read_only) = sandbox.both(&["analyze", "--offline"], &[], None);
    assert_eq!(writable, read_only);
    assert!(has_file(&read_only, "crates/core-lib/source/library.rs"));
    assert!(has_file(&read_only, "crates/app/entry/start.rs"));
}

#[test]
fn a_read_only_workspace_with_an_out_of_date_lock_file_gives_the_same_report() {
    let Some(sandbox) = Sandbox::new("stale") else {
        return;
    };
    let stale = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.3.0\"\n";
    let (writable, read_only) = sandbox.both(&["analyze", "--offline", "--deps"], &[], Some(stale));
    assert_eq!(writable, read_only);
}

#[test]
fn a_read_only_workspace_gives_the_same_memory_safety_findings() {
    let Some(sandbox) = Sandbox::new("memsafe") else {
        return;
    };
    let (writable, read_only) = sandbox.both(&["memory-safety", "--backend", "stable"], &[], None);
    assert_eq!(writable, read_only);
    assert!(!read_only.as_array().expect("findings").is_empty());
}

#[test]
fn a_missing_crate_is_still_named_on_a_read_only_tree() {
    let Some(sandbox) = Sandbox::new("missing") else {
        return;
    };
    let manifest = sandbox.project().join("crates/app/Cargo.toml");
    let text = fs::read_to_string(&manifest).expect("manifest");
    write(&manifest, &format!("{text}cdxcanary-dep = \"1\"\n"));
    set_writable(&sandbox.root.join("src"), false);
    let cargo_home = sandbox.root.join("cargo-home");
    fs::create_dir_all(&cargo_home).expect("cargo home");
    let output = sandbox.run(&["analyze", "--offline"], &[("CARGO_HOME", &cargo_home)]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("'cdxcanary-dep'"), "{stderr}");
}

#[test]
fn a_cargo_that_cannot_move_the_lock_file_is_reported() {
    let Some(sandbox) = Sandbox::new("old-cargo") else {
        return;
    };
    // Stands for a cargo older than 1.97, which ignores the setting: only
    // `--no-deps` gets past the missing lock file.
    let cargo = sandbox.root.join("old-cargo.sh");
    write(
        &cargo,
        "#!/bin/sh\ncase \"$*\" in\n  *--no-deps*|--version) exec cargo \"$@\" ;;\nesac\n\
         echo 'error: failed to write /ws/Cargo.lock' >&2\nexit 101\n",
    );
    fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).expect("executable");
    set_writable(&sandbox.root.join("src"), false);
    let output = sandbox.run(
        &["analyze", "--offline", "--no-cache"],
        &[("CARGO", &cargo)],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Cargo 1.97 or newer"), "{stderr}");
}

#[test]
#[ignore = "needs a toolchain with rustc-dev and rust-src; run with --ignored"]
fn a_read_only_workspace_gives_the_same_compiler_report() {
    let Some(sandbox) = Sandbox::new("compiler") else {
        return;
    };
    let toolchain = std::env::var("RUSI_TEST_TOOLCHAIN")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "auto".to_string());
    let command = [
        "analyze",
        "--offline",
        "--backend",
        "compiler",
        "--toolchain",
        &toolchain,
    ];
    let target_dir = sandbox.root.join("target-dir");
    fs::create_dir_all(&target_dir).expect("target dir");
    for envs in [&[][..], &[("CARGO_TARGET_DIR", target_dir.as_path())]] {
        let (writable, read_only) = sandbox.both(&command, envs, None);
        let diagnostics = read_only["diagnostics"].to_string();
        assert!(
            diagnostics.contains("compiler-source-evidence"),
            "the compiler backend did not run: {diagnostics}"
        );
        assert!(has_file(&read_only, "out/generated.rs"));
        assert_eq!(writable, read_only);
        // A second run reuses the build directory.
        let _ = fs::remove_file(sandbox.project().join("Cargo.lock"));
        set_writable(&sandbox.root.join("src"), false);
        let again = sandbox.report(&command, envs);
        set_writable(&sandbox.root.join("src"), true);
        assert_eq!(again, read_only);
    }
    assert!(target_dir.join("rusi").is_dir());
    assert!(sandbox.root.join("cache/builds").is_dir());

    let command = ["memory-safety", "--toolchain", &toolchain];
    let (writable, read_only) = sandbox.both(&command, &[], None);
    assert!(!read_only.as_array().expect("findings").is_empty());
    assert_eq!(writable, read_only);
}
