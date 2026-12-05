//! The compiler backend's memory-safety findings over a fixture crate.
//!
//! The test runs the built wrapper the way the driver runs it: as cargo's
//! `RUSTC_WRAPPER` over a `cargo check` of the fixture, with the memory
//! -safety pass turned on through the environment. The wrapper writes one
//! artifact per cargo unit, and the test reads the findings back out of
//! those artifacts, so what it asserts is what the compiler backend
//! reports before any stable-arm merge.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use rusi_schema::CompilerEvidence;

/// The fixture crate this test analyses.
const FIXTURE: &str = "macro2";

fn fixture_source_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(FIXTURE)
}

/// Copy the fixture into a fresh temporary directory, so cargo's target
/// directory and lockfile never land in the repository.
fn staged_fixture_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rusi-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp directory is created");
    copy_tree(&fixture_source_dir(), &dir);
    dir
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("destination directory is created");
    for entry in fs::read_dir(from).expect("fixture directory is readable") {
        let entry = entry.expect("fixture entry is readable");
        let destination = to.join(entry.file_name());
        if entry.file_type().expect("entry type is readable").is_dir() {
            copy_tree(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), &destination).expect("fixture file is copied");
        }
    }
}

/// Run one `cargo check` of the staged fixture with the built wrapper as
/// `RUSTC_WRAPPER`, and return every artifact the wrapper wrote. The
/// environment mirrors `run_embedded_cargo_check` in the driver, including
/// the emit directory under the analysis root's target directory, which the
/// wrapper requires artifacts to stay inside.
fn compiler_findings(root: &Path) -> Vec<rusi_schema::memsafe::MemorySafetyFinding> {
    // The wrapper compares paths against the canonical analysis root, which
    // differs from the staged path on hosts where the temporary directory
    // sits behind a symlink.
    let root = fs::canonicalize(root).expect("staged root canonicalises");
    let target_dir = root.join("target");
    let _ = fs::remove_dir_all(&target_dir);
    let emit_dir = target_dir.join("rusi-embedded");
    let output = Command::new("cargo")
        .current_dir(&root)
        .arg("check")
        .env("RUSTC_WRAPPER", env!("CARGO_BIN_EXE_rusi-rustc-wrapper"))
        // The staged directory sits outside this repository, so cargo picks
        // the rustup default instead of the pinned toolchain, and the
        // wrapper's rustc_private use needs the bootstrap unlock the driver
        // sets for its own spawns.
        .env("RUSTC_BOOTSTRAP", "1")
        .env("RUSI_EMIT_DIR", &emit_dir)
        .env("RUSI_ANALYSIS_ROOT", &root)
        .env("RUSI_MEMORY_SAFETY", "1")
        .env("RUSI_DATA_FLOW_MODE", "security")
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("CARGO_INCREMENTAL", "0")
        .output()
        .expect("cargo check runs");
    assert!(
        output.status.success(),
        "the fixture compiles: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut findings = Vec::new();
    let mut artifacts = 0;
    for entry in fs::read_dir(&emit_dir).expect("emit directory is readable") {
        let path = entry.expect("emit entry is readable").path();
        if path.extension().is_some_and(|ext| ext == "json") {
            artifacts += 1;
            let content = fs::read_to_string(&path).expect("artifact is readable");
            let artifact: CompilerEvidence =
                serde_json::from_str(&content).expect("artifact parses");
            findings.extend(artifact.memory_safety_findings);
        }
    }
    assert!(artifacts > 0, "the wrapper wrote at least one artifact");
    findings
}

#[test]
fn each_impl_of_a_macro_expansion_gets_its_own_send_finding() {
    let root = staged_fixture_dir("memsafe-macro2");
    let findings = compiler_findings(&root);
    let invocation_line = fs::read_to_string(root.join("src").join("lib.rs"))
        .expect("fixture source is readable")
        .lines()
        .position(|line| line.starts_with("both!();"))
        .expect("the invocation line is in the source")
        + 1;
    let send = findings
        .iter()
        .filter(|finding| finding.rule_id == "RUSI-MS-SEND-001")
        .collect::<Vec<_>>();
    let mut functions: Vec<&str> = send
        .iter()
        .map(|finding| finding.function.as_str())
        .collect();
    functions.sort_unstable();
    assert_eq!(
        functions,
        vec!["A<T>", "B<T>"],
        "both impls of one expansion are findings: {send:?}"
    );
    for finding in &send {
        assert_eq!(
            finding.confidence, "medium",
            "the compiler's confidence survives, got {send:?}"
        );
        assert_eq!(
            finding.line, invocation_line,
            "the finding sits at the invocation"
        );
    }
    let fingerprints: Vec<&str> = send
        .iter()
        .map(|finding| finding.fingerprint.as_str())
        .collect();
    assert_eq!(
        fingerprints.len(),
        fingerprints
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        "the two findings carry distinct fingerprints: {fingerprints:?}"
    );
    let _ = fs::remove_dir_all(&root);
}
