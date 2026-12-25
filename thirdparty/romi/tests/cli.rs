//! The command line.

mod image;

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A new directory that is removed at the end of the test.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("the directory can be created");
        Self(path)
    }

    fn firmware(&self) -> PathBuf {
        let path = self.0.join("firmware.bin");
        std::fs::write(&path, image::firmware()).expect("the image can be written");
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn romi(args: &[&dyn AsRef<std::ffi::OsStr>]) -> Output {
    let args = args.iter().map(|arg| arg.as_ref());
    let command = Command::new(env!("CARGO_BIN_EXE_romi")).args(args).output();
    command.expect("romi runs")
}

fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("the output is JSON")
}

#[test]
fn scan_prints_one_line_of_json() {
    let dir = Dir::new("scan");
    let out = romi(&[&"scan", &dir.firmware()]);
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    assert_eq!(out.stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
    let report = json(&out.stdout);
    assert_eq!(report["schema"], "romi/1");
    assert_eq!(report["input"]["name"], "firmware.bin");
}

#[test]
fn scan_writes_the_report_to_a_file() {
    let dir = Dir::new("scan-file");
    let path = dir.0.join("report.json");
    let out = romi(&[&"scan", &dir.firmware(), &"--pretty", &"-o", &path]);
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    let report = json(&std::fs::read(path).expect("the report was written"));
    assert_eq!(report["schema"], "romi/1");
}

#[test]
fn a_file_that_is_too_large_or_missing_is_an_error() {
    let dir = Dir::new("errors");
    let out = romi(&[&"scan", &dir.firmware(), &"--max-input", &"0"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--max-input"));
    let out = romi(&[&"scan", &dir.0.join("missing")]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn extract_refuses_a_directory_with_files() {
    let dir = Dir::new("extract");
    let image = dir.firmware();
    let out = romi(&[&"extract", &image, &"--dest", &dir.0]);
    assert_eq!(out.status.code(), Some(1));
    let out = romi(&[&"extract", &image, &"--dest", &dir.0.join("new")]);
    assert!(out.status.success());
}

#[test]
fn control_characters_do_not_reach_the_terminal() {
    let dir = Dir::new("control");
    let path = dir.0.join("control.cdx.json");
    let name = "a\u{9b}31m\u{202e}b";
    let text = format!(
        r#"{{"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {{"component": {{"name": "{name}"}}}}}}"#
    );
    std::fs::write(&path, text).expect("the file can be written");
    let out = romi(&[&"scan", &path]);
    let text = String::from_utf8(out.stdout).expect("the output is UTF-8");
    assert!(!text.contains(['\u{9b}', '\u{202e}']));
    assert!(text.contains(r"a\u009b31m\u202eb"));
    let report = json(text.as_bytes());
    assert_eq!(report["nodes"][0]["attributes"]["documentName"], name);
}

#[test]
fn formats_are_sorted() {
    let out = romi(&[&"formats"]);
    let value = json(&out.stdout);
    let formats = value["formats"].as_array().expect("formats").iter();
    let ids: Vec<_> = formats.filter_map(|format| format["id"].as_str()).collect();
    assert!(ids.is_sorted());
    assert!(ids.contains(&"uefi-volume"));
}
