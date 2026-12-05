//! The stable backend's memory-safety signals: which spellings of an unsafe
//! API call the inventory matches, and which look-alikes it leaves alone.

use std::fs;

use rusi_core::{AnalysisScope, AnalyzeOptionsInput, analyze};

const SOURCE: &str = r#"use std::mem::MaybeUninit;
use std::ptr;
use std::mem;
use std::slice::from_raw_parts as raw_parts;

pub struct App;
impl App {
    pub fn exit(&self) {}
}
pub mod my_core {
    pub mod ptr {
        pub fn read(_x: u8) {}
    }
}

pub fn short_path(p: *const u8) -> u8 {
    unsafe { ptr::read(p) }
}
pub fn std_path(p: *const u8) -> u8 {
    unsafe { std::ptr::read(p) }
}
pub fn core_path(p: *const u8) -> u8 {
    unsafe { core::ptr::read(p) }
}
pub fn forgets(v: Vec<u8>) {
    mem::forget(v);
    std::mem::forget(Vec::<u8>::new());
}
pub fn std_slice(p: *const u8) -> &'static [u8] {
    unsafe { std::slice::from_raw_parts(p, 4) }
}
pub fn aliased_slice(p: *const u8) -> &'static [u8] {
    unsafe { raw_parts(p, 4) }
}
pub fn lookalike_module() {
    my_core::ptr::read(1);
}
pub fn user_exit(app: &App) {
    app.exit();
}
pub fn process_exit() {
    std::process::exit(0);
}
pub fn element_count(ptrs: Vec<*mut u8>) -> usize {
    ptrs.len().wrapping_add(1)
}
pub fn chained(p: *const u8) -> *const u8 {
    unsafe { p.add(1).add(2) }
}
pub fn uninit() -> u8 {
    let slot: MaybeUninit<u8> = MaybeUninit::uninit();
    unsafe { slot.assume_init() }
}

/// An impl with a doc comment.
unsafe impl<T> Send for Holder<T> {}

#[allow(dead_code)]
unsafe impl<T> Sync for Holder<T> {}

pub struct Holder<T>(*mut T);
pub trait MaybeSend {}
unsafe impl<T> MaybeSend for Holder<T> {}
"#;

fn run(source: &str, name: &str) -> rusi_schema::Report {
    let dir = std::env::temp_dir().join(format!("rusi-{name}-{}", std::process::id()));
    let src = dir.join("src");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&src).expect("temp src directory is created");
    fs::write(
        dir.join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    )
    .expect("Cargo.toml is written");
    fs::write(src.join("lib.rs"), source).expect("lib.rs is written");
    let report = analyze(AnalyzeOptionsInput {
        memory_safety: true,
        memory_api_config: None,
        dir: dir.clone(),
        backend: "stable".to_string(),
        analysis_scope: AnalysisScope::Default,
        call_graph_mode: "static".to_string(),
        data_flow_mode: "none".to_string(),
        custom_data_flow_patterns: None,
        include_tests: false,
        debug: false,
        max_call_candidates: 8,
        max_dep_call_candidates: 4,
        include_dependencies: false,
        no_cache: true,
        all_platforms: false,
    })
    .expect("analysis succeeds");
    let _ = fs::remove_dir_all(&dir);
    report
}

fn line_of(needle: &str) -> usize {
    SOURCE
        .lines()
        .position(|line| line.contains(needle))
        .expect("the needle is in the source")
        + 1
}

fn api_lines(report: &rusi_schema::Report, api: &str) -> Vec<usize> {
    let mut lines: Vec<usize> = report
        .security_signals
        .iter()
        .filter(|signal| signal.properties.get("api").map(String::as_str) == Some(api))
        .map(|signal| signal.position.line)
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn common_spellings_of_an_inventory_call_match() {
    let report = run(SOURCE, "memsafe-spellings");
    assert_eq!(
        api_lines(&report, "ptr-read"),
        vec![
            line_of("ptr::read(p) }"),
            line_of("std::ptr::read(p)"),
            line_of("core::ptr::read(p)")
        ],
        "short, std and core paths each match"
    );
    assert_eq!(
        api_lines(&report, "mem-forget"),
        vec![line_of("mem::forget(v)"), line_of("std::mem::forget(Vec")]
    );
    assert_eq!(
        api_lines(&report, "slice-from_raw_parts"),
        vec![
            line_of("std::slice::from_raw_parts(p"),
            line_of("{ raw_parts(p")
        ],
        "the std path and a `use ... as` alias both reach the inventory path"
    );
    assert_eq!(
        api_lines(&report, "process-exit"),
        vec![line_of("std::process::exit")]
    );
}

#[test]
fn look_alikes_of_an_inventory_call_stay_silent() {
    let report = run(SOURCE, "memsafe-lookalikes");
    let all: Vec<usize> = ["ptr-read", "libc-exit", "ptr-wrapping-add"]
        .iter()
        .flat_map(|api| api_lines(&report, api))
        .collect();
    for needle in [
        "my_core::ptr::read(1)",
        "app.exit()",
        "ptrs.len().wrapping_add(1)",
    ] {
        assert!(
            !all.contains(&line_of(needle)),
            "{needle} is not an inventory call"
        );
    }
    assert!(api_lines(&report, "libc-exit").is_empty());
}

#[test]
fn each_call_of_a_method_chain_is_its_own_signal() {
    let report = run(SOURCE, "memsafe-chain");
    let adds: Vec<_> = report
        .security_signals
        .iter()
        .filter(|signal| signal.properties.get("api").map(String::as_str) == Some("ptr-add"))
        .collect();
    assert_eq!(adds.len(), 2, "p.add(1).add(2) calls add twice: {adds:?}");
    let mut columns: Vec<usize> = adds.iter().map(|signal| signal.position.column).collect();
    columns.dedup();
    assert_eq!(columns.len(), 2, "the two calls point at different tokens");
    assert_eq!(
        api_lines(&report, "maybe-uninit-assume_init"),
        vec![line_of("slot.assume_init()")]
    );
}

#[test]
fn a_send_finding_points_at_the_unsafe_keyword() {
    let report = run(SOURCE, "memsafe-send-position");
    let mut lines: Vec<(usize, usize)> = report
        .memory_safety_findings
        .iter()
        .filter(|finding| finding.rule_id == "RUSI-MS-SEND-001")
        .map(|finding| (finding.line, finding.column))
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![
            (line_of("unsafe impl<T> Send for Holder<T>"), 1),
            (line_of("unsafe impl<T> Sync for Holder<T>"), 1),
        ],
        "the doc comment and the attribute do not move the finding, and an \
         impl of a trait that only ends in `Send` is not a Send impl"
    );
}

#[test]
fn an_impl_a_macro_generates_is_reported_at_the_invocation() {
    let source = "macro_rules! make {\n    ($n:ident) => {\n        pub struct $n<T>(*mut T);\n        unsafe impl<T> Send for $n<T> {}\n    };\n}\nmake!(Made);\n";
    let report = run(source, "memsafe-macro");
    let positions: Vec<(usize, usize)> = report
        .memory_safety_findings
        .iter()
        .map(|finding| (finding.line, finding.column))
        .collect();
    assert_eq!(positions, vec![(7, 1)], "the invocation site, once");
}

#[test]
fn two_impls_on_one_line_are_two_findings() {
    let source = "pub struct A<T>(*mut T);\npub struct B<T>(*mut T);\nunsafe impl<T> Send for A<T> {} unsafe impl<T> Send for B<T> {}\n";
    let report = run(source, "memsafe-one-line");
    let mut columns: Vec<(usize, usize)> = report
        .memory_safety_findings
        .iter()
        .map(|finding| (finding.line, finding.column))
        .collect();
    columns.sort_unstable();
    assert_eq!(columns, vec![(3, 1), (3, 33)]);
}

#[test]
fn user_functions_named_like_inventory_methods_stay_silent() {
    let source = r#"use std::mem::*;
fn add(a: i32, b: i32) -> i32 { a + b }
fn offset(a: i32) -> i32 { a }
fn exit(code: i32) {}
pub fn calls(v: Vec<u8>) {
    add(1, 2);
    offset(3);
    exit(0);
    forget(v);
}
"#;
    let report = run(source, "memsafe-user-fns");
    for api in ["ptr-add", "ptr-offset", "libc-exit", "process-exit"] {
        assert!(
            api_lines(&report, api).is_empty(),
            "{api} is a user function"
        );
    }
    assert_eq!(
        api_lines(&report, "mem-forget"),
        vec![9],
        "a glob import of std::mem resolves forget"
    );
}

#[test]
fn a_use_in_one_module_does_not_resolve_a_call_in_another() {
    let source = r#"pub mod importer {
    use std::ptr::read;
    use std::slice::from_raw_parts as raw_parts;

    pub fn direct(p: *const u32) -> u32 {
        unsafe { read(p) }
    }
    pub fn slices(p: *const u8) -> &'static [u8] {
        unsafe { raw_parts(p, 4) }
    }
}
pub mod local {
    pub fn read(p: *const u32) -> u32 {
        unsafe { *p }
    }
    pub fn own(p: *const u32) -> u32 {
        read(p)
    }
}
"#;
    let report = run(source, "memsafe-module-scope");
    let line_of = |needle: &str| {
        source
            .lines()
            .position(|line| line.contains(needle))
            .expect("the needle is in the source")
            + 1
    };
    assert_eq!(
        api_lines(&report, "ptr-read"),
        vec![line_of("unsafe { read(p) }")],
        "the import of mod importer binds inside its module, not in mod local"
    );
    assert_eq!(
        api_lines(&report, "slice-from_raw_parts"),
        vec![line_of("raw_parts(p, 4)")],
        "an alias still resolves inside the module that declares it"
    );
}
