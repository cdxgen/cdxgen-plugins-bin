//! Calls in code outside of functions: which node they start from, when that
//! code runs, and which crate they lead to.

use pretty_assertions::assert_eq;

use super::crate_attribution_tests::{Project, Report};

const DEP: &str = r#"
pub const fn size() -> usize { 4 }
pub fn make() -> u32 { 1 }
pub fn feed(_: &[u8]) {}
pub fn pick(_: fn(&[u8]), _: &[u8]) {}
pub const LIMIT: usize = 3;
pub struct T;
impl T { pub const fn new() -> T { T } pub fn go(&self) -> u32 { 2 } pub fn made() -> u32 { 1 } }
#[macro_export] macro_rules! harness { ($($t:tt)*) => {}; }
#[macro_export] macro_rules! lazy_static { ($($t:tt)*) => {}; }
#[macro_export] macro_rules! proptest { ($($t:tt)*) => {}; }
#[macro_export] macro_rules! bitflags { ($($t:tt)*) => {}; }
"#;

fn app(main: &str) -> Report {
    Project::new()
        .package("depa", "depa", "1.0.0", "")
        .file("depa/src/lib.rs", DEP)
        .app(
            "[dependencies]\ndepa = { path = \"../depa\" }\n",
            &format!("{main}\nfn main() {{}}\n"),
        )
        .report()
}

/// Every edge from code outside of functions, as
/// `source (kind, when it runs) -call type-> target purl`.
fn edges(report: &Report) -> Vec<String> {
    let graph = &report.0["call_graph"];
    let nodes = graph["nodes"].as_array().expect("nodes");
    let node = |id: &serde_json::Value| nodes.iter().find(|node| node["id"] == *id).expect("node");
    let mut edges: Vec<String> = graph["edges"]
        .as_array()
        .expect("edges")
        .iter()
        .filter(|edge| node(&edge["source_id"]).get("runs").is_some())
        .map(|edge| {
            let (source, target) = (node(&edge["source_id"]), node(&edge["target_id"]));
            let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_string();
            format!(
                "{} ({}, {}) -{}-> {} {}",
                text(&source["qualified_name"]),
                text(&source["kind"]),
                text(&source["runs"]),
                text(&edge["call_type"]),
                text(&target["qualified_name"]),
                text(&target["purl"]).replace("pkg:cargo/", ""),
            )
        })
        .collect();
    edges.sort();
    edges
}

#[test]
fn the_closure_of_a_macro_item_has_a_caller() {
    let report = app("fn own(_: &[u8]) {}\n\
         depa::harness!(|data: &[u8]| { depa::feed(data); own(data); });");
    assert_eq!(
        edges(&report),
        [
            "app::harness! (macro-item, macro) -external-> depa::feed depa@1.0.0",
            "app::harness! (macro-item, macro) -macro-> depa::harness depa@1.0.0",
            "app::harness! (macro-item, macro) -static-> app::own app@1.0.0",
        ]
    );
}

#[test]
fn every_invocation_has_a_node_of_its_own() {
    let report = app("depa::harness!(depa::make());\ndepa::harness!(depa::make());");
    let nodes = report.0["call_graph"]["nodes"].as_array().expect("nodes");
    let items = nodes.iter().filter(|node| node["kind"] == "macro-item");
    let lines: Vec<_> = items.map(|node| node["position"]["line"].clone()).collect();
    assert_eq!(lines, [1, 2]);
    assert_eq!(report.calls("depa::make").len(), 2);
}

#[test]
fn a_function_given_as_a_value_is_a_higher_order_edge() {
    let report = app("fn own(_: &[u8]) {}\n\
         depa::harness!(group, own, depa::feed, depa::LIMIT, depa::T::made, depa::none);\n\
         depa::harness!(|data: &[u8]| depa::pick(depa::feed, data));\n\
         static LAZY: std::sync::LazyLock<u32> = std::sync::LazyLock::new(depa::make);");
    let mut found = edges(&report);
    found.retain(|edge| edge.contains("higher-order"));
    assert_eq!(
        found,
        [
            "app::LAZY (static, first-use) -higher-order-> depa::make depa@1.0.0",
            "app::harness! (macro-item, macro) -higher-order-> app::own app@1.0.0",
            "app::harness! (macro-item, macro) -higher-order-> depa::T::made depa@1.0.0",
            "app::harness! (macro-item, macro) -higher-order-> depa::feed depa@1.0.0",
            "app::harness! (macro-item, macro) -higher-order-> depa::feed depa@1.0.0",
        ]
    );
}

#[test]
fn statics_and_constants_have_a_node() {
    let report = app(r#"
static PLAIN: depa::T = depa::T::new();
const VALUE: usize = depa::size();
const _: () = { let _ = depa::size(); };
mod inner { pub static DEEP: usize = depa::size(); }
struct S;
trait Limit { const MOST: usize = depa::size(); }
impl S { const OWN: usize = depa::size(); }
impl Limit for S { const MOST: usize = depa::size() + 1; }
static UNUSED: u32 = 1;
"#);
    let made = |source: &str| format!("{source} -external-> depa::size depa@1.0.0");
    assert_eq!(
        edges(&report),
        [
            made("app::<impl Limit for app::S>::MOST (const, compile-time)"),
            made("app::Limit::MOST (const, compile-time)"),
            "app::PLAIN (static, compile-time) -external-> depa::T::new depa@1.0.0".to_string(),
            made("app::S::OWN (const, compile-time)"),
            made("app::VALUE (const, compile-time)"),
            made("app::_ (const, compile-time)"),
            made("app::inner::DEEP (static, compile-time)"),
        ]
    );
}

#[test]
fn a_lazy_value_runs_on_first_use() {
    let report = app(r#"
use std::sync::LazyLock;
static LAZY: LazyLock<u32> = LazyLock::new(|| depa::make());
thread_local! { static LOCAL: u32 = depa::T::new().go(); }
depa::lazy_static! { static ref SHARED: u32 = depa::make(); }
"#);
    let found = edges(&report);
    let has = |edge: &str| {
        assert!(
            found.iter().any(|found| found == edge),
            "{edge}: {found:#?}"
        )
    };
    has("app::LOCAL (static, first-use) -external-> depa::T::go depa@1.0.0");
    has("app::SHARED (static, first-use) -external-> depa::make depa@1.0.0");
    has("app::lazy_static! (macro-item, macro) -macro-> depa::lazy_static depa@1.0.0");
    has("app::LAZY (static, first-use) -higher-order-> app::closure_3_44 app@1.0.0");
    assert_eq!(
        report.calls("depa::make"),
        [
            "app::SHARED -> depa::make pkg:cargo/depa@1.0.0",
            "app::closure_3_44 -> depa::make pkg:cargo/depa@1.0.0",
        ]
    );
}

#[test]
fn lengths_and_discriminants_have_a_node() {
    let report = app(r#"
type Block = [u8; depa::size()];
struct Buffer { bytes: [u8; depa::size()] }
#[repr(usize)] enum Level { Low = depa::size() }
struct Sized<const N: usize>;
impl Sized<{ depa::size() }> { fn none(&self) {} }
fn takes(_: [u8; depa::size()]) {}
"#);
    let made = |source: &str| format!("{source} -external-> depa::size depa@1.0.0");
    assert_eq!(
        edges(&report),
        [
            made("app::<impl Sized<{depa::size()}>> (impl, compile-time)"),
            made("app::Block (type-alias, compile-time)"),
            made("app::Buffer (struct, compile-time)"),
            made("app::Level (enum, compile-time)"),
        ]
    );
    assert!(
        report
            .calls("depa::size")
            .contains(&"app::takes -> depa::size pkg:cargo/depa@1.0.0".to_string())
    );
}

#[test]
fn code_that_a_macro_of_the_workspace_writes_has_the_node_of_its_item() {
    let report =
        app("macro_rules! own { ($e:expr) => { const OWN: usize = $e; }; }\nown!(depa::size());");
    assert_eq!(
        edges(&report),
        ["app::OWN (const, compile-time) -external-> depa::size depa@1.0.0"]
    );
}

#[test]
fn macros_with_a_grammar_of_their_own_are_read() {
    let report = app(r#"
depa::harness!(init: { depa::make(); }, |data: &[u8]| { depa::feed(data); });
depa::proptest! {
    #[test]
    fn holds(a in depa::make()..9, b: u32) { depa::feed(&[]); }
}
depa::bitflags! {
    pub struct Flags: u32 { const A = depa::size() as u32; const B = 2; }
}
"#);
    assert_eq!(
        report.calls("depa::make"),
        [
            "app::harness! -> depa::make pkg:cargo/depa@1.0.0",
            "app::holds -> depa::make pkg:cargo/depa@1.0.0",
        ]
    );
    assert_eq!(
        report.calls("depa::feed"),
        [
            "app::harness! -> depa::feed pkg:cargo/depa@1.0.0",
            "app::holds -> depa::feed pkg:cargo/depa@1.0.0",
        ]
    );
    assert_eq!(
        report.calls("depa::size"),
        ["app::Flags::A -> depa::size pkg:cargo/depa@1.0.0"]
    );
}

#[test]
fn a_default_method_of_a_trait_calls_and_is_called() {
    let report = app(r#"
trait Step { fn name(&self) -> u32 { depa::make() + self.count() } fn count(&self) -> u32; }
struct One;
impl Step for One { fn count(&self) -> u32 { 1 } }
fn run() { One.name(); }
"#);
    assert_eq!(
        report.calls("depa::make"),
        ["app::Step::name -> depa::make pkg:cargo/depa@1.0.0"]
    );
    assert_eq!(
        report.calls("::name"),
        ["app::run -> app::Step::name pkg:cargo/app@1.0.0"]
    );
    assert_eq!(
        report.calls("::count"),
        ["app::Step::name -> app::<impl Step for app::One>::count pkg:cargo/app@1.0.0"]
    );
}

#[test]
fn an_item_is_never_the_target_of_a_call() {
    let report = app(r#"
struct Buffer([u8; depa::size()]);
static make: usize = depa::size();
fn run(value: Missing) { Buffer([0; 4]); value.make(); value.VALUE(); }
const VALUE: usize = depa::size();
"#);
    let graph = &report.0["call_graph"];
    let nodes = graph["nodes"].as_array().expect("nodes");
    for edge in graph["edges"].as_array().expect("edges") {
        let target = nodes.iter().find(|node| node["id"] == edge["target_id"]);
        assert!(target.expect("a node").get("runs").is_none(), "{edge}");
    }
    // Nothing says that `main` runs one of them.
    assert_eq!(report.calls("depa::size").len(), 3);
    assert!(
        !report
            .calls("")
            .iter()
            .any(|call| call.starts_with("app::main ->"))
    );
}

#[test]
fn what_the_fuzzer_gives_is_a_source() {
    let project = Project::new()
        .package("libfuzzer-sys", "libfuzzer-sys", "0.4.0", "")
        .file(
            "libfuzzer-sys/src/lib.rs",
            "#[macro_export] macro_rules! fuzz_target { ($($t:tt)*) => {}; }",
        )
        .app(
            "[dependencies]\nlibfuzzer-sys = { path = \"../libfuzzer-sys\" }\n",
            "#![no_main]\nuse libfuzzer_sys::fuzz_target;\n\
             fuzz_target!(|data: String| { std::process::Command::new(data).spawn(); });\n",
        );
    let report = project.report();
    let slices = report.0["data_flow"]["slices"].as_array().expect("slices");
    assert_eq!(slices.len(), 1, "{slices:?}");
    assert_eq!(slices[0]["source_category"], "fuzz-input");
}

#[test]
fn a_provided_method_hides_no_other() {
    let report = app(r#"
trait Step { fn name(&self) -> u32 { depa::make() } }
struct One; struct Two;
impl Step for One {}
impl Step for Two { fn name(&self) -> u32 { 2 } }
fn known() { One.name(); }
fn any(step: &dyn Step) { step.name(); }
"#);
    assert_eq!(
        report.calls("::name"),
        [
            "app::any -> app::<impl Step for app::Two>::name pkg:cargo/app@1.0.0",
            "app::known -> app::Step::name pkg:cargo/app@1.0.0",
        ]
    );
}

#[test]
fn items_in_a_function_stay_with_it() {
    let report = app(r#"
fn run() {
    static INNER: usize = depa::size();
    const LEN: usize = depa::size();
    thread_local! { static LOCAL: u32 = depa::make(); }
}
"#);
    assert_eq!(edges(&report), [""; 0]);
    let purl = "pkg:cargo/depa@1.0.0";
    assert_eq!(
        report.calls("depa::size"),
        vec![format!("app::run -> depa::size {purl}"); 2]
    );
    assert_eq!(
        report.calls("depa::make"),
        [format!("app::run -> depa::make {purl}")]
    );
}

#[test]
fn what_is_disabled_calls_nothing() {
    let report = app(r#"
struct S;
trait Limit { #[cfg(any())] const MOST: usize = depa::size(); #[cfg(any())] fn go() { depa::make(); } }
impl S { #[cfg(any())] const OWN: usize = depa::size(); }
#[cfg(any())] static OFF: usize = depa::size();
"#);
    assert_eq!(report.calls("depa::size"), [""; 0]);
    assert_eq!(report.calls("depa::make"), [""; 0]);
}
