//! Which function of the workspace a call leads to: the one that the types
//! name, none when the type belongs to another crate, and every one of the name,
//! marked as such, when nothing tells the type.

use pretty_assertions::assert_eq;
use serde_json::Value;

use super::crate_attribution_tests::{Project, Report};

/// An application that depends on `depa`.
fn app(depa: &str, main: &str) -> Report {
    Project::new()
        .package("depa", "depa", "1.0.0", "")
        .file("depa/src/lib.rs", depa)
        .app(
            "[dependencies]\ndepa = { path = \"../depa\" }\n",
            &format!("{main}\nfn main() {{}}\n"),
        )
        .report()
}

/// The edges of a method or function from a caller, as
/// `call type -> target purl`, with a mark on those that rest on the name.
fn targets(report: &Report, caller: &str, name: &str) -> Vec<String> {
    let graph = &report.0["call_graph"];
    let node = |id: &Value| {
        let nodes = graph["nodes"].as_array().expect("nodes");
        nodes.iter().find(|node| node["id"] == *id).expect("a node")
    };
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let mut found: Vec<String> = graph["edges"]
        .as_array()
        .expect("edges")
        .iter()
        .filter_map(|edge| {
            let target = node(&edge["target_id"]);
            let is_asked = text(&node(&edge["source_id"])["qualified_name"]) == caller
                && text(&target["qualified_name"]).ends_with(name);
            let mark = match edge.get("matchedByName") {
                Some(mark) => format!(" by name: {mark}"),
                None => String::new(),
            };
            is_asked.then(|| {
                format!(
                    "{} -> {} {}{mark}",
                    text(&edge["call_type"]),
                    text(&target["qualified_name"]),
                    text(&target["purl"])
                )
            })
        })
        .collect();
    found.sort();
    found
}

#[test]
fn a_type_of_the_workspace_leads_to_its_own_method_only() {
    let report = app(
        "",
        r#"
struct Left; struct Right; struct Pair { left: Left, right: Right }
impl Left { fn size(&self) {} fn make() -> Left { Left } }
impl Right { fn size(&self) {} fn make() -> Right { Right } }
mod inner { pub fn load() {} pub mod deep { pub fn load() {} } }
fn left(pair: &Pair) { pair.left.size(); }
fn made() { Right::make().size(); }
struct Only; impl Only { fn once(&self) {} }
fn single(only: &Only) { only.once(); }
fn from_call() { let all = vec![Only]; for only in all { only.once(); } }
fn named() { use inner::deep::load; load(); }
fn unknown(value: Missing) { value.size(); }
"#,
    );
    let own = "pkg:cargo/app@1.0.0";
    assert_eq!(
        targets(&report, "app::left", "::size"),
        [format!("receiver-typed -> app::Left::size {own}")]
    );
    assert_eq!(
        targets(&report, "app::made", "::size"),
        [format!("receiver-typed -> app::Right::size {own}")]
    );
    assert_eq!(
        targets(&report, "app::named", "::load"),
        [format!("static -> app::inner::deep::load {own}")]
    );
    for caller in ["app::single", "app::from_call"] {
        let found = targets(&report, caller, "::once");
        assert_eq!(found, [format!("receiver-typed -> app::Only::once {own}")]);
    }
    // Nothing tells the type, so both are possible, and a reader can see it.
    assert_eq!(
        targets(&report, "app::unknown", "::size"),
        [
            format!("static-overapprox -> app::Left::size {own} by name: true"),
            format!("static-overapprox -> app::Right::size {own} by name: true"),
        ]
    );
}

#[test]
fn a_type_of_another_crate_does_not_lead_to_a_method_of_the_workspace() {
    let report = app(
        r#"
pub trait Save { fn save(&self); }
pub struct Raw;
pub struct Open;
// Nobody can tell what this file adds to the types of the crate.
include!(concat!(env!("OUT_DIR"), "/more.rs"));
"#,
        r#"
use depa::Save;
struct Mine;
impl Save for Mine { fn save(&self) {} }
impl Mine { fn as_chunk(&self) {} fn poll(&self) {} }
fn boxed(raw: Box<depa::Raw>) { raw.save(); }
fn inherent(open: &depa::Open) { open.poll(); }
fn chained(open: &depa::Open) { open.next().poll(); }
fn standard(text: &str) { text.trim().as_chunk(); }
fn own(mine: &Mine) { mine.save(); }
fn any(save: &dyn Save) { save.save(); }
fn some<T: Save>(save: T) { save.save(); }
"#,
    );
    let to_mine = |caller: &str, name: &str| {
        let mut found = targets(&report, caller, name);
        found.retain(|target| target.contains("Mine"));
        found
    };
    assert_eq!(to_mine("app::boxed", "save"), Vec::<String>::new());
    assert_eq!(to_mine("app::inherent", "poll"), Vec::<String>::new());
    assert_eq!(to_mine("app::chained", "poll"), Vec::<String>::new());
    assert_eq!(to_mine("app::standard", "as_chunk"), Vec::<String>::new());
    // The calls stay in the report, without a crate.
    assert_eq!(targets(&report, "app::boxed", "save").len(), 1);
    assert_eq!(targets(&report, "app::chained", "poll").len(), 1);
    // The function of the workspace is still reached where it can run.
    assert_eq!(to_mine("app::own", "save").len(), 1);
    assert_eq!(to_mine("app::any", "save").len(), 1);
    assert_eq!(to_mine("app::some", "save").len(), 1);
}

#[test]
fn a_trait_of_the_workspace_reaches_the_types_of_other_crates() {
    let report = app(
        "pub struct Raw;\ninclude!(concat!(env!(\"OUT_DIR\"), \"/more.rs\"));\n",
        r#"
trait Shout { fn call(&self); }
impl Shout for depa::Raw { fn call(&self) {} }
impl Shout for Vec<u8> { fn call(&self) {} }
fn foreign(raw: &depa::Raw) { raw.call(); }
fn standard(bytes: Vec<u8>) { bytes.call(); }
"#,
    );
    assert_eq!(targets(&report, "app::foreign", "::call").len(), 1);
    assert!(targets(&report, "app::foreign", "::call")[0].contains("app@1.0.0"));
    assert_eq!(targets(&report, "app::standard", "::call").len(), 1);
    assert!(targets(&report, "app::standard", "::call")[0].contains("app@1.0.0"));
}

#[test]
fn an_import_that_is_not_found_keeps_a_later_method_without_a_crate() {
    let depa = r#"
pub struct A;
impl A { pub fn go(&self) {} pub fn take(self) {} }
include!(concat!(env!("OUT_DIR"), "/more.rs"));
"#;
    let by_reference = |import: &str| {
        let report = app(
            depa,
            &format!("{import}\nfn f(a: depa::A) {{ a.go(); a.take(); }}"),
        );
        (report.calls("go"), report.calls("take"))
    };
    let crate_of = |name: &str| format!("app::f -> depa::A::{name} pkg:cargo/depa@1.0.0");
    // A trait of that name could have `go(self)`, which comes before `go(&self)`.
    let (go, take) = by_reference("use depa::Hidden;");
    assert_eq!(go, ["app::f -> go "]);
    assert_eq!(take, [crate_of("take")]);
    // An import that the file uses as a type is no trait.
    let (go, _) = by_reference("use depa::Hidden;\nfn g(_: Hidden) {}");
    assert_eq!(go, [crate_of("go")]);
}

#[test]
fn a_test_module_in_a_file_of_its_own_is_known_to_the_tests() {
    let project = Project::new()
        .package("depa", "depa", "1.0.0", "")
        .file(
            "depa/src/lib.rs",
            "pub struct A; impl A { pub fn go(&self) {} }",
        )
        .app(
            "[dependencies]\ndepa = { path = \"../depa\" }\n",
            "#[cfg(test)]\nmod kit;\n#[cfg(test)]\nmod tests;\nfn main() {}\n",
        )
        .file(
            "app/src/tests.rs",
            "use crate::kit::make;\n#[test]\nfn f() { make().go(); }\n",
        )
        .file("app/src/kit.rs", "pub fn make() -> depa::A { depa::A }\n");
    assert_eq!(
        project.report().calls("::go"),
        ["app::tests::f -> depa::A::go pkg:cargo/depa@1.0.0"]
    );
}

#[test]
fn slices_and_open_options_have_the_types_of_the_standard_library() {
    let report = app(
        "pub struct A; impl A { pub fn go(&self) {} }",
        r#"
fn chunks(all: &[depa::A]) { let (parts, _) = all.as_chunks::<4>(); for part in parts { part[0].go(); } }
fn opened() { std::fs::OpenOptions::new().append(true).open("a").map(|_| depa::A).unwrap().go(); }
"#,
    );
    assert_eq!(
        report.calls("::go"),
        [
            "app::chunks -> depa::A::go pkg:cargo/depa@1.0.0",
            "app::opened -> depa::A::go pkg:cargo/depa@1.0.0",
        ]
    );
}
