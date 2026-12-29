use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use rusi_schema::Report;

use super::{AnalyzeOptionsInput, analyze};

/// A function that flows an environment variable into a shell, and a type whose
/// method runs it. Every case below asks whether this crate is reached.
const DEEP: &str = "pub fn danger() {
    let command = std::env::var(\"X\").unwrap();
    std::process::Command::new(\"sh\").arg(\"-c\").arg(command).spawn().unwrap();
}
#[derive(Default)]
pub struct Remote;
impl Remote { pub fn frobnicate(&self) { danger(); } }
";

/// A workspace type with a method of the same name.
const LOCAL: &str = "struct Local;
impl Local { fn frobnicate(&self) {} }
";

/// An application on `middle`, which depends on `deep`. The application
/// depends on `deep` itself only when `direct` says so.
struct Case {
    root: PathBuf,
    report: Report,
}

impl Case {
    fn new(name: &str, app: &str, middle: &str, deep_extra: &str, direct: bool) -> Self {
        Self::with_options(name, app, middle, deep_extra, direct, |_| {})
    }

    fn with_options(
        name: &str,
        app: &str,
        middle: &str,
        deep_extra: &str,
        direct: bool,
        change: impl FnOnce(&mut AnalyzeOptionsInput),
    ) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("rusi-reach-{name}-{stamp}"));
        let on_deep = "deep = { path = \"../deep\" }\n";
        let app_dependencies = format!(
            "middle = {{ path = \"../middle\" }}\n{}",
            if direct { on_deep } else { "" }
        );
        for (package, file, source, dependencies) in [
            ("app", "main.rs", format!("{LOCAL}{app}"), app_dependencies),
            ("middle", "lib.rs", middle.to_string(), on_deep.to_string()),
            (
                "deep",
                "lib.rs",
                format!("{DEEP}{deep_extra}"),
                String::new(),
            ),
        ] {
            let source_dir = root.join(package).join("src");
            fs::create_dir_all(&source_dir).expect("create package");
            fs::write(source_dir.join(file), source).expect("write source");
            let workspace = if package == "app" {
                "\n[workspace]\n"
            } else {
                ""
            };
            fs::write(
                root.join(package).join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{package}\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\
                     {workspace}\n[dependencies]\n{dependencies}"
                ),
            )
            .expect("write manifest");
        }
        let mut options = AnalyzeOptionsInput {
            dir: root.join("app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security-deps".to_string(),
            include_dependencies: true,
            ..AnalyzeOptionsInput::default()
        };
        change(&mut options);
        let report = analyze(options).expect("analysis succeeds");
        Self { root, report }
    }

    /// The edges that lead into `deep` from any crate, as `(target, type)`.
    fn edges_into_deep(&self) -> Vec<(String, String)> {
        let graph = self.report.call_graph.as_ref().expect("a call graph");
        let mut edges: Vec<(String, String)> = graph
            .edges
            .iter()
            .map(|edge| (graph.target_name(edge).to_string(), edge.call_type.clone()))
            .filter(|(target, _)| target.starts_with("deep::"))
            .collect();
        edges.sort();
        edges.dedup();
        edges
    }

    fn slices(&self) -> usize {
        self.report
            .data_flow
            .as_ref()
            .map_or(0, |flow| flow.slices.len())
    }

    #[track_caller]
    fn assert_unreached(&self) {
        assert_eq!(self.edges_into_deep(), Vec::new());
        assert_eq!(self.slices(), 0);
    }

    /// The method runs, and the flow behind it is reported.
    #[track_caller]
    fn assert_reached(&self) {
        let edges = self.edges_into_deep();
        assert!(
            edges.iter().any(|(target, _)| target == "deep::danger"),
            "{edges:?}"
        );
        assert_eq!(self.slices(), 1);
    }

    /// The call types of the edges from one of the application's functions to
    /// its own method.
    fn local_call_types(&self) -> Vec<String> {
        let graph = self.report.call_graph.as_ref().expect("a call graph");
        graph
            .edges
            .iter()
            .filter(|edge| graph.target_name(edge) == "app::Local::frobnicate")
            .map(|edge| edge.call_type.clone())
            .collect()
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// A call on a value no type is inferred for.
const UNTYPED_LOCAL_CALL: &str = "let l = Local; (0..1).for_each(|_| l.frobnicate());";

const UNUSED: &str = "pub fn used() -> u32 { 1 }\npub fn unused() { deep::danger(); }\n";

#[test]
fn a_method_name_alone_does_not_reach_an_unused_dependency() {
    let case = Case::new(
        "unused",
        &format!("fn main() {{ middle::used(); {UNTYPED_LOCAL_CALL} }}"),
        UNUSED,
        "",
        false,
    );
    case.assert_unreached();
    // The workspace candidate keeps its edge and its call type.
    assert_eq!(case.local_call_types(), vec!["static-overapprox"]);
}

#[test]
fn a_private_import_of_an_uncalled_function_does_not_reach_a_dependency() {
    Case::new(
        "private-import",
        &format!("fn main() {{ middle::used(); {UNTYPED_LOCAL_CALL} }}"),
        "use deep::Remote;\npub fn used() -> u32 { 1 }\npub fn unused() { Remote.frobnicate(); }\n",
        "",
        false,
    )
    .assert_unreached();
}

#[test]
fn an_unread_dependency_body_does_not_reach_further_by_name() {
    // The lighter tier reads no dependency body, and the same rule holds for
    // the direct dependency no code names.
    let case = Case::with_options(
        "light",
        &format!("fn main() {{ {UNTYPED_LOCAL_CALL} }}"),
        UNUSED,
        "",
        true,
        |options| options.data_flow_mode = "security".to_string(),
    );
    case.assert_unreached();
}

#[test]
fn elements_of_a_returned_container_are_typed() {
    // `deep` is used here, so a call matched by name would keep its edge.
    let case = Case::new(
        "elements",
        "fn mk() -> Vec<Local> { vec![Local] }
struct Holder { queue: Vec<Local> }
impl Holder { fn go(&self) { self.queue.iter().for_each(|x| x.frobnicate()); } }
fn main() {
    deep::other();
    mk().iter().for_each(|x| x.frobnicate());
    let y = mk().pop().unwrap();
    y.frobnicate();
    let v = mk();
    v.iter().filter(|_| true).for_each(|z| z.frobnicate());
    Holder { queue: mk() }.go();
}",
        UNUSED,
        "pub fn other() {}\n",
        true,
    );
    assert_eq!(
        case.edges_into_deep(),
        vec![("deep::other".to_string(), "static".to_string())]
    );
    assert_eq!(case.local_call_types(), vec!["receiver-typed"; 4]);
    assert_eq!(case.slices(), 0);
}

#[test]
fn an_undecided_receiver_keeps_the_edge_into_a_crate_the_application_uses() {
    let case = Case::new(
        "undecided",
        &format!("fn main() {{ deep::other(); {UNTYPED_LOCAL_CALL} }}"),
        UNUSED,
        "pub fn other() {}\n",
        true,
    );
    case.assert_reached();
    assert!(case.edges_into_deep().contains(&(
        "deep::Remote::frobnicate".to_string(),
        "static-overapprox".to_string()
    )));
}

#[test]
fn a_value_a_dependency_returns_reaches_it() {
    Case::new(
        "returned",
        "fn main() { let m = deep::make(); (0..1).for_each(|_| m.frobnicate()); }",
        UNUSED,
        "pub fn make() -> Remote { Remote }\n",
        true,
    )
    .assert_reached();
}

#[test]
fn a_reexported_type_reaches_the_crate_that_declares_it() {
    Case::new(
        "reexport",
        "fn main() { let b = middle::Remote; (0..1).for_each(|_| b.frobnicate()); }",
        "pub use deep::Remote;\n",
        "",
        false,
    )
    .assert_reached();
}

#[test]
fn a_trait_method_a_dependency_type_implements_reaches_it() {
    Case::new(
        "trait-impl",
        "use middle::Run;\nfn main() { let r = middle::boxed(); (0..1).for_each(|_| r.go()); }",
        "pub trait Run { fn go(&self); }
impl Run for deep::Remote { fn go(&self) { self.frobnicate(); } }
pub fn boxed() -> Box<dyn Run> { Box::new(deep::Remote) }
",
        "",
        false,
    )
    .assert_reached();
}

#[test]
fn a_crate_used_by_a_called_dependency_function_is_reached() {
    Case::new(
        "through",
        "fn main() { middle::go(); }",
        "use deep::Remote;
pub fn go() { let v = vec![Remote]; v.iter().for_each(|x| x.frobnicate()); }
",
        "",
        false,
    )
    .assert_reached();
}

/// A call whose candidates include a method of `middle` and one of `deep`.
const CALL_ON_MIDDLE: &str = "let b = middle::get(); (0..1).for_each(|_| b.frobnicate());";
const MIDDLE_TYPE: &str = "pub struct Own;
impl Own { pub fn frobnicate(&self) {} }
pub fn get() -> Own { Own }
";

#[test]
fn a_provided_trait_method_counts_as_unread_code() {
    // The body of `start` has no record, so what it uses is not known.
    Case::new(
        "provided",
        &format!(
            "use middle::Go;\nimpl Go for Local {{}}\nfn main() {{ Local::start(); {CALL_ON_MIDDLE} }}"
        ),
        &format!("{MIDDLE_TYPE}pub trait Go {{ fn start() {{ deep::Remote.frobnicate(); }} }}\n"),
        "",
        false,
    )
    .assert_reached();
}

#[test]
fn a_formatting_impl_counts_without_a_call() {
    Case::new(
        "display",
        &format!("fn main() {{ println!(\"{{}}\", middle::Own); {CALL_ON_MIDDLE} }}"),
        &format!(
            "{MIDDLE_TYPE}impl std::fmt::Display for Own {{
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {{
        deep::Remote.frobnicate();
        f.write_str(\"own\")
    }}
}}
"
        ),
        "",
        false,
    )
    .assert_reached();
}

#[test]
fn a_macro_a_dependency_exports_reaches_what_it_expands_to() {
    Case::new(
        "macro",
        "fn main() { let b = middle::mk!(); (0..1).for_each(|_| b.frobnicate()); }",
        "#[doc(hidden)]
pub mod __private { pub use deep as inner; }
#[macro_export]
macro_rules! mk { () => { $crate::__private::inner::Remote } }
",
        "",
        false,
    )
    .assert_reached();
}
