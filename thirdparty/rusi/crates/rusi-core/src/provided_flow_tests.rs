//! Data flow through the bodies that a trait of the workspace provides, and the
//! macros that may implement such a trait.

use pretty_assertions::assert_eq;

use super::crate_attribution_tests::{Project, Report};

const TRAITS: &str = r#"
use std::process::Command;
trait Step {
    fn need(&self, cmd: &str);
    fn need_read(&self) -> String;
    fn text(&self) -> String;
    fn run(&self, cmd: &str) { Command::new(cmd).status(); }
    fn chain(&self, cmd: &str) { Command::new(cmd).status(); }
    fn fetch(&self) -> String { std::env::var("CMD").unwrap() }
    fn pass(&self, cmd: String) -> String { let kept = cmd; kept }
    fn fill(&self, to: &mut String) { *to = std::env::var("CMD").unwrap(); }
    fn give(&self, cmd: &str) { self.need(cmd); }
    fn obtain(&self) -> String { self.need_read() }
    fn twice(&self, cmd: &str) { self.run(cmd); }
    fn go(&self) { Command::new(self.text()).status(); }
    fn made(cmd: &str) where Self: Sized { Command::new(cmd).status(); }
    fn made_read() -> String where Self: Sized { std::env::var("CMD").unwrap() }
}
struct One { cmd: String }
impl Step for One {
    fn need(&self, cmd: &str) { Command::new(cmd).status(); }
    fn need_read(&self) -> String { std::env::var("CMD").unwrap() }
    fn text(&self) -> String { self.cmd.clone() }
}
trait Wait {
    async fn later(&self, cmd: &str) { Command::new(cmd).status(); }
    async fn later_read(&self) -> String { std::env::var("CMD").unwrap() }
    fn future(&self, cmd: String) -> impl Future<Output = ()> { async move { Command::new(cmd).status(); } }
}
impl Wait for One {}
trait Exec: AsRef<std::ffi::OsStr> { fn exec(&self) { Command::new(self.as_ref()).status(); } }
impl Exec for String {}
"#;

fn app(code: &str) -> Report {
    Project::new()
        .app("", &format!("{code}\nfn main() {{}}\n"))
        .report()
}

/// The functions in which data of the environment reaches a command.
fn flows(report: &Report) -> Vec<String> {
    let slices = report.0["data_flow"]["slices"].as_array().expect("slices");
    let mut found: Vec<String> = slices
        .iter()
        .filter(|slice| {
            slice["source_category"] == "env" && slice["sink_category"] == "process-exec"
        })
        .map(|slice| {
            slice["sink_function"]
                .as_str()
                .expect("a name")
                .replace("app::", "")
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

/// Writes the body for each way to hold a value with the trait, and checks that
/// each of the functions has its flow.
fn check_receivers(of_trait: &str, can_be_object: bool, uses: &[(&str, &str)]) {
    let mut code = TRAITS.to_string();
    let mut expected = Vec::new();
    for (name, body) in uses {
        let keyword = if body.contains(".await") {
            "async fn"
        } else {
            "fn"
        };
        for (kind, generics, ty) in [
            ("concrete", "", "One".to_string()),
            ("argument", "", format!("impl {of_trait}")),
            ("generic", "<T: XX>", "T".to_string()),
            ("reference", "<T: XX>", "&T".to_string()),
            ("object", "", format!("&dyn {of_trait}")),
            ("boxed", "", format!("Box<dyn {of_trait}>")),
        ] {
            if ty.contains("dyn") && !can_be_object {
                continue;
            }
            let generics = generics.replace("XX", of_trait);
            code += &format!(
                "{keyword} {name}_{kind}{generics}(x: {ty}) {{ let a = std::env::var(\"CMD\").unwrap(); {body} }}\n"
            );
            expected.push(format!("{name}_{kind}"));
        }
    }
    expected.sort();
    let found = flows(&app(&code));
    let found: Vec<String> = found
        .into_iter()
        .filter(|name| expected.contains(name))
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn arguments_flow_into_a_provided_body() {
    // `chain` is also a method of `Iterator`.
    check_receivers(
        "Step",
        true,
        &[("run", "x.run(&a);"), ("chain", "x.chain(&a);")],
    );
}

#[test]
fn a_provided_body_returns_what_it_reads_and_what_it_is_given() {
    check_receivers(
        "Step",
        true,
        &[
            ("fetch", "Command::new(x.fetch()).status();"),
            ("pass", "Command::new(x.pass(a)).status();"),
            (
                "fill",
                "let mut to = String::new(); x.fill(&mut to); Command::new(to).status();",
            ),
        ],
    );
}

#[test]
fn a_provided_body_calls_the_methods_of_the_type() {
    check_receivers(
        "Step",
        true,
        &[
            ("give", "x.give(&a);"),
            ("obtain", "Command::new(x.obtain()).status();"),
            ("twice", "x.twice(&a);"),
        ],
    );
}

#[test]
fn an_async_provided_body_has_its_flows() {
    check_receivers(
        "Wait",
        false,
        &[
            ("later", "x.later(&a).await;"),
            ("later_read", "Command::new(x.later_read().await).status();"),
            ("future", "x.future(a).await;"),
        ],
    );
}

#[test]
fn the_receiver_flows_into_a_provided_body() {
    let report = app(&format!(
        r#"{TRAITS}
fn string() {{ let a = std::env::var("CMD").unwrap(); a.exec(); }}
fn string_path() {{ let a = std::env::var("CMD").unwrap(); Exec::exec(&a); }}
fn known() {{ let x = One {{ cmd: std::env::var("CMD").unwrap() }}; x.go(); }}
fn object() {{ let x: Box<dyn Step> = Box::new(One {{ cmd: std::env::var("CMD").unwrap() }}); x.go(); }}
"#
    ));
    assert_eq!(flows(&report), ["known", "object", "string", "string_path"]);
}

#[test]
fn provided_associated_functions_have_their_flows() {
    let code = TRAITS.to_string()
        + r#"
fn of_type() { let a = std::env::var("CMD").unwrap(); One::made(&a); }
fn of_param<T: Step>() { let a = std::env::var("CMD").unwrap(); T::made(&a); }
fn qualified<T: Step>() { let a = std::env::var("CMD").unwrap(); <T as Step>::made(&a); }
fn qualified_type() { let a = std::env::var("CMD").unwrap(); <One as Step>::made(&a); }
fn method(x: &One) { let a = std::env::var("CMD").unwrap(); Step::run(x, &a); }
fn method_of_param<T: Step>(x: &T) { let a = std::env::var("CMD").unwrap(); Step::run(x, &a); }
fn out_of_type() { Command::new(One::made_read()).status(); }
fn out_of_param<T: Step>() { Command::new(T::made_read()).status(); }
"#;
    assert_eq!(
        flows(&app(&code)),
        [
            "method",
            "method_of_param",
            "of_param",
            "of_type",
            "out_of_param",
            "out_of_type",
            "qualified",
            "qualified_type",
        ]
    );
}

#[test]
fn only_a_call_that_may_run_the_provided_body_has_its_flow() {
    let report = app(r#"
use std::process::Command;
trait Step {
    fn run(&self, cmd: &str) { Command::new(cmd).status(); }
    fn quiet(&self, cmd: &str) { drop(cmd.len()); }
}
struct Bare; struct Own; struct Other;
impl Step for Bare {}
impl Step for Own {
    fn run(&self, cmd: &str) { drop(cmd.len()); }
    fn quiet(&self, cmd: &str) { Command::new(cmd).status(); }
}
impl Other { fn run(&self, cmd: &str) { drop(cmd.len()); } }
fn provided() { let a = std::env::var("CMD").unwrap(); Bare.run(&a); }
fn written() { let a = std::env::var("CMD").unwrap(); Own.run(&a); }
fn inherent() { let a = std::env::var("CMD").unwrap(); Other.run(&a); }
fn provided_quiet() { let a = std::env::var("CMD").unwrap(); Bare.quiet(&a); }
fn written_quiet() { let a = std::env::var("CMD").unwrap(); Own.quiet(&a); }
fn both() { let a = std::env::var("CMD").unwrap(); Bare.quiet("ls"); Own.quiet(&a); }
fn object(x: &dyn Step) { let a = std::env::var("CMD").unwrap(); x.quiet(&a); }
"#);
    assert_eq!(
        flows(&report),
        ["both", "object", "provided", "written_quiet"]
    );
}

#[test]
fn a_macro_on_a_type_may_leave_the_method_out() {
    let steps = |on_type: &str, macros: &str| {
        Project::new()
            .package("app/steps", "steps", "1.0.0", "[lib]\nproc-macro = true\n")
            .file("app/steps/src/lib.rs", macros)
            .app(
                "[dependencies]\nsteps = { path = \"steps\" }\n",
                &format!(
                    "trait Step {{ fn name(&self) -> u32 {{ 1 }} }}\n\
                     struct Two;\nimpl Step for Two {{ fn name(&self) -> u32 {{ 2 }} }}\n\
                     {on_type} struct One;\n\
                     fn object(step: &dyn Step) {{ step.name(); }}\nfn main() {{}}\n"
                ),
            )
            .report()
            .calls("app::Step::name")
            .len()
    };
    let writes = |of_trait: &str| {
        format!(
            "use quote::quote;\n\
             #[proc_macro_derive(AutoStep)] pub fn auto(input: TokenStream) -> TokenStream {{ expand(input) }}\n\
             fn expand(input: TokenStream) -> TokenStream {{ quote! {{ impl<T: Other> {of_trait} for #name {{}} }} }}\n"
        )
    };
    let derived = "#[derive(steps::AutoStep)]";
    assert_eq!(steps(derived, &writes("app::Step")), 1);
    assert_eq!(steps(derived, &writes("#path")), 1);
    assert_eq!(steps(derived, &writes("Other")), 0);
    assert_eq!(steps("", &writes("app::Step")), 0);
    assert_eq!(steps("#[delegate(Step)]", ""), 1);
    assert_eq!(steps("#[derive(Debug)]", ""), 0);
}
