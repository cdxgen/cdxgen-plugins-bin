//! What the types of the dependencies' sources cannot tell: the limits that
//! keep the analysis from growing without end, and the calls that stay without
//! a crate because another one might be right.

use pretty_assertions::assert_eq;

use super::crate_attribution_tests::{Project, Report};

/// A type of `depa` with a method of its own.
const A: &str = "pub struct A; impl A { pub fn go(&self) {} pub fn me(self) -> A { self } }\n";

/// An application with the dependencies `depa` and `depb`. The second one
/// depends on the first.
fn crates(depa: &str, depb: &str, main: &str) -> Report {
    Project::new()
        .package("depa", "depa", "1.0.0", "")
        .file("depa/src/lib.rs", depa)
        .package(
            "depb",
            "depb",
            "1.0.0",
            "[dependencies]\ndepa = { path = \"../depa\" }\n",
        )
        .file("depb/src/lib.rs", depb)
        .app(
            "[dependencies]\ndepa = { path = \"../depa\" }\ndepb = { path = \"../depb\" }\n",
            &format!("{main}\nfn main() {{}}\n"),
        )
        .report()
}

/// The names that the calls of `go` lead to, without those of `main`.
fn go(report: &Report) -> Vec<String> {
    let calls = report.calls("go");
    calls
        .iter()
        .filter_map(|call| Some(call.split_once(" -> ")?.1.trim_end().to_string()))
        .collect()
}

const INHERENT: &str = "depa::A::go pkg:cargo/depa@1.0.0";

#[test]
fn macros_that_invoke_each_other_end() {
    let circle = "macro_rules! p { () => { q!(); mod x { r!(); } } }\n\
                  macro_rules! q { () => { p!(); } }\n\
                  macro_rules! r { () => { p!(); q!(); } }\np!();\n";
    let mut growing = String::from("macro_rules! x0 { () => { pub struct X; pub struct Y; } }\n");
    for at in 1..30 {
        let inner = format!("x{}!();", at - 1).repeat(8);
        growing += &format!("macro_rules! x{at} {{ () => {{ {inner} }} }}\n");
    }
    growing += "x29!();\n";
    for macros in [circle, &growing] {
        let main = "fn f(a: depa::A) { a.go(); }";
        assert_eq!(go(&crates(&format!("{A}{macros}"), "", main)), [INHERENT]);
        let own = format!("{macros}\n{main}");
        assert_eq!(go(&crates(A, "", &own)), [INHERENT]);
    }
}

#[test]
fn a_type_that_grows_ends() {
    for (name, items, body) in [
        ("tuples", "", format!("let x = (1u8, 2u8); {} x.go();", "let x = (x, x, x, x);".repeat(14))),
        ("options", "", format!("let x = 1u8; {}", "let x = Some(x);".repeat(2000))),
        ("alias", "type B = (B, B, B, B, B, B, B, B); fn g(x: B) { x.go(); }", String::new()),
        (
            "aliases",
            "type B0 = u8; type B1 = (B0, B0, B0, B0, B0, B0, B0, B0); type B2 = (B1, B1, B1, B1, B1, B1, B1, B1);
             type B3 = (B2, B2, B2, B2, B2, B2, B2, B2); type B4 = (B3, B3, B3, B3, B3, B3, B3, B3);
             type B5 = (B4, B4, B4, B4, B4, B4, B4, B4); type B6 = (B5, B5, B5, B5, B5, B5, B5, B5);
             type B7 = (B6, B6, B6, B6, B6, B6, B6, B6); type B8 = (B7, B7, B7, B7, B7, B7, B7, B7);
             fn g(x: B8) { x.0.go(); }",
            String::new(),
        ),
        (
            "defaults",
            "struct W<T = W>(T); struct V<A = V, B = V, C = V, D = V>(A, B, C, D);
             fn g(x: W, y: V) { x.go(); y.go(); }",
            String::new(),
        ),
        (
            "projection",
            "trait D { type T; } struct S;
             impl D for S { type T = (<S as D>::T, <S as D>::T, <S as D>::T, <S as D>::T, <S as D>::T, <S as D>::T); }
             fn g(x: <S as D>::T) { x.go(); }",
            String::new(),
        ),
        (
            "deref",
            "struct W<T>(T);
             impl<T> std::ops::Deref for W<T> { type Target = W<(T, T, T, T, T, T, T, T, T, T, T, T, T, T, T, T)>;
                 fn deref(&self) -> &Self::Target { loop {} } }
             fn g(x: W<u8>) { x.go(); }",
            String::new(),
        ),
    ] {
        let main = format!("{items}\nfn f(a: depa::A) {{ {body} a.go(); }}");
        let calls = go(&crates(A, "", &main));
        assert!(calls.contains(&INHERENT.to_string()), "{name}: {calls:?}");
        assert!(calls.iter().all(|call| call == INHERENT || call == "go"), "{name}: {calls:?}");
    }
}

#[test]
fn supertraits_that_meet_again_are_asked_once() {
    let mut traits = String::from("pub trait X0 {} pub trait Y0 {}\n");
    for at in 1..60 {
        let before = at - 1;
        for name in ["X", "Y"] {
            traits += &format!("pub trait {name}{at}: X{before} + Y{before} {{}}\n");
        }
    }
    traits += "pub trait Z: Z + Z + Z + Z + Z + Z + Z + Z {}\n";
    let main = "use depa::*;\nfn f(x: &dyn X59, z: &dyn Z, a: A) { x.none(); z.none(); a.go(); }";
    assert_eq!(go(&crates(&format!("{A}{traits}"), "", main)), [INHERENT]);
}

/// Like [`crates`], with `depa` depending on `depb`.
fn crates_back(depa: &str, depb: &str, main: &str) -> Report {
    Project::new()
        .package(
            "depa",
            "depa",
            "1.0.0",
            "[dependencies]\ndepb = { path = \"../depb\" }\n",
        )
        .file("depa/src/lib.rs", depa)
        .package("depb", "depb", "1.0.0", "")
        .file("depb/src/lib.rs", depb)
        .app(
            "[dependencies]\ndepa = { path = \"../depa\" }\ndepb = { path = \"../depb\" }\n",
            &format!("{main}\nfn main() {{}}\n"),
        )
        .report()
}

/// The types behind the calls of `go`, without what names no crate.
fn owners(report: &Report) -> Vec<String> {
    go(report)
        .into_iter()
        .filter(|call| call.contains("pkg:cargo/dep"))
        .map(|call| call.split("::go ").next().unwrap_or_default().to_string())
        .collect()
}

/// A trait of `depb` with a method `go` for every type.
const FOR_ALL: &str = "pub trait Go { fn go(&self) {} } impl<T> Go for T {}";

const NONE: [&str; 0] = [];

#[test]
fn a_function_that_the_scan_leaves_out_keeps_the_place_of_another_crate_empty() {
    let main = "use depb::Go;\nfn f() { depa::A.go(); }";
    for depa in [
        "pub struct A; const _: () = { impl A { pub fn go(&self) {} } };",
        "pub struct A; pub fn init() { impl A { pub fn go(&self) {} } }",
        "pub struct A; pub static S: u8 = { impl crate::A { pub fn go(&self) {} } 0 };",
    ] {
        assert_eq!(owners(&crates(depa, FOR_ALL, main)), NONE, "{depa}");
        let explicit = "pub trait Go { fn go(&self); } impl Go for depa::A { fn go(&self) {} }";
        assert_eq!(owners(&crates(depa, explicit, main)), NONE, "{depa}");
    }
}

#[test]
fn an_impl_block_under_another_name_is_found() {
    let main = "use depb::Go;\nfn f() { depa::A.go(); }";
    for depa in [
        "pub mod inner { pub struct A; } pub use inner::A; mod x { use crate::inner::A as T; impl T { pub fn go(&self) {} } }",
        "pub struct A; type B = A; mod x { use super::B as C; impl C { pub fn go(&self) {} } }",
    ] {
        assert_eq!(owners(&crates(depa, FOR_ALL, main)), ["depa::A"], "{depa}");
    }
    let depa = "pub struct A; pub use inner::A as Z; mod inner { pub struct A; } impl Z { pub fn go(&self) {} }";
    let main = "use depb::Go;\nfn f(z: &depa::Z) { z.go(); }";
    assert_eq!(owners(&crates(depa, FOR_ALL, main)), ["depa::Z"]);
}

#[test]
fn a_path_with_a_trait_means_the_function_of_the_trait() {
    let depa = "pub struct A; pub struct X; impl X { pub fn go(&self) {} } impl A { pub fn make(&self) -> X { X } }";
    let depb = "pub struct Y; impl Y { pub fn go(&self) {} } pub trait Make { fn make(&self) -> Y; } \
                impl Make for depa::A { fn make(&self) -> Y { Y } }";
    let main = "fn f() { let y = <depa::A as depb::Make>::make(&depa::A); y.go(); }";
    assert_eq!(owners(&crates(depa, depb, main)), ["depb::Y"]);
    let depa = "pub struct A; impl A { pub fn new() -> depb::B { depb::B } pub fn go(&self) {} } \
                pub trait N { fn new() -> Self; } impl N for A { fn new() -> A { A } }";
    let depb = "pub struct B; impl B { pub fn go(&self) {} }";
    let main = "use depa::N;\nfn f() { <depa::A as N>::new().go(); }";
    assert_eq!(owners(&crates_back(depa, depb, main)), ["depa::A"]);
    let main = "use depa::N;\nfn f() { depa::A::new().go(); }";
    assert_eq!(owners(&crates_back(depa, depb, main)), ["depb::B"]);
}

const B: &str = "pub struct B; impl B { pub fn go(&self) {} }\n";

#[test]
fn one_of_several_impl_blocks_is_only_chosen_when_it_is_certain() {
    let get = "pub trait Get<T> { fn get(&self) -> T; } pub struct S; pub struct A; impl A { pub fn go(&self) {} }\n\
               impl Get<A> for S { fn get(&self) -> A { A } } impl Get<depb::B> for S { fn get(&self) -> depb::B { depb::B } }";
    for (main, right) in [
        (
            "use depa::Get;\nfn f() { <depa::S as Get<depb::B>>::get(&depa::S).go(); }",
            vec!["depb::B"],
        ),
        (
            "use depa::Get;\nfn f() { Get::<depb::B>::get(&depa::S).go(); }",
            vec!["depb::B"],
        ),
        (
            "use depa::Get;\nfn f() { let x: depb::B = depa::S.get(); x.go(); }",
            vec!["depb::B"],
        ),
        (
            "use depa::Get;\nfn g(_: &depb::B) {} fn f() { let x = depa::S.get(); g(&x); x.go(); }",
            vec![],
        ),
    ] {
        assert_eq!(owners(&crates_back(get, B, main)), right, "{main}");
    }
    let as_ref = "pub struct S; pub struct A; impl A { pub fn go(&self) {} }\n\
                  impl AsRef<A> for S { fn as_ref(&self) -> &A { &A } } \
                  impl AsRef<depb::B> for S { fn as_ref(&self) -> &depb::B { &depb::B } }";
    let main = "fn f() { <depa::S as AsRef<depb::B>>::as_ref(&depa::S).go(); let x: &depb::B = depa::S.as_ref(); x.go(); }";
    assert_eq!(owners(&crates_back(as_ref, B, main)), ["depb::B"; 2]);
    let numbers = "pub struct Bx<T>(pub T); pub struct A; impl A { pub fn go(&self) {} }\n\
                   impl Bx<u8> { pub fn mk(&self) -> A { A } } impl Bx<u16> { pub fn mk(&self) -> depb::B { depb::B } }";
    let main = "fn f() { let n = 2; let y = depa::Bx(n); let _z: u16 = n; y.mk().go(); }";
    assert_eq!(owners(&crates_back(numbers, B, main)), NONE);
    let main = "fn f() { depa::Bx(2u16).mk().go(); }";
    assert_eq!(owners(&crates_back(numbers, B, main)), ["depb::B"]);
}

#[test]
fn a_branch_that_never_returns_has_no_type() {
    let depa = "pub struct A; impl A { pub fn go(&self) {} } pub fn mk() -> A { A }";
    for body in [
        "let a = match o { None => { std::process::exit(1); } Some(a) => a };",
        "let a = if o.is_none() { usage(); } else { depa::mk() };",
        "let a = if o.is_none() { panic!(\"no\"); } else { depa::mk() };",
        "let a = match o { None => { eprintln!(\"no\"); std::process::exit(1) } Some(a) => a };",
        "let a = match o { None => { log(); return; } Some(a) => a };",
        "let a = match o { None => unreachable!(), Some(a) => a };",
        "let a = match o { None => { use std::process::exit as leave; leave(1); } Some(a) => a };",
    ] {
        let main = format!(
            "use depb::Go;\nfn log() {{}}\nfn usage() -> ! {{ std::process::exit(2) }}\n\
             fn f(o: Option<depa::A>) {{ {body} a.go(); }}"
        );
        assert_eq!(owners(&crates(depa, FOR_ALL, &main)), ["depa::A"], "{body}");
    }
    // An unknown function may be one that never returns.
    let main = "use depb::Go;\nfn f(o: Option<depa::A>, stop: impl Stop) { let a = match o { None => { stop.now(); } Some(a) => a }; a.go(); }\n\
                trait Stop { fn now(&self) -> !; }";
    assert_eq!(owners(&crates(depa, FOR_ALL, main)), ["depa::A"]);
}

#[test]
fn a_name_that_a_macro_may_bind_again_is_unknown() {
    let depb = "pub struct B; impl B { pub fn go(&self) {} }\n\
                #[macro_export] macro_rules! rebind { ($x:ident) => { let $x = $crate::B; } }\n\
                #[macro_export] macro_rules! deeper { ($x:ident) => { $crate::rebind!($x); } }\n\
                #[macro_export] macro_rules! print { ($($x:tt)*) => { let line = stringify!($($x)*); drop(line); } }\n\
                #[macro_export] macro_rules! same { ($x:expr) => { if !($x.0 == 1) { } if $x.0 != (1) { panic!() } } }";
    for (macro_name, right) in [
        ("rebind", vec![]),
        ("deeper", vec![]),
        ("print", vec!["depa::A"]),
        ("same", vec!["depa::A"]),
    ] {
        let main = format!("fn f() {{ let x = depa::A; depb::{macro_name}!(x); x.go(); }}");
        assert_eq!(
            owners(&crates(
                "pub struct A; impl A { pub fn go(&self) {} }",
                depb,
                &main
            )),
            right,
            "{macro_name}"
        );
    }
    let main = "macro_rules! own { ($x:ident) => { let $x = depb::B; } }\nfn f() { let x = depa::A; own!(x); x.go(); }";
    assert_eq!(
        owners(&crates(
            "pub struct A; impl A { pub fn go(&self) {} }",
            depb,
            main
        )),
        NONE
    );
}

#[test]
fn a_private_field_and_a_struct_with_named_fields_stand_back() {
    let depa = "pub struct W { item: X, t: Inner } pub struct Inner { pub item: depb::B } pub struct X; impl X { pub fn go(&self) {} }\n\
                impl std::ops::Deref for W { type Target = Inner; fn deref(&self) -> &Inner { &self.t } }\n\
                pub fn w() -> W { W { item: X, t: Inner { item: depb::B } } }";
    let main = "fn f() { depa::w().item.go(); }";
    assert_eq!(owners(&crates_back(depa, B, main)), ["depb::B"]);
    let depa = "pub struct Thing { pub x: u8 } impl Thing { pub fn go(&self) {} } pub fn Thing() -> depb::B { depb::B }";
    let main = "use depa::Thing;\nfn f() { Thing().go(); }";
    assert_eq!(owners(&crates_back(depa, B, main)), ["depb::B"]);
}

#[test]
fn an_impl_block_that_a_macro_fills_may_have_every_function() {
    let depa = "pub trait Run { fn go(&self) {} fn other(&self) {} }";
    let main = "use depa::Run;\nmacro_rules! mk { ($n:ident) => { fn $n(&self) {} } }\n\
                struct S;\nimpl Run for S { mk!(go); }\nfn f() { S.go(); }";
    assert_eq!(owners(&crates(depa, "", main)), NONE);
    let main = "use depa::Run;\nstruct S;\nimpl Run for S { depb::mk!(); }\nfn f() { S.go(); }";
    let depb = "#[macro_export] macro_rules! mk { () => { fn go(&self) {} } }";
    assert_eq!(owners(&crates(depa, depb, main)), NONE);
}

#[test]
fn a_method_is_looked_up_by_value_before_it_is_by_reference() {
    let depa = "pub struct A; impl A { pub fn go(&self) {} }";
    let by_value = "pub trait Go { fn go(self); } impl Go for depa::A { fn go(self) {} }";
    let main = "use depb::Go;\nfn f() { let a = depa::A; a.go(); }";
    assert_eq!(owners(&crates(depa, by_value, main)), ["depb::Go"]);
    let depb = "pub struct R; impl R { pub fn go(&self) {} } pub trait Mk { fn mk(self) -> R; } impl Mk for depa::A { fn mk(self) -> R { R } }";
    let made = "pub struct A; impl A { pub fn go(&self) {} pub fn mk(&self) -> A { A } }";
    let main = "use depb::Mk;\nfn f(a: depa::A) { a.mk().go(); }";
    assert_eq!(owners(&crates(made, depb, main)), ["depb::R"]);
    // `&A` has the inherent method by value.
    let main = "use depb::Mk;\nfn f(a: &depa::A) { a.mk().go(); }";
    assert_eq!(owners(&crates(made, depb, main)), ["depa::A"]);
    let made = "pub struct A; impl A { pub fn go(&self) {} pub fn mk(&mut self) -> A { A } }";
    let depb = "pub struct R; impl R { pub fn go(&self) {} } pub trait Mk { fn mk(&self) -> R; } impl Mk for depa::A { fn mk(&self) -> R { R } }";
    let main = "use depb::Mk;\nfn f(mut a: depa::A) { a.mk().go(); }";
    assert_eq!(owners(&crates(made, depb, main)), ["depb::R"]);
    let depb = "pub trait Go { fn go(&self); } impl Go for &depa::A { fn go(&self) {} }";
    let main = "use depb::Go;\nfn f() { let r = &&depa::A; r.go(); }";
    assert_eq!(owners(&crates(depa, depb, main)), ["depb::Go"]);
}

#[test]
fn a_trait_under_another_name_reaches_the_functions_of_the_workspace() {
    let depa = "pub trait Run { fn go(&self); }";
    let main = "mod x { use depa::Run as Runner; pub struct S; impl Runner for S { fn go(&self) {} } }\n\
                mod y { pub trait Run { fn go(&self); } impl Run for u8 { fn go(&self) {} } }\n\
                use depa::Run;\nfn generic<R: Run>(r: &R) { r.go(); }\nfn object(r: &dyn Run) { r.go(); }\n\
                fn direct() { x::S.go(); }";
    let own = "app::x::<impl Runner for app::x::S>::go pkg:cargo/app@1.0.0";
    assert_eq!(
        crates(depa, "", main).calls("::go"),
        ["direct", "generic", "object"].map(|caller| format!("app::{caller} -> {own}"))
    );
}

/// The files that the report says are not read, with the message.
fn unread(report: &Report) -> Vec<(String, String)> {
    let diagnostics = report.0["diagnostics"].as_array().expect("diagnostics");
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_string();
    diagnostics
        .iter()
        .filter(|diagnostic| diagnostic["kind"] == "parse")
        .map(|diagnostic| (text(&diagnostic["file_path"]), text(&diagnostic["message"])))
        .collect()
}

/// Code of each shape that is nested deeper than the stack allows.
fn deep_code() -> Vec<String> {
    let nested = |open: &str, middle: &str, close: &str, count: usize| {
        format!("{}{middle}{}", open.repeat(count), close.repeat(count))
    };
    vec![
        nested("{", "", "}", 20_000),
        format!("let x = {};", nested("(", "1", ")", 20_000)),
        format!("let x = 1{};", " + 1".repeat(40_000)),
        format!("let x = {};", nested("f(", "1", ")", 20_000)),
        format!("let x = {}1;", "|a, b| ".repeat(20_000)),
        format!("let x: {};", nested("Vec<u8, ", "u8", ">", 20_000)),
        format!("let x: {}u8;", "fn() -> ".repeat(20_000)),
        format!("if a {{}}{}", " else if a {}".repeat(40_000)),
        format!("let x = a{};", "[0]".repeat(40_000)),
    ]
}

#[test]
fn a_file_that_is_nested_too_deeply_is_skipped_with_a_diagnostic() {
    for code in deep_code() {
        let shape = &code[..30];
        let report = Project::new()
            .package("depa", "depa", "1.0.0", "")
            .file("depa/src/lib.rs", A)
            .app(
                "[dependencies]\ndepa = { path = \"../depa\" }\n",
                "mod deep;\nfn f(a: depa::A) { a.go(); }\nfn main() {}\n",
            )
            .file("app/src/deep.rs", &format!("fn g() {{ {code} }}\n"))
            .report();
        assert_eq!(go(&report), [INHERENT], "{shape}");
        let [(path, message)] = &unread(&report)[..] else {
            panic!("one file is not read: {shape}");
        };
        assert_eq!(path, "src/deep.rs");
        assert!(message.ends_with("the code is nested too deeply"));
    }
}

#[test]
fn a_dependency_that_is_nested_too_deeply_is_known_in_part() {
    let list = format!("{}u8{}", "Vec<".repeat(20_000), ">".repeat(20_000));
    let sum = format!("0{}", " + 1".repeat(60_000));
    for deep in [
        format!("pub struct Deep({list});"),
        format!("pub struct Deep([u8; {sum}]);"),
    ] {
        let main = "use depb::Go;\nfn f(b: depa::B) { b.go(); }\nfn g(a: depa::A) { a.go(); }";
        let depa = format!("{A}pub struct B;\nmod deep;\n");
        let report = Project::new()
            .package("depa", "depa", "1.0.0", "")
            .file("depa/src/lib.rs", &depa)
            // The method that the call of `f` means.
            .file(
                "depa/src/deep.rs",
                &format!("{deep}\nimpl crate::B {{ pub fn go(&self) {{}} }}\n"),
            )
            .package("depb", "depb", "1.0.0", "")
            .file("depb/src/lib.rs", FOR_ALL)
            .app(
                "[dependencies]\ndepa = { path = \"../depa\" }\ndepb = { path = \"../depb\" }\n",
                &format!("{main}\nfn main() {{}}\n"),
            )
            .report();
        assert_eq!(owners(&report), ["depa::A"], "{}", &deep[..20]);
        let message = "src/deep.rs of the dependency depa is not read for its types: \
                       the code is nested too deeply";
        let expected = ("src/deep.rs".to_string(), message.to_string());
        assert_eq!(unread(&report), [expected]);
    }
}

#[test]
fn a_macro_that_writes_nested_code_is_not_expanded() {
    let main = format!(
        "macro_rules! sum {{ ($($n:literal)*) => {{ fn total() -> u64 {{ 0 $(+ $n)* }} }} }}\n\
         sum!({});\nfn f(a: depa::A) {{ a.go(); }}",
        "1 ".repeat(16_000)
    );
    let report = crates(A, "", &main);
    assert_eq!(go(&report), [INHERENT]);
    let diagnostics = report.0["diagnostics"].to_string();
    assert!(diagnostics.contains("or the code it writes, nests deeper"));
}

#[test]
fn a_long_chain_of_calls_is_read_in_full() {
    let main = |calls: usize| format!("fn f(a: depa::A) {{ a{}.go(); }}", ".me()".repeat(calls));
    let report = crates(A, "", &main(600));
    assert_eq!(go(&report), [INHERENT]);
    let usages = report.0["usages"].as_array().expect("usages");
    let texts: Vec<&str> = usages
        .iter()
        .filter_map(|usage| usage["properties"]["receiver"].as_str())
        .collect();
    assert_eq!(texts.len(), 601);
    // The receiver of each call has the calls before it, up to a limit.
    assert_eq!(
        texts.iter().map(|text| text.matches("me").count()).max(),
        Some(256)
    );
}

#[test]
fn a_library_outside_of_its_package_is_read_by_its_modules_only() {
    let report = Project::new()
        .package(
            "depa",
            "depa",
            "1.0.0",
            "[lib]\npath = \"../shared/lib.rs\"\n",
        )
        .file("shared/lib.rs", "mod inner; pub use inner::A;")
        .file("shared/inner.rs", A)
        // Not a file of the library.
        .file(
            "shared/other/deep.rs",
            &format!("fn g() {{ {} }}", deep_code()[0]),
        )
        .app(
            "[dependencies]\ndepa = { path = \"../depa\" }\n",
            "fn f(a: depa::A) { a.go(); }\nfn main() {}\n",
        )
        .report();
    assert_eq!(go(&report), [INHERENT]);
    assert_eq!(unread(&report), []);
}

#[test]
fn a_dependency_with_a_very_large_file_is_known_in_part() {
    let large = format!(
        "//{}\nimpl crate::B {{ pub fn go(&self) {{}} }}\n",
        "x".repeat(4 << 20)
    );
    let report = Project::new()
        .package("depa", "depa", "1.0.0", "")
        .file("depa/src/lib.rs", "pub struct B;\nmod large;\n")
        .file("depa/src/large.rs", &large)
        .package("depb", "depb", "1.0.0", "")
        .file("depb/src/lib.rs", FOR_ALL)
        .app(
            "[dependencies]\ndepa = { path = \"../depa\" }\ndepb = { path = \"../depb\" }\n",
            "use depb::Go;\nfn f(b: depa::B) { b.go(); }\nfn main() {}\n",
        )
        .report();
    assert_eq!(owners(&report), NONE);
    assert!(unread(&report)[0].1.ends_with("the file is too large"));
}

#[test]
fn only_traits_that_code_can_name_are_listed_for_the_standard_library() {
    let private = [
        "ArcEqIdent",
        "AsInner",
        "BoxIter",
        "FuseImpl",
        "PanicPayload",
        "SourceIter",
        "SpecExtend",
        "SpecFromIter",
        "ZipImpl",
    ];
    let listed = &crate::typed_receivers::STD_TRAIT_FUNCTIONS;
    assert!(listed.contains_key("Iterator"));
    assert_eq!(private.map(|of| listed.contains_key(of)), [false; 9]);
}

#[test]
fn aliases_that_mean_each_other_end() {
    let depa = format!(
        "{A}pub type X<T> = Y<Vec<T>>; pub type Y<T> = X<Option<T>>; pub use e::E as F;\n\
         pub type Other = F; pub mod e {{ pub enum E {{ One(crate::A) }} }}"
    );
    let main = "fn f(x: depa::X<u8>) { x.go(); depa::X::go(); }\n\
                fn g(e: depa::Other) { if let depa::Other::One(a) = e { a.go(); } }";
    let path = "depa::X::go pkg:cargo/depa@1.0.0";
    assert_eq!(go(&crates(&depa, "", main)), [path, "go", INHERENT]);
}
