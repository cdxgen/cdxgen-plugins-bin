//! Which crate a method call names when its receiver has no written type: the
//! types that the sources of the workspace and of its dependencies declare
//! lead to it.

use pretty_assertions::assert_eq;

use super::crate_attribution_tests::{Project, Report};

const GRID: &str = r#"
use std::collections::HashMap;
use std::fmt;

pub mod error {
    #[derive(Debug)]
    pub struct Error;
    impl Error { pub fn code(&self) -> u32 { 1 } }
}
pub use error::Error;
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Clone, Default)]
pub struct Table { rows: Vec<Row>, pub head: Row }
#[derive(Debug, Clone, Default)]
pub struct Row { cells: Vec<u32> }

impl Table {
    pub fn open(_: &str) -> Result<Self> { Ok(Self::default()) }
    pub async fn fetch(_: &str) -> Result<Table> { Ok(Table::default()) }
    pub fn first(&self) -> Option<&Row> { self.rows.first() }
    pub fn rows(&self) -> Rows<'_> { Rows { rows: &self.rows, at: 0 } }
    pub fn named(&self) -> HashMap<String, Row> { HashMap::new() }
    pub fn find(&self, _: u32) -> std::result::Result<Row, Error> { Err(Error) }
    pub fn each<F: FnMut(&Row)>(&self, mut run: F) { self.rows.iter().for_each(|row| run(row)); }
    pub fn width(&self) -> usize { 0 }
}
impl Row {
    pub fn width(&self) -> usize { self.cells.len() }
    pub fn wide(self, _: usize) -> Self { self }
}
pub struct Rows<'t> { rows: &'t [Row], at: usize }
impl<'t> Iterator for Rows<'t> {
    type Item = &'t Row;
    fn next(&mut self) -> Option<Self::Item> { self.at += 1; self.rows.get(self.at - 1) }
}
impl fmt::Display for Row {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result { Ok(()) }
}

/// A table that is written back.
pub struct Sheet { table: Table }
impl Sheet { pub fn new() -> Self { Sheet { table: Table::default() } } }
impl std::ops::Deref for Sheet {
    type Target = Table;
    fn deref(&self) -> &Table { &self.table }
}

/// Something that a macro writes.
macro_rules! marker {
    (pub struct $name:ident;) => {
        pub struct $name(u32);
        impl $name { pub fn bits(&self) -> u32 { self.0 } }
    };
}
marker! { pub struct Flag; }
impl Row { pub fn flag(&self) -> Flag { Flag(0) } }

/// Reads a value with a function.
pub trait Reader: Sized {
    type Output;
    fn run(self, text: &str) -> Self::Output;
}
impl<F, T> Reader for F where F: FnOnce(&str) -> Result<T> {
    type Output = T;
    fn run(self, text: &str) -> T { self(text).unwrap() }
}
pub fn read_with<F: Reader>(reader: F) -> Result<F::Output> { Ok(reader.run("")) }

/// Is told about the parts of a table.
pub trait Visit {
    fn visit_row(&mut self, _: &Row) {}
    fn visit_table(&mut self, table: &Table) { table.each(|row| self.visit_row(row)); }
}
"#;

/// An application that depends on `grid`.
fn grid(main: &str) -> Report {
    Project::new()
        .package("grid", "grid", "2.0.0", "")
        .file("grid/src/lib.rs", GRID)
        .app("[dependencies]\ngrid = { path = \"../grid\" }\n", main)
        .report()
}

#[test]
fn a_chain_has_the_types_that_the_functions_return() {
    let report = grid(
        r#"
use grid::Table;
fn load() -> Option<Table> { None }
fn chain() { Table::open("a").unwrap().first().unwrap().width(); }
fn question() -> Result<(), grid::Error> {
    let table = Table::open("a")?;
    table.first().expect("a row").width();
    Ok(())
}
fn mapped() { let _ = Table::open("a").map_err(|error| error.code()); }
fn own() -> Option<usize> { Some(load()?.width()) }
async fn awaited() -> grid::Result<usize> { Ok(Table::fetch("a").await?.width()) }
fn fallback() { Table::open("a").unwrap_or_default().width(); }
fn main() {}
"#,
    );
    assert_eq!(
        report.calls("::width"),
        [
            "app::awaited -> grid::Table::width pkg:cargo/grid@2.0.0",
            "app::chain -> grid::Row::width pkg:cargo/grid@2.0.0",
            "app::fallback -> grid::Table::width pkg:cargo/grid@2.0.0",
            "app::own -> grid::Table::width pkg:cargo/grid@2.0.0",
            "app::question -> grid::Row::width pkg:cargo/grid@2.0.0",
        ]
    );
    assert_eq!(
        report.calls("::code"),
        ["app::closure_10_48 -> grid::Error::code pkg:cargo/grid@2.0.0"]
    );
}

#[test]
fn a_loop_variable_has_the_type_of_the_items() {
    let report = grid(
        r#"
use grid::{Row, Table};
fn direct(table: &Table) { for row in table.rows() { row.width(); } }
fn counted(table: &Table) { for (_, row) in table.rows().enumerate() { row.width(); } }
fn collected(rows: Vec<Row>) { for row in rows.iter().rev().skip(1) { row.width(); } }
fn keyed(table: &Table) { for (name, row) in &table.named() { name.len(); row.width(); } }
fn taken(rows: &mut Vec<Row>) { while let Some(row) = rows.pop() { row.width(); } }
fn main() {}
"#,
    );
    assert_eq!(
        report.calls("::width"),
        ["collected", "counted", "direct", "keyed", "taken"]
            .map(|caller| format!("app::{caller} -> grid::Row::width pkg:cargo/grid@2.0.0"))
    );
    assert_eq!(report.calls("grid::Row::len"), Vec::<String>::new());
}

#[test]
fn a_pattern_gives_its_names_the_types_of_the_parts() {
    let report = grid(
        r#"
use grid::{Row, Table};
struct Pair { left: Row, right: Option<Row> }
enum Shape { Line(Row), Box { side: Row }, None }
fn matched(table: &Table) {
    match table.find(1) { Ok(row) => { row.width(); } Err(error) => { error.code(); } }
}
fn let_else(table: &Table) { let Some(row) = table.first() else { return }; row.width(); }
fn if_let(table: &Table) { if let Some(row) = table.first() { row.width(); } }
fn structure(pair: Pair) { let Pair { left, right: Some(_) } = pair else { return }; left.width(); }
fn variant(shape: &Shape) {
    match shape { Shape::Line(row) | Shape::Box { side: row } => { row.width(); } Shape::None => {} }
}
fn tuple(table: &Table) { let (count, row) = (1, table.head.clone()); count.max(2); row.width(); }
fn main() {}
"#,
    );
    assert_eq!(
        report.calls("::width"),
        [
            "if_let",
            "let_else",
            "matched",
            "structure",
            "tuple",
            "variant"
        ]
        .map(|caller| format!("app::{caller} -> grid::Row::width pkg:cargo/grid@2.0.0"))
    );
    assert_eq!(
        report.calls("::code"),
        ["app::matched -> grid::Error::code pkg:cargo/grid@2.0.0"]
    );
}

#[test]
fn a_closure_parameter_has_the_type_that_the_function_passes() {
    let report = grid(
        r#"
use grid::{Row, Table};
fn sum(table: &Table) -> usize { table.rows().map(|row| row.width()).sum() }
fn each(table: &Table) { table.each(|row| { row.width(); }); }
fn filtered(rows: Vec<Row>) -> Vec<Row> { rows.into_iter().filter(|row| row.width() > 1).collect() }
fn folded(table: &Table) { table.rows().fold(Row::default(), |all, row| all.wide(row.width())); }
fn optional(table: &Table) { table.first().map(|row| row.width()); }
fn function() { grid::read_with(|text| Table::open(text)).unwrap().width(); }
fn main() {}
"#,
    );
    // A closure is a function of its own, named by its place.
    assert_eq!(
        report.calls("::width"),
        [
            "app::closure_3_51 -> grid::Row::width pkg:cargo/grid@2.0.0",
            "app::closure_4_37 -> grid::Row::width pkg:cargo/grid@2.0.0",
            "app::closure_5_67 -> grid::Row::width pkg:cargo/grid@2.0.0",
            "app::closure_6_62 -> grid::Row::width pkg:cargo/grid@2.0.0",
            "app::closure_7_48 -> grid::Row::width pkg:cargo/grid@2.0.0",
            "app::function -> grid::Table::width pkg:cargo/grid@2.0.0",
        ]
    );
    assert_eq!(
        report.calls("::wide"),
        ["app::closure_6_62 -> grid::Row::wide pkg:cargo/grid@2.0.0"]
    );
}

/// An application with a library `core` in its workspace. Only the library
/// depends on `grid`.
fn workspace(main: &str) -> Report {
    Project::new()
        .package("grid", "grid", "2.0.0", "")
        .file("grid/src/lib.rs", GRID)
        .package(
            "app/core",
            "core-parts",
            "0.1.0",
            "[dependencies]\ngrid = { path = \"../../grid\" }\n",
        )
        .file(
            "app/core/src/lib.rs",
            "pub mod view;\npub use grid::{self, Table};\npub use grid::Row as Line;\n\
             pub fn load() -> grid::Result<Table> { Table::open(\"a\") }\n",
        )
        .file(
            "app/core/src/view.rs",
            "use crate::Table;\npub struct View { pub table: Table, pub lines: Vec<crate::Line> }\n",
        )
        .app("[dependencies]\ncore-parts = { path = \"core\" }\n", main)
        .file(
            "app/src/state.rs",
            "use core_parts::view::View;\npub struct State { pub view: Option<View>, pub inner: Inner }\n\
             pub struct Inner { pub view: View }\n",
        )
        .report()
}

#[test]
fn a_field_of_a_struct_of_another_module_or_crate_has_its_type() {
    let report = workspace(
        r#"
mod state;
use state::State;
fn module(state: &State) { state.inner.view.table.width(); }
fn library(view: &core_parts::view::View) { for line in &view.lines { line.width(); } }
fn optional(state: &State) { if let Some(view) = &state.view { view.table.head.width(); } }
fn main() {}
"#,
    );
    assert_eq!(
        report.calls("::width"),
        [
            "app::library -> grid::Row::width pkg:cargo/grid@2.0.0",
            "app::module -> grid::Table::width pkg:cargo/grid@2.0.0",
            "app::optional -> grid::Row::width pkg:cargo/grid@2.0.0",
        ]
    );
}

#[test]
fn a_type_that_a_library_of_the_workspace_passes_on_keeps_its_crate() {
    let report = workspace(
        r#"
use core_parts::{Line, Table};
fn written(table: &Table) { table.width(); }
fn renamed(line: &Line) { line.width(); }
fn returned() { core_parts::load().unwrap().width(); }
fn through() { core_parts::grid::Row::default().width(); }
fn main() {}
"#,
    );
    let purls: Vec<String> = report
        .calls("::width")
        .iter()
        .map(|call| {
            let (caller, target) = call.split_once(" -> ").expect("an arrow");
            format!("{caller} {}", target.rsplit(' ').next().expect("a purl"))
        })
        .collect();
    assert_eq!(
        purls,
        ["renamed", "returned", "through", "written"]
            .map(|caller| format!("app::{caller} pkg:cargo/grid@2.0.0"))
    );
}

#[test]
fn a_method_behind_deref_belongs_to_the_target() {
    let report = grid(
        r#"
use std::sync::{Arc, Mutex};
use grid::{Sheet, Table};
struct Own(Table);
impl std::ops::Deref for Own { type Target = Table; fn deref(&self) -> &Table { &self.0 } }
fn sheet() { Sheet::new().width(); }
fn own(own: &Own) { own.width(); }
fn locked(table: &Arc<Mutex<Table>>) { table.lock().unwrap().width(); }
fn boxed(table: Box<Sheet>) { for row in table.rows() { row.width(); } }
fn main() {}
"#,
    );
    assert_eq!(
        report.calls("::width"),
        [
            "app::boxed -> grid::Row::width pkg:cargo/grid@2.0.0",
            "app::locked -> grid::Table::width pkg:cargo/grid@2.0.0",
            "app::own -> grid::Table::width pkg:cargo/grid@2.0.0",
            "app::sheet -> grid::Table::width pkg:cargo/grid@2.0.0",
        ]
    );
}

#[test]
fn a_type_that_a_macro_writes_has_the_functions_of_the_macro() {
    let report = grid("fn flag(row: &grid::Row) { row.flag().bits(); }\nfn main() {}\n");
    assert_eq!(
        report.calls("::bits"),
        ["app::flag -> grid::Flag::bits pkg:cargo/grid@2.0.0"]
    );
}

#[test]
fn a_call_that_a_macro_of_the_workspace_writes_names_the_crate() {
    let report = grid(
        r#"
macro_rules! reader {
    ($name:ident, $of:ty) => {
        struct $name;
        impl $name { fn read(&self, value: &$of) -> usize { value.width() } }
    };
}
macro_rules! twice { ($a:expr, $b:expr) => {{ let v = $a; v.width(); let v = $b; v.width() }}; }
reader!(Tables, grid::Table);
reader!(Texts, Text);
struct Text;
impl Text { fn width(&self) -> usize { 0 } }
fn mixed(table: grid::Table) { twice!(table, Text); }
fn main() {}
"#,
    );
    let calls = report.calls("grid::Table::width");
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert!(calls[0].contains("Tables"), "{calls:?}");
}

/// A crate of derives and attribute macros.
fn macros(main: &str, files: &[(&str, &str)]) -> Report {
    let project = Project::new()
        .package("made", "made", "1.1.0", "[lib]\nproc-macro = true\n")
        .file(
            "made/src/lib.rs",
            "use proc_macro::TokenStream;\n\
             #[proc_macro_derive(Encode)]\npub fn encode(_: TokenStream) -> TokenStream { TokenStream::new() }\n\
             #[proc_macro_attribute]\npub fn traced(_: TokenStream, item: TokenStream) -> TokenStream { item }\n",
        )
        .package("other", "other", "1.2.0", "[lib]\nproc-macro = true\n")
        .file(
            "other/src/lib.rs",
            "use proc_macro::TokenStream;\n\
             #[proc_macro_derive(Encode)]\npub fn encode(_: TokenStream) -> TokenStream { TokenStream::new() }\n",
        )
        .app(
            "[dependencies]\nmade = { path = \"../made\" }\nother = { path = \"../other\" }\n",
            main,
        );
    files
        .iter()
        .fold(project, |project, (path, text)| project.file(path, text))
        .report()
}

#[test]
fn a_macro_that_comes_in_indirectly_names_its_crate() {
    let glob = macros(
        "use made::*;\n#[derive(Encode)]\nstruct A;\n#[traced]\nfn main() {}\n",
        &[],
    );
    assert_eq!(
        glob.macro_uses("derive"),
        ["src/main.rs:2 made::Encode pkg:cargo/made@1.1.0 on A"]
    );
    assert_eq!(
        glob.macro_uses("attribute-macro"),
        ["src/main.rs:4 made::traced pkg:cargo/made@1.1.0 on main"]
    );
    let old = macros(
        "#[macro_use]\nextern crate made;\nmod part;\nfn main() {}\n",
        &[("app/src/part.rs", "#[derive(Encode)]\npub struct A;\n")],
    );
    assert_eq!(
        old.macro_uses("derive"),
        ["src/part.rs:1 made::Encode pkg:cargo/made@1.1.0 on A"]
    );
    let prelude = macros(
        "mod prelude;\nmod part;\nfn main() {}\n",
        &[
            ("app/src/prelude.rs", "pub use made::Encode;\n"),
            (
                "app/src/part.rs",
                "use crate::prelude::*;\n#[derive(Encode)]\npub struct A;\n",
            ),
        ],
    );
    assert_eq!(
        prelude.macro_uses("derive"),
        ["src/part.rs:2 made::Encode pkg:cargo/made@1.1.0 on A"]
    );
}

#[test]
fn a_macro_that_two_globs_bring_in_names_no_crate() {
    let report = macros(
        "use made::*;\nuse other::*;\n#[derive(Encode)]\nstruct A;\nfn main() {}\n",
        &[],
    );
    assert_eq!(report.macro_uses("derive"), Vec::<String>::new());
}

#[test]
fn a_method_of_an_uncertain_receiver_names_no_crate() {
    let report = grid(
        r#"
use grid::Table;
struct Text;
impl Text { fn width(&self) -> usize { 0 } }
fn shadowed(table: Table) { let table = Text; table.width(); drop(table); }
fn standard(table: &Table) { Table::open("a").ok().iter().len(); table.named().len(); "1".parse::<u8>().ok(); }
fn unknown(value: &impl Into<Table>) { let _ = value.size_hint(); }
fn local() { struct Table; impl Table { fn width(&self) {} } Table.width(); }
fn main() {}
"#,
    );
    let text = report.0["call_graph"]["nodes"].to_string();
    assert!(text.contains("Table::open"), "{text}");
    for method in [
        "::width",
        "::len",
        "::iter",
        "::parse",
        "::size_hint",
        "::ok",
    ] {
        for call in report.calls(method) {
            assert!(!call.contains("pkg:cargo/grid"), "{call}");
        }
    }
}

#[test]
fn a_trait_object_reaches_the_implementations_of_the_workspace() {
    let report = grid(
        r#"
use grid::{Row, Table, Visit};
struct Count(usize);
impl Visit for Count { fn visit_row(&mut self, _: &Row) { self.0 += 1; } }
struct Other;
impl Other { fn visit_row(&mut self, _: &Row) {} fn visit_table(&mut self, _: &Table) {} }
fn dynamic(visit: &mut dyn Visit, row: &Row) { visit.visit_row(row); }
fn generic<V: Visit>(visit: &mut V, row: &Row) { visit.visit_row(row); }
fn inherited(table: &Table) { let mut count = Count(0); count.visit_table(table); }
fn main() {}
"#,
    );
    let own = "app::<impl Visit for app::Count>::visit_row pkg:cargo/app@1.0.0";
    assert_eq!(
        report.calls("::visit_row"),
        [
            format!("app::dynamic -> {own}"),
            format!("app::generic -> {own}"),
        ]
    );
    assert_eq!(
        report.calls("::visit_table"),
        ["app::inherited -> grid::Visit::visit_table pkg:cargo/grid@2.0.0"]
    );
}

#[test]
fn a_method_does_not_get_the_name_of_an_imported_function() {
    let project = Project::new().package("tools", "tools", "1.0.0", "").file(
        "tools/src/lib.rs",
        "pub fn find(_: &str) {} pub fn entry(_: u8) {} pub fn go(_: u8) {}",
    );
    let project = project.app(
        "[dependencies]\ntools = { path = \"../tools\" }\n",
        r#"
use tools::{entry, find, go};
struct S;
impl S { fn go(&self) {} }
fn text(t: &str) { t.find('x'); }
fn map(m: &mut std::collections::BTreeMap<u8, u8>) { m.entry(1).or_default(); }
fn own(s: &S) { s.go(); }
fn free() { find(""); entry(1); go(2); }
fn given(m: &[u8]) { m.iter().copied().for_each(entry); }
fn main() {}
"#,
    );
    let report = project.report();
    for (target, callers) in [("find", 1), ("entry", 2), ("go", 1)] {
        let calls = report.calls(&format!("tools::{target}"));
        assert_eq!(calls.len(), callers, "{calls:?}");
        assert!(calls.iter().all(|call| !call.starts_with("app::text")));
        assert!(calls.iter().all(|call| !call.starts_with("app::map")));
        assert!(calls.iter().all(|call| !call.starts_with("app::own")));
    }
    assert_eq!(report.calls("app::S::go").len(), 1);
}
