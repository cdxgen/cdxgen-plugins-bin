//! Which crate, and which part of the build, the evidence of a report names.
//!
//! The reports are read as JSON, the way a consumer reads them.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use pretty_assertions::assert_eq;
use serde_json::Value;

use super::{AnalyzeOptionsInput, analyze};

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// A directory of packages, removed at the end of the test.
struct Project {
    root: PathBuf,
}

impl Project {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "rusi-attribution-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).expect("create project");
        Self { root }
    }

    fn file(self, path: &str, text: &str) -> Self {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().expect("a parent")).expect("create directory");
        fs::write(path, text).expect("write file");
        self
    }

    /// A package in `dir`; `manifest` follows its `[package]` table.
    fn package(self, dir: &str, name: &str, version: &str, manifest: &str) -> Self {
        self.file(
            &format!("{dir}/Cargo.toml"),
            &format!(
                "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2021\"\n{manifest}"
            ),
        )
    }

    /// The application, which is its own workspace.
    fn app(self, dependencies: &str, main: &str) -> Self {
        self.package(
            "app",
            "app",
            "1.0.0",
            &format!("[workspace]\n[features]\noff = []\n{dependencies}"),
        )
        .file("app/src/main.rs", main)
    }

    fn report(&self) -> Report {
        self.report_with(false)
    }

    fn report_with(&self, include_dependencies: bool) -> Report {
        let report = analyze(AnalyzeOptionsInput {
            dir: self.root.join("app"),
            call_graph_mode: "static".to_string(),
            data_flow_mode: "security".to_string(),
            include_dependencies,
            no_cache: true,
            ..AnalyzeOptionsInput::default()
        })
        .expect("analysis succeeds");
        Report(serde_json::to_value(report).expect("a JSON report"))
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Report(Value);

impl Report {
    fn node(&self, id: &Value) -> &Value {
        self.0["call_graph"]["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .find(|node| node["id"] == *id)
            .expect("the edge's node")
    }

    /// Every edge as `caller -> target purl`, sorted, for targets that end
    /// with `target`.
    fn calls(&self, target: &str) -> Vec<String> {
        let mut calls: Vec<String> = self.0["call_graph"]["edges"]
            .as_array()
            .expect("edges")
            .iter()
            .filter_map(|edge| {
                let node = self.node(&edge["target_id"]);
                let name = node["qualified_name"].as_str().expect("a name");
                name.ends_with(target).then(|| {
                    let caller = &self.node(&edge["source_id"])["qualified_name"];
                    format!(
                        "{} -> {name} {}",
                        caller.as_str().expect("a caller"),
                        node["purl"].as_str().expect("a purl")
                    )
                })
            })
            .collect();
        calls.sort();
        calls
    }

    /// The files whose edges, usages and flows carry the mark, and those with
    /// evidence that does not.
    fn marked_files(&self, kind: &str) -> (Vec<String>, Vec<String>) {
        let (mut marked, mut unmarked) = (Vec::new(), Vec::new());
        let items = match kind {
            "edges" => &self.0["call_graph"]["edges"],
            "usages" => &self.0["usages"],
            _ => &self.0["data_flow"]["slices"],
        };
        for item in items.as_array().expect("a list") {
            let file = match kind {
                "edges" => &self.node(&item["source_id"])["file_path"],
                "usages" => &item["position"]["filename"],
                _ => self.0["data_flow"]["nodes"]
                    .as_array()
                    .expect("nodes")
                    .iter()
                    .find(|node| node["id"] == item["source_id"])
                    .map(|node| &node["position"]["filename"])
                    .expect("the slice's source"),
            };
            let file = file.as_str().expect("a file").to_string();
            match item.get("cfgDisabled") {
                Some(value) => {
                    assert_eq!(*value, Value::Bool(true));
                    marked.push(file);
                }
                None => unmarked.push(file),
            }
        }
        for files in [&mut marked, &mut unmarked] {
            files.sort();
            files.dedup();
        }
        (marked, unmarked)
    }
}

const OPEN: &str = "pub fn open() {}\n";

#[test]
fn a_renamed_dependency_has_the_purl_of_its_package() {
    let report = Project::new()
        .package("engine", "search-engine", "1.2.3", "")
        .file("engine/src/lib.rs", OPEN)
        .app(
            "[dependencies]\nrx = { package = \"search-engine\", path = \"../engine\" }\n",
            "fn main() { rx::open(); }\n",
        )
        .report();
    assert_eq!(
        report.calls("::open"),
        ["app::main -> rx::open pkg:cargo/search-engine@1.2.3"]
    );
}

#[test]
fn a_library_named_unlike_its_package_has_the_purl_of_the_package() {
    let report = Project::new()
        .package("pki", "rustls-pki", "0.103.0", "[lib]\nname = \"pki\"\n")
        .file("pki/src/lib.rs", OPEN)
        .app(
            "[dependencies]\nrustls-pki = { path = \"../pki\" }\n",
            "extern crate pki as keys;\nfn main() { pki::open(); keys::open(); }\n",
        )
        .report();
    assert_eq!(
        report.calls("::open"),
        [
            "app::main -> keys::open pkg:cargo/rustls-pki@0.103.0",
            "app::main -> pki::open pkg:cargo/rustls-pki@0.103.0",
        ]
    );
}

#[test]
fn two_versions_in_one_package_are_told_apart() {
    let report = Project::new()
        .package("one", "store", "1.0.0", "")
        .file("one/src/lib.rs", OPEN)
        .package("two", "store", "2.0.0", "")
        .file("two/src/lib.rs", OPEN)
        .app(
            "[dependencies]\nstore = { path = \"../two\" }\n\
             store_old = { package = \"store\", path = \"../one\" }\n",
            "fn main() { store::open(); store_old::open(); }\n",
        )
        .report();
    assert_eq!(
        report.calls("::open"),
        [
            "app::main -> store::open pkg:cargo/store@2.0.0",
            "app::main -> store_old::open pkg:cargo/store@1.0.0",
        ]
    );
}

#[test]
fn one_name_that_two_packages_resolve_differently_gives_two_nodes() {
    let report = Project::new()
        .package("one", "store", "1.0.0", "")
        .file("one/src/lib.rs", OPEN)
        .package("two", "store", "2.0.0", "")
        .file("two/src/lib.rs", OPEN)
        .file(
            "app/Cargo.toml",
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n",
        )
        .package(
            "app/a",
            "a",
            "0.1.0",
            "[dependencies]\nstore = { path = \"../../one\" }\n",
        )
        .file("app/a/src/lib.rs", "pub fn run() { store::open(); }\n")
        .package(
            "app/b",
            "b",
            "0.1.0",
            "[dependencies]\nstore = { path = \"../../two\" }\n",
        )
        .file("app/b/src/lib.rs", "pub fn run() { store::open(); }\n")
        .report();
    assert_eq!(
        report.calls("::open"),
        [
            "a::run -> store::open pkg:cargo/store@1.0.0",
            "b::run -> store::open pkg:cargo/store@2.0.0",
        ]
    );
}

#[test]
fn a_name_that_is_no_dependency_has_no_purl() {
    let report = Project::new()
        .app(
            "",
            "enum Time { At(u32) }\nfn main() { let _ = Time::At(1); let _ = u64::from(1u8); }\n",
        )
        .report();
    assert_eq!(report.calls("Time::At"), ["app::main -> Time::At "]);
    assert_eq!(report.calls("u64::from"), ["app::main -> u64::from "]);
}

#[test]
fn a_dependency_that_is_not_resolved_has_a_purl_without_a_version() {
    let report = Project::new()
        .package("pack", "archive-tool", "3.0.0", "")
        .file("pack/src/lib.rs", OPEN)
        .app(
            "pack = [\"dep:tar\"]\n[dependencies]\n\
             tar = { package = \"archive-tool\", path = \"../pack\", optional = true }\n",
            "#[cfg(feature = \"pack\")] mod unpack;\nfn main() {}\n",
        )
        .file("app/src/unpack.rs", "pub fn run() { tar::open(); }\n")
        .report();
    assert_eq!(
        report.calls("::open"),
        ["app::unpack::run -> tar::open pkg:cargo/archive-tool"]
    );
}

const READ_AND_RUN: &str = "pub fn run() {
    let command = std::env::var(\"X\").unwrap();
    std::process::Command::new(\"sh\").arg(\"-c\").arg(command).spawn().unwrap();
}
";

#[test]
fn evidence_of_files_that_a_cfg_turns_off_is_marked() {
    let report = Project::new()
        .app(
            "",
            "#[cfg(test)] mod checks;\n\
             #[cfg(feature = \"off\")] mod extra;\n\
             #[cfg(any())] mod never;\n\
             #[cfg(test)] mod inline { mod deep; }\n\
             mod gated;\n\
             mod active;\n\
             fn main() { active::run(); }\n",
        )
        .file("app/src/checks.rs", &format!("mod nested;\n{READ_AND_RUN}"))
        .file("app/src/checks/nested.rs", READ_AND_RUN)
        .file("app/src/extra.rs", READ_AND_RUN)
        .file("app/src/never.rs", READ_AND_RUN)
        .file("app/src/inline/deep.rs", READ_AND_RUN)
        .file(
            "app/src/gated.rs",
            &format!("#![cfg(test)]\n{READ_AND_RUN}"),
        )
        .file("app/src/active.rs", READ_AND_RUN)
        .file("app/src/stray.rs", READ_AND_RUN)
        .report();
    let disabled = [
        "src/checks.rs",
        "src/checks/nested.rs",
        "src/extra.rs",
        "src/gated.rs",
        "src/inline/deep.rs",
        "src/never.rs",
    ];
    for (kind, enabled) in [
        (
            "edges",
            &["src/active.rs", "src/main.rs", "src/stray.rs"][..],
        ),
        (
            "usages",
            &["src/active.rs", "src/main.rs", "src/stray.rs"][..],
        ),
        ("slices", &["src/active.rs", "src/stray.rs"][..]),
    ] {
        let (marked, unmarked) = report.marked_files(kind);
        assert_eq!(marked, disabled, "{kind}");
        assert_eq!(unmarked, enabled, "{kind}");
    }
}

/// Each platform gate comes with its opposite, so that one of the two is
/// foreign on any host.
#[test]
fn the_mark_does_not_depend_on_the_platform_of_the_scan() {
    let mut project = Project::new().app(
        "",
        "#[cfg(windows)] mod win;\n\
         #[cfg(not(windows))] mod not_win;\n\
         #[cfg(feature = \"off\")] mod feature;\n\
         #[cfg(all(windows, feature = \"off\"))] mod win_feature;\n\
         #[cfg(all(not(windows), feature = \"off\"))] mod not_win_feature;\n\
         #[cfg(windows)] mod win_inline { mod deep; #[cfg(test)] mod checks; }\n\
         #[cfg(not(windows))] mod not_win_inline { mod deep; #[cfg(test)] mod checks; }\n\
         mod inner_win;\n\
         mod inner_not_win;\n\
         #[cfg_attr(windows, path = \"path_win.rs\")]\n\
         #[cfg_attr(not(windows), path = \"path_not_win.rs\")]\n\
         mod by_path;\n\
         #[cfg(test)] mod checks;\n\
         fn main() {}\n",
    );
    for (file, head) in [
        ("win", "mod below;\n#[cfg(test)] mod checks;"),
        ("win/below", ""),
        ("win/checks", ""),
        ("not_win", "mod below;\n#[cfg(test)] mod checks;"),
        ("not_win/below", ""),
        ("not_win/checks", ""),
        ("feature", ""),
        ("win_feature", ""),
        ("not_win_feature", ""),
        ("win_inline/deep", ""),
        ("win_inline/checks", ""),
        ("not_win_inline/deep", ""),
        ("not_win_inline/checks", ""),
        ("inner_win", "#![cfg(windows)]"),
        ("inner_not_win", "#![cfg(not(windows))]"),
        ("path_win", ""),
        ("path_not_win", ""),
        // Platform gates inside a module that is off everywhere.
        (
            "checks",
            "#[cfg(windows)] mod win;\n#[cfg(not(windows))] mod not_win;\n\
             #[cfg_attr(windows, path = \"checks/sys_win.rs\")] mod sys;",
        ),
        ("checks/win", ""),
        ("checks/not_win", ""),
        ("checks/sys", ""),
        ("checks/sys_win", ""),
    ] {
        project = project.file(
            &format!("app/src/{file}.rs"),
            &format!("{head}\n{READ_AND_RUN}"),
        );
    }
    let report = project.report();
    for kind in ["edges", "usages", "slices"] {
        let (marked, unmarked) = report.marked_files(kind);
        assert_eq!(
            marked,
            [
                "src/checks.rs",
                "src/checks/not_win.rs",
                "src/checks/sys.rs",
                "src/checks/sys_win.rs",
                "src/checks/win.rs",
                "src/feature.rs",
                "src/not_win/checks.rs",
                "src/not_win_feature.rs",
                "src/not_win_inline/checks.rs",
                "src/win/checks.rs",
                "src/win_feature.rs",
                "src/win_inline/checks.rs",
            ],
            "{kind}"
        );
        assert_eq!(
            unmarked,
            [
                "src/inner_not_win.rs",
                "src/inner_win.rs",
                "src/not_win.rs",
                "src/not_win/below.rs",
                "src/not_win_inline/deep.rs",
                "src/path_not_win.rs",
                "src/path_win.rs",
                "src/win.rs",
                "src/win/below.rs",
                "src/win_inline/deep.rs",
            ],
            "{kind}"
        );
    }
}

/// With `--deps` the resolve graph is that of the host, which lacks the
/// features another platform's dependencies turn on.
#[test]
fn a_feature_that_one_platform_turns_on_is_not_off_everywhere() {
    let project = Project::new()
        .file(
            "app/Cargo.toml",
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n",
        )
        .package(
            "app/a",
            "a",
            "0.1.0",
            "[target.'cfg(windows)'.dependencies]\n\
             b = { path = \"../b\", features = [\"win\"] }\n\
             [target.'cfg(not(windows))'.dependencies]\n\
             b = { path = \"../b\", features = [\"other\"] }\n",
        )
        .file("app/a/src/lib.rs", "")
        .package(
            "app/b",
            "b",
            "0.1.0",
            "[features]\nwin = [\"more\"]\nmore = []\nother = []\noff = []\n",
        )
        .file(
            "app/b/src/lib.rs",
            "#[cfg(feature = \"more\")] mod more;\n\
             #[cfg(feature = \"other\")] mod other;\n\
             #[cfg(feature = \"off\")] mod off;\n",
        )
        .file("app/b/src/more.rs", READ_AND_RUN)
        .file("app/b/src/other.rs", READ_AND_RUN)
        .file("app/b/src/off.rs", READ_AND_RUN);
    for include_dependencies in [false, true] {
        let (marked, unmarked) = project
            .report_with(include_dependencies)
            .marked_files("usages");
        assert_eq!(marked, ["b/src/off.rs"], "{include_dependencies}");
        assert_eq!(
            unmarked,
            ["b/src/more.rs", "b/src/other.rs"],
            "{include_dependencies}"
        );
    }
}

#[test]
fn a_file_that_an_active_module_also_names_is_not_marked() {
    let shared =
        "#[path = \"shared.rs\"] mod one;\n#[cfg(test)] #[path = \"shared.rs\"] mod two;\n";
    let report = Project::new()
        .app(
            "",
            &format!("#[cfg(test)] mod checks;\n{shared}fn main() {{}}\n"),
        )
        .file(
            "app/src/checks.rs",
            "#[path = \"shared.rs\"] mod again;\npub fn run() { again::run(); }\n",
        )
        .file("app/src/shared.rs", READ_AND_RUN)
        .report();
    let (marked, unmarked) = report.marked_files("usages");
    assert_eq!(marked, ["src/checks.rs"]);
    assert_eq!(unmarked, ["src/shared.rs"]);
}

/// A crate with types whose methods the tests call.
const GRID: &str = "use std::io::Write;
pub mod outer;
pub struct Grid<T>(pub Vec<T>);
impl<T> Grid<T> {
    pub fn new() -> Self { Grid(Vec::new()) }
    pub fn open(_: &str) -> Result<Grid<T>, String> { Err(String::new()) }
    pub fn cells() -> Vec<T> { Vec::new() }
    pub fn insert_row(&mut self, _: T) {}
    fn hidden(&self) {}
    pub fn clear(&mut self) {}
}
pub trait Shape { fn area(&self) -> u32; fn twice(&self) -> u32 { self.area() * 2 } }
impl<T> Shape for Grid<T> { fn area(&self) -> u32 { 1 } }
impl<T> Write for Grid<T> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> { Ok(data.len()) }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}
#[cfg(feature = \"core\")]
pub trait Write { fn write_all(&mut self, _: &[u8]) {} }
";

/// The calls of the application's `main.rs` that end with `target`.
fn grid_calls(main: &str, target: &str) -> Vec<String> {
    Project::new()
        .package("grid", "grid-types", "0.2.4", "[features]\ncore = []\n")
        .file("grid/src/lib.rs", GRID)
        .file("grid/src/outer.rs", "")
        .app(
            "[dependencies]\ngrid = { package = \"grid-types\", path = \"../grid\" }\n",
            &format!("{main}\nfn main() {{}}\n"),
        )
        .report()
        .calls(target)
}

const INSERT_ROW: &str = "app::add -> grid::Grid::insert_row pkg:cargo/grid-types@0.2.4";

#[test]
fn a_method_on_a_local_with_a_written_type_names_the_crate_of_the_type() {
    for code in [
        "fn add(grid: &mut grid::Grid<u32>) { grid.insert_row(1); }",
        "use grid::Grid;\nfn add(mut table: Grid<u32>) { table.insert_row(1); }",
        "use grid::Grid as Table;\nfn add(table: &mut Box<Table<u32>>) { table.insert_row(1); }",
        "fn add() { let mut table: grid::Grid<u32> = Default::default(); table.insert_row(1); }",
        "use grid::Grid;\nfn add() { let mut table = Grid::new(); table.insert_row(1); }",
        "fn add() { let mut table = grid::Grid::<u32>::open(\"x\").unwrap(); table.insert_row(1); }",
        "fn add() { let mut table = grid::Grid::new(); if true { table.insert_row(1); } }",
        // A local type with a method of the same name does not change it.
        "struct Local;\nimpl Local { fn insert_row(&mut self, _: u32) {} }\n\
         fn add(table: &mut grid::Grid<u32>) { table.insert_row(1); }",
    ] {
        assert_eq!(grid_calls(code, "insert_row"), [INSERT_ROW], "{code}");
    }
}

#[test]
fn a_method_on_a_local_whose_type_is_not_certain_names_no_crate() {
    for code in [
        // Another binding hides the typed one.
        "fn add(table: grid::Grid<u32>, other: Vec<u32>) { let table = other; table.insert_row(1); }",
        "fn add(table: grid::Grid<u32>) { for table in [1] { table.insert_row(1); } }",
        "fn add(table: grid::Grid<u32>) { let run = |table| table.insert_row(1); run(1); }",
        "fn add(table: grid::Grid<u32>) { if let Some(table) = Some(1) { table.insert_row(1); } }",
        "fn add(table: grid::Grid<u32>) { match 1 { table => table.insert_row(1) } }",
        // The constructor returns something else.
        "fn add() { let table = grid::Grid::<u32>::cells(); table.insert_row(1); }",
        "fn add() { let table = grid::Grid::<u32>::open(\"x\"); table.insert_row(1); }",
        "fn add() { let table = grid::Grid::<u32>::new().unwrap(); table.insert_row(1); }",
        // The name of the type is declared here.
        "struct Grid;\nfn add(table: Grid) { table.insert_row(1); }",
        "use grid::Grid;\nfn add<Grid>(table: Grid) { table.insert_row(1); }",
        // The crate does not declare the type.
        "fn add(table: grid::Other) { table.insert_row(1); }",
    ] {
        let calls = grid_calls(code, "insert_row");
        assert!(
            !calls.is_empty() && calls.iter().all(|call| call.ends_with(' ')),
            "{code}: {calls:?}"
        );
    }
}

#[test]
fn a_method_the_crate_does_not_implement_on_the_type_names_no_crate() {
    for (code, method) in [
        // The trait of the caller adds the method.
        (
            "trait Extra { fn extra(&self); }\nimpl Extra for grid::Grid<u32> { fn extra(&self) {} }\n\
             fn add(table: grid::Grid<u32>) { table.extra(); }",
            "extra",
        ),
        // The crate's trait of that method is not in scope.
        (
            "trait Other { fn area(&self) -> u32; }\nimpl Other for grid::Grid<u32> { fn area(&self) -> u32 { 2 } }\n\
             fn add(table: grid::Grid<u32>) { table.area(); }",
            "area",
        ),
        (
            "fn add(table: grid::Grid<u32>) { table.hidden(); }",
            "hidden",
        ),
        // The standard library provides this one, although the crate declares
        // a trait of the same name.
        (
            "use std::io::Write;\nfn add(mut table: grid::Grid<u32>) { table.write_all(b\"x\"); }",
            "write_all",
        ),
        // The pointer is cloned, not the value.
        (
            "use std::sync::Arc;\nfn add(table: Arc<grid::Grid<u32>>) { table.clone(); }",
            "clone",
        ),
    ] {
        let calls = grid_calls(code, method);
        assert!(!calls.is_empty(), "{code}");
        assert!(
            calls.iter().all(|call| !call.contains("grid-types")),
            "{code}: {calls:?}"
        );
    }
}

#[test]
fn a_trait_method_counts_when_the_trait_is_in_scope() {
    let code = "use grid::{Grid, Shape};\n\
                fn add(table: &Grid<u32>) { table.area(); table.twice(); }";
    assert_eq!(
        grid_calls(code, "::area"),
        ["app::add -> grid::Grid::area pkg:cargo/grid-types@0.2.4"]
    );
    assert_eq!(
        grid_calls(code, "::twice"),
        ["app::add -> grid::Grid::twice pkg:cargo/grid-types@0.2.4"]
    );
}
