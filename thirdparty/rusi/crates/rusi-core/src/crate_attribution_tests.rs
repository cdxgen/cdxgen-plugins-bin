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
pub(crate) struct Project {
    root: PathBuf,
}

impl Project {
    pub(crate) fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "rusi-attribution-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).expect("create project");
        Self { root }
    }

    pub(crate) fn file(self, path: &str, text: &str) -> Self {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().expect("a parent")).expect("create directory");
        fs::write(path, text).expect("write file");
        self
    }

    /// A package in `dir`; `manifest` follows its `[package]` table.
    pub(crate) fn package(self, dir: &str, name: &str, version: &str, manifest: &str) -> Self {
        self.file(
            &format!("{dir}/Cargo.toml"),
            &format!(
                "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2021\"\n{manifest}"
            ),
        )
    }

    /// The application, which is its own workspace.
    pub(crate) fn app(self, dependencies: &str, main: &str) -> Self {
        self.package(
            "app",
            "app",
            "1.0.0",
            &format!("[workspace]\n[features]\noff = []\n{dependencies}"),
        )
        .file("app/src/main.rs", main)
    }

    pub(crate) fn report(&self) -> Report {
        self.report_with(false)
    }

    fn report_with(&self, include_dependencies: bool) -> Report {
        self.analyze(include_dependencies, false)
    }

    fn analyze(&self, include_dependencies: bool, include_tests: bool) -> Report {
        let report = analyze(AnalyzeOptionsInput {
            dir: self.root.join("app"),
            include_tests,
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

pub(crate) struct Report(pub(crate) Value);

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
    pub(crate) fn calls(&self, target: &str) -> Vec<String> {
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

    /// Every usage of a kind as `file:line name purl`, in the order of the
    /// report, with the item it is on. The purl is that of the macro's crate.
    pub(crate) fn macro_uses(&self, kind: &str) -> Vec<String> {
        let mut uses: Vec<String> = self.0["usages"]
            .as_array()
            .expect("usages")
            .iter()
            .filter(|usage| usage["kind"] == kind)
            .map(|usage| {
                let text = |value: &Value| value.as_str().unwrap_or("-").to_string();
                assert_eq!(
                    usage["purl"], "pkg:cargo/app@1.0.0",
                    "the package that uses it"
                );
                format!(
                    "{}:{} {} {} on {}",
                    text(&usage["position"]["filename"]),
                    usage["position"]["line"],
                    text(&usage["name"]),
                    text(&usage["targetPurl"]),
                    text(&usage["properties"]["item"]),
                )
            })
            .collect();
        uses.sort();
        uses
    }

    /// The files of the report with the kind of target that holds them.
    fn target_kinds(&self) -> Vec<String> {
        self.0["files"]
            .as_array()
            .expect("files")
            .iter()
            .map(|file| {
                format!(
                    "{} {}",
                    file["path"].as_str().expect("a path"),
                    file["targetKind"].as_str().unwrap_or("-")
                )
            })
            .collect()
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
        // No code names this one.
        "src/stray.rs",
    ];
    for (kind, enabled) in [
        ("edges", &["src/active.rs", "src/main.rs"][..]),
        ("usages", &["src/active.rs", "src/main.rs"][..]),
        ("slices", &["src/active.rs"][..]),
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

#[test]
fn a_file_that_some_code_names_without_a_mod_item_is_not_marked() {
    let report = Project::new()
        .app(
            "",
            "macro_rules! module { ($name:ident) => { mod $name; } }\nmodule!(written);\n\
             include!(\"included.rs\");\nfn main() {}\n",
        )
        .file("app/src/written.rs", READ_AND_RUN)
        .file("app/src/included.rs", READ_AND_RUN)
        // Only a file that nothing names mentions this one.
        .file(
            "app/src/alone.rs",
            "pub mod below;\npub fn go() { below::run(); }\n",
        )
        .file("app/src/alone/below.rs", READ_AND_RUN)
        .report();
    let (marked, unmarked) = report.marked_files("usages");
    assert_eq!(marked, ["src/alone.rs", "src/alone/below.rs"]);
    assert_eq!(unmarked, ["src/included.rs", "src/written.rs"]);
}

#[test]
fn a_file_says_which_kind_of_target_holds_it() {
    let project = Project::new()
        .app(
            "",
            "#[cfg(test)] mod checks;\n#[cfg(windows)] mod win;\n\
             #[cfg(not(windows))] mod not_win;\nfn main() {}\n",
        )
        .file("app/src/lib.rs", "pub mod shared;\n")
        .file("app/src/shared.rs", READ_AND_RUN)
        .file("app/src/checks.rs", READ_AND_RUN)
        .file("app/src/win.rs", READ_AND_RUN)
        .file("app/src/not_win.rs", READ_AND_RUN)
        .file("app/src/stray.rs", READ_AND_RUN)
        .file("app/tests/whole.rs", READ_AND_RUN)
        .file("app/benches/speed.rs", READ_AND_RUN)
        .file("app/examples/show.rs", READ_AND_RUN);
    let without_tests = [
        "src/checks.rs test",
        "src/lib.rs lib",
        "src/main.rs bin",
        "src/not_win.rs bin",
        "src/shared.rs lib",
        "src/stray.rs -",
        "src/win.rs bin",
    ];
    assert_eq!(project.report().target_kinds(), without_tests);
    let mut with_tests = vec![
        "benches/speed.rs bench",
        "examples/show.rs example",
        "tests/whole.rs test",
    ];
    with_tests.extend(without_tests);
    with_tests.sort_unstable();
    assert_eq!(project.analyze(false, true).target_kinds(), with_tests);
}

#[test]
fn the_note_about_a_file_says_why_no_build_holds_it() {
    let report = Project::new()
        .app(
            "",
            "#[cfg(test)] mod checks;\n#[cfg(all(windows, not(windows)))] mod never;\n\
             #[cfg(windows)] mod win;\n#[cfg(not(windows))] mod not_win;\nfn main() {}\n",
        )
        .file("app/src/checks.rs", "")
        .file("app/src/never.rs", "")
        .file("app/src/win.rs", "")
        .file("app/src/not_win.rs", "")
        .file("app/src/stray.rs", "")
        .report();
    let notes: Vec<String> = report.0["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .filter(|note| note["kind"] == "module-resolution")
        .map(|note| {
            let message = note["message"].as_str().expect("a message");
            format!(
                "{} {}",
                note["file_path"].as_str().expect("a file"),
                message.split(';').next().expect("a reason")
            )
        })
        .collect();
    let other_platform = if cfg!(windows) { "not_win" } else { "win" };
    let mut expected = vec![
        "src/checks.rs file is left out of the build by a `#[cfg]` on every target".to_string(),
        "src/never.rs file is left out of the build by a `#[cfg]` on every target".to_string(),
        format!(
            "src/{other_platform}.rs file is left out of the build by a `#[cfg]` on this target"
        ),
        "src/stray.rs file is not reachable from any crate root".to_string(),
    ];
    expected.sort();
    let mut notes = notes;
    notes.sort();
    assert_eq!(notes, expected);
}

/// An application with crates that provide derives and attribute macros.
fn macros_app(main: &str) -> Report {
    Project::new()
        .package(
            "errors",
            "this-error",
            "2.0.1",
            "[lib]\nproc-macro = true\n",
        )
        .file("errors/src/lib.rs", "")
        .package("ser", "serial", "1.0.9", "")
        .file("ser/src/lib.rs", "pub trait Serialize {}\n")
        .package("rt", "runtime", "1.5.0", "")
        .file("rt/src/lib.rs", "")
        .app(
            "[dependencies]\nthis-error = { path = \"../errors\" }\n\
             ser = { package = \"serial\", path = \"../ser\" }\nruntime = { path = \"../rt\" }\n",
            main,
        )
        .report()
}

#[test]
fn a_derive_of_a_dependency_names_its_crate() {
    for (main, expected) in [
        (
            "#[derive(Debug, this_error::Error)] enum Failure {}\nfn main() {}",
            &["src/main.rs:1 this_error::Error pkg:cargo/this-error@2.0.1 on Failure"][..],
        ),
        // The derive and the type have the same name, in two namespaces.
        (
            "use this_error::Error;\n#[derive(Error)] enum Error {}\nfn main() {}",
            &["src/main.rs:2 this_error::Error pkg:cargo/this-error@2.0.1 on Error"],
        ),
        // The standard library has a trait of the name, which is no derive.
        (
            "use std::error::Error;\nuse this_error::Error;\n#[derive(Error)] enum E {}\nfn main() {}",
            &["src/main.rs:3 this_error::Error pkg:cargo/this-error@2.0.1 on E"],
        ),
        (
            "use ser::Serialize as Ser;\nfn main() { #[derive(Clone, Ser)] struct Row; }",
            &["src/main.rs:2 ser::Serialize pkg:cargo/serial@1.0.9 on Row"],
        ),
        (
            "#[cfg_attr(not(feature = \"off\"), derive(ser::Serialize))] struct Row;\n\
             #[cfg_attr(feature = \"off\", derive(ser::Serialize))] struct Off;\nfn main() {}",
            &["src/main.rs:1 ser::Serialize pkg:cargo/serial@1.0.9 on Row"],
        ),
    ] {
        assert_eq!(macros_app(main).macro_uses("derive"), expected, "{main}");
    }
}

#[test]
fn an_attribute_macro_of_a_dependency_names_its_crate() {
    let report = macros_app(
        "use runtime::instrument;\n\
         struct S;\nimpl S {\n#[instrument] fn go(&self) {}\n}\n\
         #[runtime::main]\nasync fn main() {}\n",
    );
    assert_eq!(
        report.macro_uses("attribute-macro"),
        [
            "src/main.rs:4 runtime::instrument pkg:cargo/runtime@1.5.0 on go",
            "src/main.rs:6 runtime::main pkg:cargo/runtime@1.5.0 on main",
        ]
    );
    // Neither is a call.
    assert_eq!(report.calls("::instrument"), [""; 0]);
    assert_eq!(report.calls("runtime::main"), [""; 0]);
}

#[test]
fn a_derive_or_an_attribute_that_is_no_macro_of_a_dependency_gives_no_usage() {
    for main in [
        "#[derive(Debug, Clone, std::hash::Hash)] struct S;",
        // Nothing here says where the name comes from.
        "#[derive(Serialize)] struct S;",
        "use ser::*;\n#[derive(Serialize)] struct S;",
        // The application's own name.
        "mod own {}\nuse own::Serialize;\n#[derive(Serialize)] struct S;",
        // Two crates provide the name.
        "mod a { pub use ser::Serialize; }\n\
         #[cfg(any())] use this_error::Serialize;\nuse ser::Serialize as Other;\n\
         #[derive(Serialize)] struct S;",
        // An attribute that a derive reads.
        "use ser::{command, Serialize as _};\n#[derive(Debug)]\n#[command(name = \"x\")] struct S;",
        "#[rustfmt::skip]\n#[clippy::msrv = \"1\"]\n#[inline]\n#[must_use]\nfn f() -> u8 { 1 }",
    ] {
        let report = macros_app(&format!("{main}\nfn main() {{}}\n"));
        assert_eq!(report.macro_uses("derive"), [""; 0], "{main}");
        assert_eq!(report.macro_uses("attribute-macro"), [""; 0], "{main}");
    }
}

#[test]
fn a_macro_call_names_the_crate_of_the_macro() {
    let report = Project::new()
        .package("js", "json-text", "1.0.3", "")
        .file(
            "js/src/lib.rs",
            "#[macro_export] macro_rules! json { ($($t:tt)*) => { $crate::text() } }\n\
             pub fn text() {}\n",
        )
        .app(
            "[dependencies]\njs = { package = \"json-text\", path = \"../js\" }\n",
            "fn main() { js::json!(1); }\n",
        )
        .report();
    assert_eq!(
        report.macro_uses("macro-call"),
        ["src/main.rs:1 js::json! pkg:cargo/json-text@1.0.3 on -"]
    );
}

#[test]
fn a_method_on_a_field_or_a_static_names_the_crate_of_its_type() {
    for code in [
        "struct App { table: grid::Grid<u32> }\n\
         impl App { fn add(&mut self) { self.table.insert_row(1); } }",
        "use grid::Grid;\nstruct App { inner: Inner }\nstruct Inner { table: Box<Grid<u32>> }\n\
         impl App { fn add(&mut self) { self.inner.table.insert_row(1); } }",
        "struct App { table: grid::Grid<u32> }\n\
         fn add(app: &mut App) { app.table.insert_row(1); }",
        "struct App(u8, grid::Grid<u32>);\nfn add(app: &mut App) { app.1.insert_row(1); }",
        "static TABLE: std::sync::LazyLock<grid::Grid<u32>> = todo!();\n\
         fn add() { TABLE.insert_row(1); }",
        "use std::sync::MutexGuard;\n\
         fn add(mut table: MutexGuard<'_, grid::Grid<u32>>) { table.insert_row(1); }",
    ] {
        let calls = grid_calls(code, "insert_row");
        assert_eq!(calls.len(), 1, "{code}");
        assert!(
            calls[0].ends_with("add -> grid::Grid::insert_row pkg:cargo/grid-types@0.2.4"),
            "{code}: {calls:?}"
        );
    }
}

#[test]
fn a_method_on_a_field_whose_type_is_not_certain_names_no_crate() {
    for code in [
        // Another type, and another field.
        "struct App { table: Vec<u32>, other: grid::Grid<u32> }\n\
         impl App { fn add(&mut self) { self.table.insert_row(1); } }",
        // The parameter of the type hides the import.
        "use grid::Grid;\nstruct App<Grid> { table: Grid }\n\
         impl<T> App<T> { fn add(&mut self) { self.table.insert_row(1); } }",
        // Which of the two structs is built depends on the platform.
        "#[cfg(unix)] struct App { table: grid::Grid<u32> }\n\
         #[cfg(not(unix))] struct App { table: grid::Grid<u32> }\n\
         mod other { fn add(app: &mut App) { app.table.insert_row(1); } }",
        // A local hides the static.
        "static TABLE: grid::Grid<u32> = todo!();\n\
         fn add(TABLE: Vec<u32>) { TABLE.insert_row(1); }",
        "struct App { table: std::sync::Mutex<grid::Grid<u32>> }\n\
         impl App { fn add(&mut self) { self.table.insert_row(1); } }",
    ] {
        let calls = grid_calls(code, "insert_row");
        assert!(
            !calls.is_empty() && calls.iter().all(|call| call.ends_with(' ')),
            "{code}: {calls:?}"
        );
    }
}

#[test]
fn a_method_of_a_result_does_not_belong_to_the_type_in_it() {
    for method in ["is_ok_and", "map_or", "ok_or_else", "expect_err", "to_vec"] {
        let code = format!("fn add() {{ grid::Grid::<u32>::open(\"x\").{method}(1); }}");
        let calls = grid_calls(&code, method);
        assert_eq!(calls.len(), 1, "{method}");
        assert!(calls[0].ends_with(' '), "{method}: {calls:?}");
    }
}

/// The crates of the tests about traits. `digest` declares one that `sha`
/// passes on, `words` one that it has in a module and in its prelude.
fn traits_app(main: &str) -> Report {
    Project::new()
        .package("digest", "digest", "0.10.7", "")
        .file(
            "digest/src/lib.rs",
            "pub trait Digest { fn new() -> Self; fn update(&mut self, _: &[u8]); \
             fn finalize(self) -> Vec<u8>; fn output_size() -> usize; }\n",
        )
        .package(
            "sha",
            "sha-two",
            "0.10.8",
            "[dependencies]\ndigest = { path = \"../digest\" }\n",
        )
        .file(
            "sha/src/lib.rs",
            "pub use digest::{self, Digest};\npub struct Wrapper<T>(T);\n\
             pub type Sha = Wrapper<u8>;\n\
             impl Digest for Wrapper<u8> { fn new() -> Self { todo!() } fn update(&mut self, _: &[u8]) {} \
             fn finalize(self) -> Vec<u8> { todo!() } fn output_size() -> usize { 32 } }\n",
        )
        .package("words", "unicode-words", "1.12.0", "")
        .file(
            "words/src/lib.rs",
            "pub mod prelude { pub use crate::seg::*; }\npub mod seg;\npub struct Graph;\n",
        )
        .file(
            "words/src/seg.rs",
            "pub trait Words { fn graphemes(&self); fn clusters(&self); fn len(&self) -> usize; }\n\
             trait Hidden { fn secret(&self); }\n",
        )
        .package("texts", "texts", "3.0.0", "")
        .file(
            "texts/src/lib.rs",
            "pub struct Text;\nimpl Text { pub fn clusters(&self) {} }\n\
             pub trait More { fn extra(&self); }\n",
        )
        .package("cli", "cli-builder", "4.5.0", "")
        .file(
            "cli/src/lib.rs",
            // The crate has a type of the same name for itself.
            "mod inner { pub(crate) struct Parser; }\n\
             pub trait Parser: Sized { fn parse() -> Self { todo!() } fn try_parse() -> Self; }\n",
        )
        .package(
            "clip",
            "cli",
            "4.5.1",
            "[dependencies]\ncli_builder = { package = \"cli-builder\", path = \"../cli\" }\n",
        )
        .file("clip/src/lib.rs", "pub use cli_builder::*;\n")
        .app(
            "[dependencies]\nsha = { package = \"sha-two\", path = \"../sha\" }\n\
             words = { package = \"unicode-words\", path = \"../words\" }\n\
             texts = { path = \"../texts\" }\ncli = { path = \"../clip\" }\n",
            &format!("{main}\nfn main() {{}}\n"),
        )
        .report()
}

#[test]
fn a_method_of_an_imported_trait_names_the_crate_of_the_import() {
    const GRAPHEMES: &str = "app::f -> words::seg::Words::graphemes pkg:cargo/unicode-words@1.12.0";
    for (code, method, expected) in [
        (
            "use words::seg::Words;\nfn f(s: &str) { s.graphemes(); }",
            "graphemes",
            GRAPHEMES,
        ),
        (
            "use words::seg::Words as _;\nfn f() { \"a\".trim().graphemes(); }",
            "graphemes",
            GRAPHEMES,
        ),
        (
            "fn f(s: &str) { use words::seg::Words; s.graphemes(); }",
            "graphemes",
            GRAPHEMES,
        ),
        // The source of the crate says what the prelude holds.
        (
            "use words::prelude::*;\nfn f(s: &str) { s.graphemes(); }",
            "graphemes",
            "app::f -> words::prelude::Words::graphemes pkg:cargo/unicode-words@1.12.0",
        ),
        // A function without a `self` is no method.
        (
            "use words::seg::Words;\nstruct S;\nimpl S { fn graphemes() {} }\n\
             fn f(s: &str) { s.graphemes(); }",
            "graphemes",
            GRAPHEMES,
        ),
        // The type is known, so a method of an integer or a cell of the same
        // name cannot be meant.
        (
            "use sha::{Digest, Sha};\nfn f(mut h: Sha) { h.update(b\"x\"); }",
            "update",
            "app::f -> sha::Sha::update pkg:cargo/sha-two@0.10.8",
        ),
        (
            "use sha::{Digest, Sha};\nfn f() { let mut h = Sha::new(); h.update(b\"x\"); }",
            "update",
            "app::f -> sha::Sha::update pkg:cargo/sha-two@0.10.8",
        ),
    ] {
        assert_eq!(traits_app(code).calls(method), [expected], "{code}");
    }
}

/// `facade` passes on a type of `inner` that has a method with the name of a
/// trait's.
#[test]
fn a_type_that_a_crate_passes_on_keeps_its_methods() {
    for (code, expected) in [
        (
            "use facade::{Backend, Terminal};\nfn f(t: &mut Terminal<u8>) { t.draw(); }",
            "app::f -> facade::Terminal::draw pkg:cargo/facade@0.30.0",
        ),
        (
            "fn f(t: facade::shapes::Terminal<u8>) { t.draw(); }",
            "app::f -> facade::shapes::Terminal::draw pkg:cargo/facade@0.30.0",
        ),
        // Only the module of the type is passed on.
        (
            "fn f(t: facade::style::Brush) { t.draw(); }",
            "app::f -> facade::style::Brush::draw pkg:cargo/facade@0.30.0",
        ),
        // The chain names the type, which says more than the trait.
        (
            "use facade::Backend;\nfn f() { facade::Screen::new().draw(); }",
            "app::f -> facade::Screen::draw pkg:cargo/facade@0.30.0",
        ),
    ] {
        let report = Project::new()
            .package("brushes", "brushes", "0.1.0", "")
            .file(
                "brushes/src/lib.rs",
                "pub mod style { pub struct Brush;\nimpl Brush { pub fn draw(&self) {} } }\n",
            )
            .package("inner", "inner", "0.1.0", "")
            .file(
                "inner/src/lib.rs",
                "pub struct Terminal<B>(B);\nimpl<B> Terminal<B> { pub fn draw(&mut self) {} }\n",
            )
            .package(
                "facade",
                "facade",
                "0.30.0",
                "[dependencies]\ninner = { path = \"../inner\" }\n\
                 brushes = { path = \"../brushes\" }\n",
            )
            .file(
                "facade/src/lib.rs",
                "pub mod shapes { pub use inner::*; }\npub use inner::Terminal;\n\
                 pub use brushes::style;\n\
                 pub trait Backend { fn draw(&mut self); }\npub struct Screen;\n\
                 impl Screen { pub fn new() -> Self { Screen } pub fn draw(&mut self) {} }\n",
            )
            .app(
                "[dependencies]\nfacade = { path = \"../facade\" }\n",
                &format!("{code}\nfn main() {{}}\n"),
            )
            .report();
        assert_eq!(report.calls("::draw"), [expected], "{code}");
    }
}

/// A program whose types are in the library of the same package.
#[test]
fn a_type_of_the_own_library_has_the_functions_of_its_derive() {
    let report = Project::new()
        .package("cli", "cli-builder", "4.5.0", "")
        .file(
            "cli/src/lib.rs",
            "pub trait Parser: Sized { fn parse() -> Self { todo!() } }\n",
        )
        .app(
            "[dependencies]\ncli = { package = \"cli-builder\", path = \"../cli\" }\n\
             [lib]\nname = \"app_lib\"\n",
            "use app_lib::args::Args;\nuse cli::Parser;\nfn main() { Args::parse(); }\n",
        )
        .file("app/src/lib.rs", "pub mod args;\n")
        .file(
            "app/src/args.rs",
            "#[derive(cli::Parser)] pub struct Args;\n",
        )
        .report();
    assert_eq!(
        report.calls("::parse"),
        ["app::main -> cli::Parser::parse pkg:cargo/cli-builder@4.5.0"]
    );
}

#[test]
fn a_method_that_several_crates_may_mean_names_none() {
    for (code, method) in [
        // The trait is not in scope.
        ("fn f(s: &str) { s.graphemes(); }", "graphemes"),
        (
            "fn g() { use words::seg::Words; }\nfn f(s: &str) { s.graphemes(); }",
            "graphemes",
        ),
        (
            "use words::seg::Words;\nmod inner { fn f(s: &str) { s.graphemes(); } }",
            "graphemes",
        ),
        // The crate does not say that the glob imports it.
        (
            "use words::*;\nfn f(s: &str) { s.graphemes(); }",
            "graphemes",
        ),
        // The standard library has the method.
        ("use words::seg::Words;\nfn f(s: &str) { s.len(); }", "len"),
        (
            "use sha::Digest;\nfn f(h: &std::cell::Cell<u8>) { h.update(1); }",
            "update",
        ),
        // Another dependency has it, and nothing tells the type.
        (
            "use words::seg::Words;\nfn f() { made!().clusters(); }",
            "clusters",
        ),
        (
            "use words::seg::Words;\nfn f(t: texts::Text) { t.clusters(); }",
            // This one is certain: the type has the method.
            "none",
        ),
        // The application has it.
        (
            "use words::seg::Words;\nstruct S;\nimpl S { fn graphemes(&self) {} }\n\
             fn f(s: S) { s.graphemes(); }",
            "graphemes",
        ),
        // Not a public trait.
        (
            "use words::seg::Hidden;\nfn f(s: &str) { s.secret(); }",
            "secret",
        ),
    ] {
        let calls = traits_app(code).calls(method);
        assert!(
            calls.iter().all(|call| !call.contains("unicode-words")
                && !call.contains("sha-two")
                && !call.contains("texts@")),
            "{code}: {calls:?}"
        );
    }
}

#[test]
fn a_function_that_a_derive_gives_a_local_type_names_the_crate_of_the_trait() {
    const PARSE: &str = "app::f -> cli::Parser::parse pkg:cargo/cli@4.5.1";
    for code in [
        "use cli::Parser;\n#[derive(Parser)] struct Args;\nfn f() { let a = Args::parse(); }",
        "use cli::Parser as _;\nmod args { #[derive(cli::Parser)] pub struct Args; }\n\
         fn f() { args::Args::parse(); }",
        "use cli::Parser;\nmod args { #[derive(cli::Parser)] pub struct Args; }\nuse args::Args;\n\
         fn f() { Args::parse(); }",
        // Nor does a trait that the type does not implement.
        "use cli::Parser;\n#[derive(Parser)] struct Args;\nstruct Other;\n\
         trait Mine { fn parse() {} }\nimpl Mine for Other {}\nfn f() { Args::parse(); }",
        // Another type with such a function does not matter.
        "use cli::Parser;\n#[derive(Parser)] struct Args;\nstruct Other;\n\
         impl Other { fn parse() {} }\nfn f() { Args::parse(); }",
    ] {
        let calls = traits_app(code).calls("parse");
        assert_eq!(calls, [PARSE], "{code}");
    }
    for code in [
        // The type has the function itself.
        "use cli::Parser;\nstruct Args;\nimpl Args { fn parse() {} }\nfn f() { Args::parse(); }",
        "struct Args;\nfn f() { Args::parse(); }",
        // The trait does not have it.
        "use cli::Parser;\nstruct Args;\nfn f() { Args::other(); }",
        // The trait of the application has it too.
        "use cli::Parser;\nstruct Args;\ntrait Mine { fn parse() {} }\nimpl Mine for Args {}\n\
         fn f() { Args::parse(); }",
        "use cli::Parser;\nfn f() { let n = u8::parse(); }",
        "use cli::Parser;\nstruct Args;\ntrait Mine { fn parse() {} }\nimpl<T> Mine for T {}\n\
         fn f() { Args::parse(); }",
    ] {
        let report = traits_app(code);
        for name in ["parse", "other"] {
            assert!(
                report.calls(name).iter().all(|call| !call.contains("cli@")),
                "{code}"
            );
        }
    }
}
