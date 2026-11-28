//! The body stage's reached set and the report it produces do not depend on
//! how many threads lower the files.
//!
//! The dependency is a chain of modules, each calling the next, with a side
//! branch at every step, so the stage needs several rounds and each round has
//! several files to lower at once. `RUSI_THREADS` is read when a pass starts,
//! and nothing else in this test binary reads or sets it, so the two runs
//! below are the only analyses and one `#[test]` holds both.

use std::fs;

use rusi_core::{AnalyzeOptionsInput, analyze};

const LINKS: usize = 24;

fn write_fixture() -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("rusi-on-demand-threads-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let app = root.join("app");
    let dependency = root.join("dep");
    fs::create_dir_all(app.join("src")).expect("app src");
    fs::create_dir_all(dependency.join("src")).expect("dependency src");
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n\
         [dependencies]\ndep-lib = { path = \"../dep\" }\n",
    )
    .expect("app manifest");
    fs::write(
        app.join("src").join("lib.rs"),
        "pub fn start() {\n    let secret = std::env::var(\"TOKEN\").unwrap_or_default();\n    \
         dep_lib::link_0::enter(secret);\n}\n",
    )
    .expect("app source");
    fs::write(
        dependency.join("Cargo.toml"),
        "[package]\nname = \"dep-lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .expect("dependency manifest");
    let mut lib = String::new();
    for link in 0..LINKS {
        lib.push_str(&format!("pub mod link_{link};\n"));
        let next = if link + 1 < LINKS {
            format!("crate::link_{}::enter(value.clone());\n    ", link + 1)
        } else {
            "let _ = std::process::Command::new(value.clone());\n    ".to_string()
        };
        fs::write(
            dependency.join("src").join(format!("link_{link}.rs")),
            format!(
                "pub fn enter(value: String) {{\n    {next}side_{link}(value);\n}}\n\
                 fn side_{link}(value: String) {{ let _ = value.len(); }}\n\
                 pub fn unreached(value: String) {{ let _ = std::process::Command::new(value); }}\n"
            ),
        )
        .expect("link module");
    }
    fs::write(dependency.join("src").join("lib.rs"), lib).expect("dependency lib");
    app
}

fn run(app: &std::path::Path) -> String {
    let report = analyze(AnalyzeOptionsInput {
        dir: app.to_path_buf(),
        data_flow_mode: rusi_core::DATAFLOW_SECURITY_DEPS.to_string(),
        include_dependencies: true,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds");
    serde_json::to_string(&report).expect("report serializes")
}

#[test]
fn the_reached_set_and_the_report_are_the_same_at_one_thread_and_several() {
    let app = write_fixture();
    // SAFETY: this binary has one test, so no other thread reads or writes
    // the environment while it is changed.
    unsafe { std::env::set_var("RUSI_THREADS", "1") };
    let single = run(&app);
    unsafe { std::env::set_var("RUSI_THREADS", "8") };
    let several = run(&app);
    unsafe { std::env::remove_var("RUSI_THREADS") };
    let default = run(&app);
    assert_eq!(single, several, "one thread and eight give the same report");
    assert_eq!(single, default, "and so does the machine's own count");

    let report: serde_json::Value = serde_json::from_str(&single).expect("report parses");
    let summaries = report["data_flow"]["summaries"]
        .as_array()
        .expect("summaries");
    let named = |suffix: &str| {
        summaries
            .iter()
            .filter(|summary| {
                summary["function"]
                    .as_str()
                    .is_some_and(|name| name.ends_with(suffix))
            })
            .count()
    };
    assert_eq!(
        named("::enter"),
        LINKS,
        "every link of the chain is reached"
    );
    assert_eq!(
        summaries
            .iter()
            .filter(|summary| summary["function"]
                .as_str()
                .is_some_and(|name| name.contains("::side_")))
            .count(),
        LINKS
    );
    assert_eq!(named("::unreached"), 0, "and nothing that was not called");
    let _ = fs::remove_dir_all(app.parent().expect("fixture root"));
}
