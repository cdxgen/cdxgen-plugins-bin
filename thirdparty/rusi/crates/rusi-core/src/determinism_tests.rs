use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use rusi_schema::Diagnostic;

use super::{
    AnalyzeOptionsInput, ConcreteTaint, FunctionEnv, TaintPath, analyze, join_concrete_env,
};

fn temp_dir(prefix: &str) -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is valid")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("rusi-{prefix}-{timestamp}"));
    fs::create_dir_all(&path).expect("create temp dir");
    path
}

fn fixture_crate(name: &str, source: &str) -> PathBuf {
    let root = temp_dir(name);
    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n"
        ),
    )
    .expect("write Cargo.toml");
    fs::create_dir_all(root.join("src")).expect("create src");
    fs::write(root.join("src").join("lib.rs"), source).expect("write lib.rs");
    root
}

#[test]
fn function_env_iterates_in_a_deterministic_order() {
    // The loop-head joins visit every entry, and a key the head does not
    // hold yet is inserted in the order the body hands it over. That order
    // decides where a field key lands in its base's list, and a whole
    // variable read joins the field entries in list order, so an
    // environment whose iteration order changed from process to process
    // let the witness a read kept, and with it the emitted edges, change
    // from run to run.
    let mut env: FunctionEnv<ConcreteTaint> = FunctionEnv::new();
    for name in [
        "delta", "alpha", "sigma", "beta", "kappa", "omega", "rho", "mu",
    ] {
        env.insert(
            name.to_string(),
            ConcreteTaint {
                paths: vec![TaintPath {
                    origin_key: name.to_string(),
                    category: String::new(),
                    steps: Vec::new(),
                }],
            },
        );
    }
    let keys: Vec<&str> = env.iter().map(|(key, _)| key.as_str()).collect();
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    assert_eq!(keys, sorted);
}

#[test]
fn joined_field_key_order_does_not_depend_on_body_insertion_order() {
    fn body(order: &[&str]) -> FunctionEnv<ConcreteTaint> {
        let mut env = FunctionEnv::new();
        for key in order {
            env.insert(
                key.to_string(),
                ConcreteTaint {
                    paths: vec![TaintPath {
                        origin_key: key.to_string(),
                        category: String::new(),
                        steps: Vec::new(),
                    }],
                },
            );
        }
        env
    }
    let forward = body(&["s.a", "s.b", "s.c", "s.d", "s.e", "s.f", "s.g", "s.h"]);
    let backward = body(&["s.h", "s.g", "s.f", "s.e", "s.d", "s.c", "s.b", "s.a"]);
    let mut head_forward = FunctionEnv::new();
    let mut head_backward = FunctionEnv::new();
    join_concrete_env(&mut head_forward, &forward);
    join_concrete_env(&mut head_backward, &backward);
    let forward_keys = head_forward.field_keys_for("s");
    let backward_keys = head_backward.field_keys_for("s");
    assert_eq!(forward_keys, backward_keys);
    let forward_read: Vec<String> = head_forward
        .read_with_fields("s")
        .flat_map(|taint| taint.paths.iter().map(|path| path.origin_key.clone()))
        .collect();
    let backward_read: Vec<String> = head_backward
        .read_with_fields("s")
        .flat_map(|taint| taint.paths.iter().map(|path| path.origin_key.clone()))
        .collect();
    assert_eq!(forward_read, backward_read);
}

#[test]
fn dirty_entries_keep_write_order_and_mark_all_uses_sorted_names() {
    let mut env: FunctionEnv<ConcreteTaint> = FunctionEnv::new();
    for name in ["delta", "alpha", "beta"] {
        env.insert(
            name.to_string(),
            ConcreteTaint {
                paths: vec![TaintPath {
                    origin_key: name.to_string(),
                    category: String::new(),
                    steps: Vec::new(),
                }],
            },
        );
    }
    env.clear_dirty();
    env.mark_dirty("beta");
    env.mark_dirty("alpha");
    env.mark_dirty("beta");
    let keys: Vec<&str> = env.dirty_entries().map(|(key, _)| key).collect();
    assert_eq!(keys, ["beta", "alpha"]);
    assert_eq!(env.dirty_len(), 2);
    env.mark_all_dirty();
    let keys: Vec<&str> = env.dirty_entries().map(|(key, _)| key).collect();
    assert_eq!(keys, ["alpha", "beta", "delta"]);
    assert_eq!(env.dirty_len(), 3);
}

#[test]
fn data_flow_is_stable_across_runs_in_one_process() {
    // Two analyses in one process get different per-map hash seeds and a
    // different worker interleaving each time, so a report that depends on
    // either shows here.
    let root = fixture_crate(
        "dataflow-stable-runs",
        r#"
macro_rules! read_bits {
    ($state:expr) => {{
        $state.bits = bit_mask($state.cursor);
        $state.bits
    }};
}

pub struct DecoderState {
    pub cursor: u32,
    pub bits: u32,
    pub distance_code: u32,
    pub distance_context: u32,
    pub dist_rb_idx: u32,
    pub copy_length: u32,
    pub max_distance: u32,
}

pub fn bit_mask(cursor: u32) -> u32 {
    cursor & 7
}

pub fn pump(states: &mut Vec<DecoderState>, out: &mut Vec<u32>) {
    let mut total = 0u32;
    for state in states.iter_mut() {
        for _ in 0..4 {
            state.distance_code = 1;
            let bits = read_bits!(state);
            state.bits = bits;
            state.distance_context = bits + 1;
            state.dist_rb_idx = bits + 2;
            state.copy_length = bits + 3;
            state.max_distance = bits + 4;
            total += state.bits;
        }
    }
    out.push(total);
}

pub fn feed(states: &mut Vec<DecoderState>, out: &mut Vec<u32>) {
    pump(states, out);
    let mut scratch = 0u32;
    pump(states, &mut scratch);
    out.push(scratch);
}
"#,
    );
    let first = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("first analysis succeeds");
    // A second analysis on a thread that this process has already parsed
    // sources on: the fallback span map and the hash seeds differ from the
    // first run's, and the report must not follow them.
    let _ = syn::parse_str::<syn::File>("pub fn unrelated() { let x = 1; }");
    let second = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("second analysis succeeds");
    let first_text = serde_json::to_string(&first).expect("first report serializes");
    let second_text = serde_json::to_string(&second).expect("second report serializes");
    assert_eq!(first_text, second_text);
    let _ = fs::remove_dir_all(&root);
}

#[test]
#[ignore = "crosses the analysis-wide expansion ceiling on purpose; takes seconds"]
fn analysis_expansion_ceiling_cuts_in_path_order_and_reports_once() {
    // Sixteen modules whose counting munchers together need more than the
    // workspace budget. The cut lands on one module in path order;
    // exactly one diagnostic names it, and a second analysis in the same
    // process reports the same cut, where a ceiling enforced in worker
    // completion order moved with the scheduling.
    let root = temp_dir("expansion-ceiling-cut");
    fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"expansion-ceiling-cut\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
        )
        .expect("write Cargo.toml");
    fs::create_dir_all(root.join("src")).expect("create src");
    let mut lib = String::from("#![recursion_limit = \"256\"]\n");
    for index in 1..=16 {
        let module = format!("m{index:02}");
        lib.push_str(&format!("mod {module};\n"));
        let invocation_tokens = "x ".repeat(200);
        let line = format!("    munch_{module}!({invocation_tokens});\n");
        let invocations = line.repeat(8);
        let source = format!(
            "macro_rules! munch_{module} {{\n    ($t:tt $($rest:tt)*) => {{ \
                 munch_{module}!($($rest)*); }};\n    () => {{ pub fn settled() {{}} }};\n}}\n\
                 pub fn warm_{module}() {{\n{invocations}}}\n"
        );
        fs::write(root.join("src").join(format!("{module}.rs")), source).expect("write module");
    }
    fs::write(root.join("src").join("lib.rs"), lib).expect("write lib.rs");
    let first = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("first analysis succeeds");
    let budget_diagnostics: Vec<&Diagnostic> = first
        .diagnostics
        .iter()
        .filter(|diagnostic| {
            diagnostic.kind == "macro"
                && diagnostic.message.contains(&format!(
                    "passed the work budget {}",
                    super::macro_expand::MAX_WORKSPACE_EXPANSION_WORK
                ))
        })
        .collect();
    assert_eq!(
        budget_diagnostics.len(),
        1,
        "exactly one workspace-budget diagnostic is reported"
    );
    let cut_file = budget_diagnostics[0]
        .file_path
        .clone()
        .expect("the budget diagnostic names its file");
    assert!(
        cut_file.starts_with("src/m") && cut_file.ends_with(".rs"),
        "the cut lands on one of the muncher modules, got {cut_file}"
    );
    // The modules before the cut keep their expansions, the cut module
    // keeps the ones before the line runs out, and every module after the
    // cut in path order loses all of them.
    let settled_in: Vec<String> = first
        .declarations
        .iter()
        .filter(|declaration| declaration.name == "settled")
        .map(|declaration| declaration.file_path.clone())
        .collect();
    let cut_module = cut_file
        .trim_start_matches("src/")
        .trim_end_matches(".rs")
        .to_string();
    let cut_module_str = cut_module.clone();
    for declaration_file in &settled_in {
        let module = declaration_file
            .trim_start_matches("src/")
            .trim_end_matches(".rs");
        if module > cut_module_str.as_str() {
            panic!("module {module} after the cut {cut_module} still holds expanded declarations");
        }
    }
    assert!(!settled_in.is_empty(), "modules before the cut expand");
    let second = analyze(AnalyzeOptionsInput {
        memory_safety: false,
        memory_api_config: None,
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("second analysis succeeds");
    let first_text = serde_json::to_string(&first).expect("first report serializes");
    let second_text = serde_json::to_string(&second).expect("second report serializes");
    assert_eq!(first_text, second_text);
    let _ = fs::remove_dir_all(&root);
}
