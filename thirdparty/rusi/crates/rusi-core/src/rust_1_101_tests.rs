//! Exact flows and call edges of the Rust 1.101 fixture. Each flow assertion
//! lists every flow of its module, so the `clean_` functions are asserted to
//! be absent from it.

use std::collections::BTreeSet;
use std::path::PathBuf;

use pretty_assertions::assert_eq;
use rusi_schema::Report;

use super::{AnalyzeOptionsInput, analyze};

fn report() -> Report {
    analyze(AnalyzeOptionsInput {
        dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/rust-1-101-app"),
        call_graph_mode: "static".to_string(),
        data_flow_mode: "security".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds")
}

fn short(name: &str) -> String {
    name.replace("rust_1_101_app::", "")
}

/// Every environment flow that starts in `module`, as the function it starts
/// in and the call that receives the value. All of them must end in the
/// function they start in.
fn env_flows(report: &Report, module: &str) -> BTreeSet<(String, String)> {
    let prefix = format!("{module}::");
    report
        .data_flow
        .as_ref()
        .expect("data flow emitted")
        .slices
        .iter()
        .filter(|slice| slice.source_category == "env")
        .filter_map(|slice| {
            let function = short(&slice.source_function);
            let function_name = function.strip_prefix(&prefix)?.to_string();
            assert_eq!(slice.source_function, slice.sink_function);
            assert_eq!(slice.sink_category, "process-exec");
            Some((function_name, short(&slice.sink_name)))
        })
        .collect()
}

fn expected(flows: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    flows
        .iter()
        .map(|(function, sink)| (function.to_string(), sink.to_string()))
        .collect()
}

/// Call edges between functions and closures of the fixture, as
/// `(caller, callee, call type)`.
fn local_edges(report: &Report) -> BTreeSet<(String, String, String)> {
    let name = |id: &str| {
        report
            .declarations
            .iter()
            .find(|declaration| declaration.id == id)
            .map(|declaration| short(&declaration.qualified_name))
    };
    report
        .call_graph
        .as_ref()
        .expect("call graph emitted")
        .edges
        .iter()
        .filter_map(|edge| {
            Some((
                name(&edge.source_id)?,
                name(&edge.target_id)?,
                edge.call_type.clone(),
            ))
        })
        .collect()
}

fn assert_edges(report: &Report, edges: &[(&str, &str, &str)]) {
    let found = local_edges(report);
    for (caller, callee, call_type) in edges {
        let edge = (
            caller.to_string(),
            callee.to_string(),
            call_type.to_string(),
        );
        assert!(found.contains(&edge), "missing edge {edge:?}");
    }
}

#[test]
fn the_new_attribute_and_type_syntax_keeps_its_flows() {
    let report = report();
    assert_eq!(
        env_flows(&report, "attributes"),
        expected(&[
            ("associated_default", "run"),
            ("inferred_unary_operand", "run"),
            ("inline_target_feature", "featured"),
            ("optimized_async", "unoptimized"),
            ("optimized_function", "size_optimized"),
            ("optimized_method", "speed_optimized"),
        ])
    );
    assert_edges(
        &report,
        &[
            (
                "attributes::size_optimized",
                "attributes::closure_9_19",
                "higher-order",
            ),
            ("attributes::closure_9_19", "run", "static"),
        ],
    );
}

/// The fixture writes each shape for `extern "C"`, `extern "system"` and the
/// Rust ABI. Removing the suffix from the names must leave three equal sets.
#[test]
fn extern_functions_passed_by_name_match_the_rust_abi() {
    let report = report();
    let flows = env_flows(&report, "abi");
    let edges = local_edges(&report);
    let shape = |suffix: &str| {
        let suffix = format!("_{suffix}");
        let strip = |name: &str| name.strip_suffix(&suffix).unwrap_or(name).to_string();
        let flows: BTreeSet<(String, String)> = flows
            .iter()
            .filter(|(function, _)| function.ends_with(&suffix))
            .map(|(function, sink)| (strip(function), strip(sink)))
            .collect();
        let edges: BTreeSet<(String, String, String)> = edges
            .iter()
            .filter(|(caller, _, _)| caller.ends_with(&suffix))
            .map(|(caller, callee, call_type)| (strip(caller), strip(callee), call_type.clone()))
            .collect();
        (flows, edges)
    };

    let rust = shape("rust");
    assert_eq!(
        rust.0,
        expected(&[
            ("abi::and_then", "run"),
            ("abi::direct", "abi::sink"),
            ("abi::mapped", "run"),
            ("abi::returned", "run"),
        ])
        .into_iter()
        .map(|(function, sink)| (function.replace("abi::", ""), sink.replace("abi::", "")))
        .collect()
    );
    assert!(rust.1.contains(&(
        "abi::by_impl".to_string(),
        "abi::apply_impl".to_string(),
        "static".to_string()
    )));
    assert_eq!(shape("c"), rust);
    assert_eq!(shape("system"), rust);
}

#[test]
fn the_new_string_vector_slice_and_nonzero_apis_carry_taint() {
    let report = report();
    assert_eq!(
        env_flows(&report, "collections"),
        expected(&[
            ("c_string_displayed", "run"),
            ("chars_collected", "run"),
            ("chars_pushed", "run"),
            ("nonzero_into_array", "run"),
            ("nonzero_into_reference", "run"),
            ("removed_checked", "run"),
            ("slice_split", "run"),
            ("slice_split_reverse", "run"),
            ("str_split", "run"),
        ])
    );
    // The predicate of a slice split is a closure whose calls are followed.
    assert_edges(
        &report,
        &[
            (
                "collections::slice_split",
                "collections::closure_49_48",
                "higher-order",
            ),
            (
                "collections::closure_49_48",
                "collections::is_separator",
                "static",
            ),
            (
                "collections::slice_split_reverse",
                "collections::closure_56_49",
                "higher-order",
            ),
        ],
    );
}

#[test]
fn a_sync_view_hands_its_value_back() {
    let report = report();
    assert_eq!(
        env_flows(&report, "sync_view"),
        expected(&[
            ("view_as_mut", "run"),
            ("view_as_ref", "run"),
            ("view_clone", "run"),
            ("view_from", "run"),
            ("view_from_mut", "run"),
            ("view_into", "run"),
            ("view_new", "run"),
        ])
    );
    assert_edges(
        &report,
        &[(
            "sync_view::view_of_closure",
            "sync_view::closure_52_30",
            "higher-order",
        )],
    );
}

#[test]
fn calls_inside_the_debug_builder_closures_have_edges() {
    let report = report();
    let edges = local_edges(&report);
    let fmt = "debug::<impl fmt::Debug for debug::Record>::fmt";
    for helper in [
        "struct_field",
        "tuple_field",
        "list_entry",
        "set_entry",
        "map_key",
        "map_value",
    ] {
        let helper = format!("debug::{helper}");
        let closure = edges
            .iter()
            .find(|(_, callee, _)| *callee == helper)
            .map(|(caller, _, _)| caller.clone())
            .unwrap_or_else(|| panic!("no call of {helper}"));
        assert!(
            edges.contains(&(fmt.to_string(), closure, "higher-order".to_string())),
            "the closure calling {helper} is not reached from fmt"
        );
    }
    assert_eq!(
        env_flows(&report, "debug"),
        expected(&[("struct_field", "run")])
    );
}

#[test]
fn const_collection_lengths_carry_no_data() {
    let report = report();
    assert_eq!(env_flows(&report, "const_ctx"), expected(&[]));
    assert_edges(
        &report,
        &[("const_ctx::run_all", "const_ctx::all_empty", "static")],
    );
}

#[test]
fn a_discarded_drop_guard_adds_no_evidence() {
    let report = report();
    assert_eq!(
        env_flows(&report, "guard"),
        expected(&[("after_guard", "run")])
    );
    assert!(
        report
            .security_signals
            .iter()
            .all(|signal| signal.file_path != "src/guard.rs")
    );
}
