use rusi_schema::DataFlowNode;

use super::{ConcreteTaint, MAX_ALTERNATE_WITNESS_STEPS, MAX_TAINT_PATHS, TaintPath, TaintStep};

fn step(node_id: &str) -> TaintStep {
    TaintStep {
        node: DataFlowNode {
            id: node_id.to_string(),
            ..DataFlowNode::default()
        },
        edge: None,
    }
}

fn path(origin: &str, node_ids: &[&str]) -> TaintPath {
    TaintPath {
        origin_key: origin.to_string(),
        category: "test".to_string(),
        steps: node_ids.iter().map(|id| step(id)).collect(),
    }
}

#[test]
fn single_short_path_is_untouched() {
    let taint = ConcreteTaint {
        paths: vec![path("env:a", &["n1", "n2"])],
    }
    .bounded();
    assert_eq!(taint.paths.len(), 1);
}

#[test]
fn deduplicates_witnesses_with_same_origin_and_nodes() {
    let taint = ConcreteTaint {
        paths: vec![
            path("env:a", &["n1", "n2"]),
            path("env:a", &["n1", "n2"]),
            path("env:a", &["n1", "n3"]),
        ],
    }
    .bounded();
    // The two identical witnesses collapse; the distinct one survives.
    assert_eq!(taint.paths.len(), 2);
}

#[test]
fn keeps_distinct_sources_separate() {
    let taint = ConcreteTaint {
        paths: vec![path("env:a", &["n1"]), path("cli:b", &["n1"])],
    }
    .bounded();
    // Same node sequence but different origins must not be merged.
    assert_eq!(taint.paths.len(), 2);
}

#[test]
fn keeps_every_origin_however_many() {
    // Each origin is a distinct flow; dropping one would lose a finding.
    let paths = (0..(MAX_TAINT_PATHS * 4))
        .map(|i| path(&format!("env:{i}"), &["n1"]))
        .collect::<Vec<_>>();
    let taint = ConcreteTaint { paths }.bounded();
    assert_eq!(taint.paths.len(), MAX_TAINT_PATHS * 4);
}

#[test]
fn caps_the_alternative_witnesses_of_one_origin() {
    let nodes: Vec<String> = (0..(MAX_TAINT_PATHS * 4))
        .map(|i| format!("n{i}"))
        .collect();
    let paths = nodes
        .iter()
        .map(|node| path("env:a", &["start", node]))
        .chain(std::iter::once(path("cli:b", &["late"])))
        .collect::<Vec<_>>();
    let taint = ConcreteTaint { paths }.bounded();
    assert_eq!(taint.paths.len(), MAX_TAINT_PATHS + 1);
    assert_eq!(taint.paths[0].steps[1].node.id, "n0");
    // An origin first seen after the alternatives filled up still counts.
    assert!(taint.paths.iter().any(|path| path.origin_key == "cli:b"));
}

#[test]
fn keeps_a_long_witness_when_it_is_its_origins_only_one() {
    let long_nodes: Vec<String> = (0..(MAX_ALTERNATE_WITNESS_STEPS + 5))
        .map(|i| format!("n{i}"))
        .collect();
    let long_refs: Vec<&str> = long_nodes.iter().map(String::as_str).collect();
    let taint = ConcreteTaint {
        paths: vec![path("env:a", &["short"]), path("env:b", &long_refs)],
    }
    .bounded();
    assert_eq!(taint.paths.len(), 2);
    assert_eq!(taint.paths[1].steps.len(), MAX_ALTERNATE_WITNESS_STEPS + 5);
}

#[test]
fn drops_a_long_alternative_to_a_witness_already_held() {
    let long_nodes: Vec<String> = (0..(MAX_ALTERNATE_WITNESS_STEPS + 5))
        .map(|i| format!("n{i}"))
        .collect();
    let long_refs: Vec<&str> = long_nodes.iter().map(String::as_str).collect();
    let taint = ConcreteTaint {
        paths: vec![path("env:a", &["short"]), path("env:a", &long_refs)],
    }
    .bounded();
    assert_eq!(taint.paths.len(), 1);
    assert_eq!(taint.paths[0].steps.len(), 1);
}
