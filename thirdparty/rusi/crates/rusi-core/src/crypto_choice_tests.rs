//! `algorithmArgumentKind` and `algorithmArgumentKey` over the
//! `crypto-agility-app` fixture, whose `want` comments state the expected
//! fields of every record.

use std::collections::BTreeMap;
use std::path::PathBuf;

use super::{AnalyzeOptionsInput, analyze};

fn fields(kind: &Option<String>, key: &Option<String>) -> String {
    match (kind, key) {
        (Some(kind), Some(key)) => format!("{kind} {key}"),
        (Some(kind), None) => kind.clone(),
        (None, Some(key)) => format!("key without kind {key}"),
        (None, None) => "absent".to_string(),
    }
}

#[test]
fn every_record_states_how_its_algorithm_was_chosen() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/crypto-agility-app");
    let source = std::fs::read_to_string(root.join("src/main.rs")).expect("fixture source");
    let crypto = analyze(AnalyzeOptionsInput {
        dir: root,
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds")
    .crypto
    .expect("crypto evidence emitted");

    let wanted: BTreeMap<usize, String> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let (_, want) = line.split_once("// want: ")?;
            Some((index + 1, want.trim().to_string()))
        })
        .collect();
    let records = crypto
        .components
        .iter()
        .map(|record| {
            (
                record.position.line,
                fields(
                    &record.algorithm_argument_kind,
                    &record.algorithm_argument_key,
                ),
            )
        })
        .chain(crypto.findings.iter().map(|record| {
            (
                record.position.line,
                fields(
                    &record.algorithm_argument_kind,
                    &record.algorithm_argument_key,
                ),
            )
        }));
    let mut found: BTreeMap<usize, String> = BTreeMap::new();
    for (line, value) in records {
        let entry = found.entry(line).or_insert_with(|| value.clone());
        if !entry.split(" + ").any(|known| known == value) {
            entry.push_str(&format!(" + {value}"));
        }
    }
    let text = |line: usize| source.lines().nth(line - 1).unwrap_or_default().trim();
    let mut wrong = Vec::new();
    for line in wanted.keys().chain(found.keys()) {
        let (want, got) = (wanted.get(line), found.get(line));
        if want != got {
            wrong.push(format!(
                "line {line} `{}`: wanted {want:?}, got {got:?}",
                text(*line)
            ));
        }
    }
    wrong.sort();
    wrong.dedup();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
