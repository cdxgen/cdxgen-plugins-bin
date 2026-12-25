//! The report as a whole: it is stable, it follows its schema, and the schema
//! follows the code.

mod image;

use romi::core::{Bytes, Code, Options};
use serde_json::Value;
use std::collections::BTreeSet;

const SCHEMA: &str = include_str!("../schemas/romi-1.schema.json");

fn scan(data: Vec<u8>) -> Value {
    let report = romi::scan("firmware.bin", Bytes::from(data), Options::default());
    serde_json::to_value(report).expect("a report is valid JSON")
}

fn schema() -> Value {
    serde_json::from_str(SCHEMA).expect("the schema is valid JSON")
}

#[test]
fn snapshot() {
    let mut report = scan(image::firmware());
    // These change with every release and every update of the GUID list.
    report["romi"] = "removed".into();
    insta::assert_json_snapshot!(report);
}

#[test]
fn two_scans_give_the_same_bytes() {
    assert_eq!(
        scan(image::firmware()).to_string(),
        scan(image::firmware()).to_string()
    );
}

#[test]
fn reports_follow_the_schema() {
    let schema = jsonschema::validator_for(&schema()).expect("the schema is valid");
    let mut cut = image::firmware();
    cut.truncate(cut.len() / 2);
    for data in [
        image::firmware(),
        cut,
        Vec::new(),
        vec![0xff; 4096],
        b"text".to_vec(),
    ] {
        let report = scan(data);
        let errors: Vec<_> = schema
            .iter_errors(&report)
            .map(|error| error.to_string())
            .collect();
        assert!(errors.is_empty(), "{errors:#?}");
    }
}

#[test]
fn schema_lists_every_diagnostic_code() {
    let schema = schema();
    let listed = schema["$defs"]["diagnostic"]["properties"]["code"]["enum"].as_array();
    let listed: BTreeSet<_> = listed
        .expect("codes")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let codes: BTreeSet<_> = Code::ALL.iter().map(|code| code.as_str()).collect();
    assert_eq!(listed, codes);
}

#[test]
fn format_ids_are_unique_and_documented() {
    let reference = include_str!("../JSON_ATTRIBUTE_REFERENCE.md");
    let mut seen = BTreeSet::new();
    for parser in romi::registry().iter() {
        let id = parser.format().id;
        assert!(seen.insert(id), "two formats are named {id}");
        assert!(
            reference.contains(&format!("`{id}`")),
            "{id} is not documented"
        );
    }
}
