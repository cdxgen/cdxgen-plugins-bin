use super::wrapped;
use crate::register;
use romi_core::testing::{Scanned, scan, torture};

const CYCLONEDX: &str = r#"{"bomFormat": "CycloneDX", "specVersion": "1.5",
  "serialNumber": "urn:uuid:1", "metadata": {"component": {"name": "board"}},
  "components": [{"name": "a", "components": [{"name": "b"}]}, {"name": "c"}]}"#;

const SPDX3: &str = r#"{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
  "@graph": [
    {"type": "CreationInfo", "specVersion": "3.0.1"},
    {"type": "SpdxDocument", "spdxId": "urn:d", "name": "image"},
    {"type": "software_Package", "name": "a"},
    {"type": "software_Package", "name": "b"}
  ]}"#;

fn only_sbom(report: &Scanned) -> &serde_json::Value {
    let [sbom] = report.sboms() else {
        panic!("one SBOM is expected: {:?}", report.0);
    };
    sbom
}

#[test]
fn cyclonedx_counts_nested_components() {
    let report = scan(register, CYCLONEDX);
    assert_eq!(report.root()["format"], "cyclonedx");
    assert!(only_sbom(&report).get("document").is_none());
    let attributes = &report.root()["attributes"];
    assert_eq!(attributes["specVersion"], "1.5");
    assert_eq!(attributes["documentName"], "board");
    assert_eq!(attributes["componentCount"], 3);
    assert_eq!(attributes["serialNumber"], "urn:uuid:1");
}

#[test]
fn spdx_3_is_read_from_its_graph() {
    let report = scan(register, SPDX3);
    assert_eq!(only_sbom(&report)["format"], "spdx");
    let attributes = &report.root()["attributes"];
    assert_eq!(attributes["specVersion"], "3.0.1");
    assert_eq!(attributes["documentName"], "image");
    assert_eq!(attributes["componentCount"], 2);
}

#[test]
fn padding_is_not_part_of_the_document() {
    let report = scan(register, format!("{CYCLONEDX}\0\0\0"));
    assert_eq!(only_sbom(&report)["size"], CYCLONEDX.len());
}

#[test]
fn fields_that_are_not_read_may_have_any_form() {
    let report = scan(
        register,
        r#"{"spdxVersion": "SPDX-2.3", "name": "n", "packages": [1, {"a": []}, null], "x": {"name": 1}}"#,
    );
    assert_eq!(report.root()["attributes"]["componentCount"], 3);
}

#[test]
fn other_json_is_left_alone() {
    let report = scan(register, r#"{"name": "package", "version": "1.0.0"}"#);
    assert_eq!(report.root()["format"], "unknown");
    assert!(report.sboms().is_empty());
}

#[test]
fn damage_is_named() {
    for bad in [
        r#"{"bomFormat": "CycloneDX""#,
        r#"{"bomFormat": "SomethingElse"}"#,
        r#"{"bomFormat": "CycloneDX"}"#,
    ] {
        let report = scan(register, bad);
        assert_eq!(report.codes(), ["sbom-malformed"], "{bad}");
        assert!(report.sboms().is_empty());
    }
    // Components nested without end are refused rather than followed.
    let deep = format!(
        r#"{{"bomFormat": "CycloneDX", "specVersion": "1.6", {}1{}}}"#,
        r#""components": [{"#.repeat(1000),
        "}]".repeat(1000)
    );
    assert_eq!(scan(register, deep).codes(), ["sbom-malformed"]);
    // Nesting in a part that is not read does no harm.
    let deep = format!(
        r#"{{"spdxVersion": "SPDX-2.3", "x": {}1{}}}"#,
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    assert!(scan(register, deep).codes().is_empty());
}

#[test]
fn damaged_documents_do_not_panic() {
    torture(register, CYCLONEDX.as_bytes());
    torture(wrapped("spdx"), SPDX3.as_bytes());
}
