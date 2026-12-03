package memsafe

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// sharedDir is the shared half of the contract in the plugins repository.
const sharedDir = "../../../../scripts/memsafe"

func loadShared(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(sharedDir, name))
	if err != nil {
		t.Fatalf("reading the shared %s: %v", name, err)
	}
	return data
}

// TestRulesJSONMatchesTheSharedRegistry holds the embedded copy in step with
// scripts/memsafe/rules.json. A rule that changes in the shared file without
// this copy following fails here, and the other way round.
func TestRulesJSONMatchesTheSharedRegistry(t *testing.T) {
	shared := loadShared(t, "rules.json")
	if !reflect.DeepEqual(shared, rulesJSON) {
		t.Fatal("the embedded rules.json differs from scripts/memsafe/rules.json; copy the shared file over internal/memsafe/rules.json")
	}
}

// TestRegistryHoldsTheElevenGolemRules checks the golem half of the registry
// the plans name, and that the golem-only lookups stay golem-only.
func TestRegistryHoldsTheElevenGolemRules(t *testing.T) {
	registry, err := BuiltinRegistry()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, rule := range registry.Rules {
		if rule.Tool == "golem" {
			count++
			if KnownGolemRule(rule.ID) == nil {
				t.Errorf("KnownGolemRule lost %s", rule.ID)
			}
		}
	}
	if count != 11 {
		t.Fatalf("registry holds %d golem rules, want 11", count)
	}
	if KnownGolemRule("RUSI-MS-TRUST-001") != nil {
		t.Error("KnownGolemRule returned a rusi rule; corpus annotations must only accept rules golem emits")
	}
	if KnownGolemRule("GOLEM-MS-NOPE-001") != nil {
		t.Error("KnownGolemRule returned an unknown rule")
	}
}

// TestFingerprintMatchesTheSharedComputation pins the fingerprint of the
// shared golden finding's data: the first 16 hex characters of the SHA-256 of
// the rule id, function, file and the sorted lowercased flow notes.
func TestFingerprintMatchesTheSharedComputation(t *testing.T) {
	flow := []model.MemorySafetyFlowStep{
		{File: "src/find.rs", Line: 41, Column: 12, Role: "untrusted-call", Note: "Borrow::borrow"},
		{File: "src/find.rs", Line: 42, Column: 9, Role: "index", Note: "get_unchecked"},
	}
	if got := Fingerprint("RUSI-MS-TRUST-001", "find_byte", "src/find.rs", flow); got != "476f38d3ab67ca38" {
		t.Fatalf("fingerprint = %s, want 476f38d3ab67ca38", got)
	}
}

// TestBuildFindingFillsTheTemplate checks the finding one rule produces: the
// kind, severity and message come from the registry, the confidence from the
// caller, and the fingerprint from the contract's computation.
func TestBuildFindingFillsTheTemplate(t *testing.T) {
	registry, err := BuiltinRegistry()
	if err != nil {
		t.Fatal(err)
	}
	flow := []model.MemorySafetyFlowStep{
		{File: "main.go", Line: 3, Column: 2, Role: "alloc", Note: "C.CString"},
	}
	finding, err := registry.BuildFinding("GOLEM-MS-CGO-001", 401, "low", "C.CString", "leak", "main.go", 3, 10, flow, "")
	if err != nil {
		t.Fatal(err)
	}
	if finding.RuleID != "GOLEM-MS-CGO-001" || finding.Kind != "cgo-memory-leak" || finding.Severity != "low" {
		t.Fatalf("metadata = %+v", finding)
	}
	if finding.Message != "leak loses the memory C.CString allocated on at least one path" {
		t.Fatalf("message = %q", finding.Message)
	}
	if finding.Fingerprint == "" || len(finding.Fingerprint) != 16 {
		t.Fatalf("fingerprint = %q", finding.Fingerprint)
	}
	if _, err := registry.BuildFinding("GOLEM-MS-CGO-001", 416, "low", "C.CString", "leak", "main.go", 3, 10, flow, ""); err == nil {
		t.Fatal("a CWE the rule does not report must be rejected")
	}
}

// goldenFinding is the canonical finding every analyzer must render.
func goldenFinding(t *testing.T) model.MemorySafetyFinding {
	t.Helper()
	var raw struct {
		RuleID      string                       `json:"ruleId"`
		CWE         int                          `json:"cwe"`
		Kind        string                       `json:"kind"`
		Severity    string                       `json:"severity"`
		Confidence  string                       `json:"confidence"`
		Message     string                       `json:"message"`
		File        string                       `json:"file"`
		Line        int                          `json:"line"`
		Column      int                          `json:"column"`
		Function    string                       `json:"function"`
		Flow        []model.MemorySafetyFlowStep `json:"flow"`
		Fingerprint string                       `json:"fingerprint"`
	}
	if err := json.Unmarshal(loadShared(t, "golden-finding.json"), &raw); err != nil {
		t.Fatal(err)
	}
	return model.MemorySafetyFinding{
		RuleID:      raw.RuleID,
		CWE:         raw.CWE,
		Kind:        raw.Kind,
		Severity:    raw.Severity,
		Confidence:  raw.Confidence,
		Message:     raw.Message,
		File:        raw.File,
		Line:        raw.Line,
		Column:      raw.Column,
		Function:    raw.Function,
		Flow:        raw.Flow,
		Fingerprint: raw.Fingerprint,
	}
}

// TestSARIFMatchesTheSharedGolden renders the shared golden finding and
// compares the document with scripts/memsafe/golden-sarif.json, normalising
// the tool identity the way the shared validator does. This is the parity
// check the contract asks of every analyzer.
//
// The comparison pins the fingerprint VALUE aside: the golden files carry a
// fingerprint the shared formula does not produce (the formula, and the rusi
// schema's committed test, give 476f38d3ab67ca38 for this finding, while the
// golden files say 069e7e4ddbba7deb). TestFingerprintMatchesTheSharedComputation
// pins the formula, and the golden files need the epic's attention; until
// then this test compares the layout with the golden's own value in place.
func TestSARIFMatchesTheSharedGolden(t *testing.T) {
	registry, err := BuiltinRegistry()
	if err != nil {
		t.Fatal(err)
	}
	golden := goldenFinding(t)
	finding, err := registry.BuildFinding(golden.RuleID, golden.CWE, golden.Confidence, "Borrow::borrow", golden.Function, golden.File, golden.Line, golden.Column, golden.Flow, "")
	if err != nil {
		t.Fatal(err)
	}
	if finding.Message != golden.Message || finding.Kind != golden.Kind || finding.Severity != golden.Severity {
		t.Fatalf("rendered finding drifted from the golden: %+v", finding)
	}
	if finding.Fingerprint != "476f38d3ab67ca38" {
		t.Fatalf("fingerprint = %s, want the formula result 476f38d3ab67ca38", finding.Fingerprint)
	}
	document := RenderSARIF([]model.MemorySafetyFinding{*finding}, registry, SARIFOptions{
		ToolName:           "rusi",
		ToolVersion:        "0.0.0",
		ToolInformationURI: "https://github.com/cdxgen/cdxgen-plugins-bin",
		SourceRootURI:      "file:///project/",
	})
	var want map[string]any
	if err := json.Unmarshal(loadShared(t, "golden-sarif.json"), &want); err != nil {
		t.Fatal(err)
	}
	// The golden's fingerprint replaces the computed one on both sides, so
	// the diff names layout drift and not the golden file's stale value, and
	// both documents go through the same identity normalisation.
	gotFingerprint := document["runs"].([]map[string]any)[0]["results"].([]map[string]any)[0]["partialFingerprints"].(map[string]any)
	gotFingerprint["memorySafetyFinding/v1"] = golden.Fingerprint
	wantFingerprint := want["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)["partialFingerprints"].(map[string]any)
	if _, stale := wantFingerprint["memorySafetyFinding/v1"]; !stale {
		t.Fatal("the golden result carries no fingerprint to compare against")
	}
	if got, wantNormalized := normalizeGolden(document), normalizeGolden(want); !reflect.DeepEqual(got, wantNormalized) {
		t.Fatalf("the SARIF for the golden finding differs from scripts/memsafe/golden-sarif.json")
	}
}

// normalizeIdentity sets the tool identity placeholders, the way
// validate.js's normalizeSarifForGolden does.
func normalizeIdentity(document map[string]any) map[string]any {
	normalized, _ := deepCopyJSON(document)
	driver := normalized["runs"].([]any)[0].(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)
	driver["name"] = "tool"
	delete(driver, "version")
	delete(driver, "informationUri")
	return normalized
}

// normalizeGolden sets the tool identity AND the analysed root, because the
// golden file pins file:///project/.
func normalizeGolden(document map[string]any) map[string]any {
	normalized := normalizeIdentity(document)
	base := normalized["runs"].([]any)[0].(map[string]any)["originalUriBaseIds"].(map[string]any)["%SRCROOT%"].(map[string]any)
	base["uri"] = "file:///project/"
	return normalized
}

func deepCopyJSON(document map[string]any) (map[string]any, error) {
	data, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// TestSARIFLayoutChecks pins the structural checks the shared layout makes on
// a golem finding: fired rules only, levels from severity, the fingerprint in
// partialFingerprints, the flow as codeFlows, and deterministic order.
func TestSARIFLayoutChecks(t *testing.T) {
	registry, err := BuiltinRegistry()
	if err != nil {
		t.Fatal(err)
	}
	flow := []model.MemorySafetyFlowStep{{File: "main.go", Line: 3, Column: 2, Role: "alloc", Note: "C.CString"}}
	leak, err := registry.BuildFinding("GOLEM-MS-CGO-001", 401, "low", "C.CString", "leak", "main.go", 3, 10, flow, "")
	if err != nil {
		t.Fatal(err)
	}
	doubleFree, err := registry.BuildFinding("GOLEM-MS-CGO-002", 415, "high", "C.free", "double", "main.go", 7, 2, flow, "")
	if err != nil {
		t.Fatal(err)
	}
	document := RenderSARIF([]model.MemorySafetyFinding{*leak, *doubleFree}, registry, SARIFOptions{ToolName: "golem"})
	run := document["runs"].([]map[string]any)[0]
	ruleIDs := []string{}
	for _, rule := range run["tool"].(map[string]any)["driver"].(map[string]any)["rules"].([]map[string]any) {
		ruleIDs = append(ruleIDs, rule["id"].(string))
	}
	if len(ruleIDs) != 2 || ruleIDs[0] != "GOLEM-MS-CGO-001" || ruleIDs[1] != "GOLEM-MS-CGO-002" {
		t.Fatalf("fired rules = %v, want the two rules in id order", ruleIDs)
	}
	results := run["results"].([]map[string]any)
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	// The low-severity leak renders note; the high-severity double free
	// renders error.
	if results[0]["level"] != "note" {
		t.Fatalf("leak level = %v, want note", results[0]["level"])
	}
	if results[1]["level"] != "error" {
		t.Fatalf("double free level = %v, want error", results[1]["level"])
	}
	first := results[0]
	if first["partialFingerprints"].(map[string]any)["memorySafetyFinding/v1"] != leak.Fingerprint {
		t.Fatal("partialFingerprints does not carry the fingerprint")
	}
	steps := first["codeFlows"].([]map[string]any)[0]["threadFlows"].([]map[string]any)[0]["locations"].([]map[string]any)
	if len(steps) != 1 {
		t.Fatalf("flow steps = %d, want 1", len(steps))
	}
	step := steps[0]["location"].(map[string]any)
	if step["message"].(map[string]any)["text"] != "alloc: C.CString" {
		t.Fatalf("step message = %v", step["message"])
	}
	uri := step["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uriBaseId"]
	if uri != "%SRCROOT%" {
		t.Fatalf("uriBaseId = %v", uri)
	}
	// A minimum-confidence floor drops the low-confidence finding.
	document = RenderSARIF([]model.MemorySafetyFinding{*leak, *doubleFree}, registry, SARIFOptions{ToolName: "golem", MinConfidence: "medium"})
	results = document["runs"].([]map[string]any)[0]["results"].([]map[string]any)
	if len(results) != 1 || results[0]["ruleId"] != "GOLEM-MS-CGO-002" {
		t.Fatalf("the confidence floor did not drop the low finding: %v", results)
	}
}

// TestFindingsMatchTheSharedSchema round-trips a finding through the shared
// JSON Schema's required fields, so a shape drift fails here before it fails
// the Node validator.
func TestFindingsMatchTheSharedSchema(t *testing.T) {
	var schema struct {
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(loadShared(t, "finding.schema.json"), &schema); err != nil {
		t.Fatal(err)
	}
	registry, err := BuiltinRegistry()
	if err != nil {
		t.Fatal(err)
	}
	flow := []model.MemorySafetyFlowStep{{File: "main.go", Line: 3, Column: 2, Role: "alloc", Note: "C.CString"}}
	finding, err := registry.BuildFinding("GOLEM-MS-CGO-001", 401, "low", "C.CString", "leak", "main.go", 3, 10, flow, "")
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(finding)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range schema.Required {
		if _, ok := fields[key]; !ok {
			t.Errorf("finding is missing the required field %s", key)
		}
	}
	if _, ok := fields["purl"]; ok {
		t.Error("a finding in the analysed project's own code carries no purl")
	}
}
